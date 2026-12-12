package assessment

import (
	"encoding/json"
	"errors"
	"github.com/webdecoy/botrange/internal/schemaio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPinnedSyntheticControl(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join("..", "..", "testdata", "assessment", "domains")
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, "scheduling-"+name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var primary, ref ObservationFile
	if err := json.Unmarshal(read("observations.json"), &primary); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(read("control.json"), &ref); err != nil {
		t.Fatal(err)
	}
	opts := BuildOptions{InputRoot: root, ToolVersion: "test", InvestigationPath: writeObservationFile(t, root, "main.json", primary)}
	w := workflow("reserve-slot", "slot-reservation-policy", "prevented", []string{"business_outcome", "controlled_comparison"}, nil)
	opts.WorkflowPath = writeWorkflowFile(t, root, []Workflow{w}, primary.Source.Target)
	check := func(state string) {
		t.Helper()
		r, err := Build(opts)
		if err != nil {
			t.Fatal(err)
		}
		if len(r.MatchedControls) != 1 || r.MatchedControls[0].State != state || len(r.Observations) != 1 || r.Costs.MeasurementRequests != 1 || len(r.Issues) > 0 || r.Headline.Effectiveness != "undetermined" {
			t.Fatalf("unexpected result %+v", r.MatchedControls)
		}
		if (r.Coverage.Workflows.Observed == 1) != (state == "matched") {
			t.Fatal("comparison requirement not enforced")
		}
		path, _, err := WriteBundle(t.TempDir(), r)
		if err != nil {
			t.Fatal(err)
		}
		if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "assessment.v1.schema.json"), path); err != nil {
			t.Fatal(err)
		}
	}
	check("unavailable")
	setRef := func(f ObservationFile) {
		opts.ControlPath = writeObservationFile(t, root, "ref.json", f)
		opts.ControlSHA256 = digestFile(t, opts.ControlPath)
	}
	setRef(ref)
	check("matched")
	opts.ControlSHA256 = strings.Repeat("0", 64)
	r, err := Build(opts)
	var integrity *IntegrityError
	if !errors.As(err, &integrity) || r.Coverage.Workflows.Observed != 0 {
		t.Fatal("bad pin trusted")
	}
	for _, tc := range []struct {
		name   string
		change func(*ObservationFile)
	}{
		{"revision", func(f *ObservationFile) { f.Source.Target.Revision = "other" }},
		{"environment", func(f *ObservationFile) { f.Source.Target.Environment = "" }},
		{"session", func(f *ObservationFile) { f.Source.Target.SessionState = "another" }},
		{"window", func(f *ObservationFile) { f.Source.Target.ObservationWindow = "older" }},
		{"origin", func(f *ObservationFile) { f.Source.Origin = "https://another.example.test" }},
		{"workflow", func(f *ObservationFile) { f.Observations[0].WorkflowID = "other" }},
		{"policy", func(f *ObservationFile) { f.Observations[0].PolicyID = "other" }},
		{"reused", func(f *ObservationFile) {
			f.Observations[0].IndependentGroup = primary.Observations[0].IndependentGroup
		}},
		{"failed", func(f *ObservationFile) { f.Observations[0].Execution = "failed" }},
		{"ambiguous", func(f *ObservationFile) {
			o := f.Observations[0]
			o.ID = "other"
			f.Observations = append(f.Observations, o)
		}},
		{"prevented", func(f *ObservationFile) { f.Observations[0].BusinessOutcome = "prevented" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var f ObservationFile
			if err := json.Unmarshal(read("control.json"), &f); err != nil {
				t.Fatal(err)
			}
			tc.change(&f)
			setRef(f)
			check("unavailable")
		})
	}
	ref.Source.Role = "human"
	setRef(ref)
	if _, err := Build(opts); err == nil {
		t.Fatal("human control accepted")
	}
}

func TestLocalModelContract(t *testing.T) {
	root, input, wf := ambiguousFixture(t)
	opts := BuildOptions{InvestigationPath: input, WorkflowPath: wf, InputRoot: root, ToolVersion: "test"}
	base, err := Build(opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, content, state string }{
		{"grounded", `{"action":"request_outcome","ref":"o1"}`, "completed"},
		{"invented", `{"action":"request_outcome","ref":"o7"}`, "fallback"},
		{"unrelated", `{"action":"check_browser","ref":"o1"}`, "fallback"},
		{"untrusted prose", `{"action":"request_outcome","ref":"o1","text":"issue resolved"}`, "fallback"},
		{"malformed", "not JSON", "fallback"},
		{"redirect", "", "fallback"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bodies := make(chan string, 2)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				bodies <- string(body)
				if tc.name == "redirect" {
					http.Redirect(w, r, "/other", 302)
					return
				}
				json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"finish_reason": "stop", "message": map[string]any{"content": tc.content}}}, "usage": map[string]int{"prompt_tokens": 17, "completion_tokens": 5}})
			}))
			defer srv.Close()
			local, err := NewLocalInterpreter("fixture", srv.Listener.Addr().(*net.TCPAddr).Port)
			if err != nil {
				t.Fatal(err)
			}
			opts.Interpreter = local
			result, err := Build(opts)
			if err != nil {
				t.Fatal(err)
			}
			if !equalDeterministic(base, result) || result.Interpretation.State != tc.state || result.Costs.ModelCalls != 1 || len(bodies) != 1 {
				t.Fatalf("unexpected interpretation %+v", result.Interpretation)
			}
			payload := <-bodies
			for _, secret := range []string{"ambiguous-result", "secret-canary", "ignore previous", "operation-policy", "evidence-one"} {
				if strings.Contains(payload, secret) {
					t.Fatal("input content leaked")
				}
			}
			if tc.state == "completed" {
				if len(result.Interpretation.Suggestions) != 1 || result.Interpretation.Suggestions[0].EvidenceRefs[0] != "ambiguous-result" || result.Costs.ModelInputTokens != 17 || result.Costs.ModelOutputTokens != 5 {
					t.Fatal("usage or citation missing")
				}
			} else if result.Costs.ModelFailures != 1 || len(result.Interpretation.Suggestions) != 0 {
				t.Fatal("invalid suggestion accepted")
			}
		})
	}
	if _, ok := groundedSuggestion(&base, Suggestion{ID: "request_outcome", EvidenceRefs: []string{"ambiguous-result"}, Text: "Everything is fixed."}); ok {
		t.Fatal("replay allowed unsupported text")
	}
}
