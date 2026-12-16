package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/assessment"
)

func writeTestRunner(t *testing.T, body string) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "application tests")
	if err := os.WriteFile(name, []byte("#!/bin/sh\nset -eu\n"+body+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestCheckActionsWithPublicPage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("unexpected page request: %s", r.Method)
		}
		_, _ = w.Write([]byte("Sign in"))
	}))
	defer server.Close()
	runner := writeTestRunner(t, `echo private-diagnostic >&2
cat <<EOF
{
 "schema":"assessment-observations.v1",
 "source":{"id":"test","role":"investigation","origin":"$BOTRANGE_CHECK_ORIGIN","integrity":"unsigned_evidence"},
 "observations":[{"id":"submit","workflow_id":"sign-in","policy_id":"sign-in-policy","execution":"completed",
 "observed":"throttled","status":429,"business_outcome":"prevented","business_outcome_reason":"private-reason",
 "detector_evidence":"observed_action","detector_reason":"private-details","evidence_refs":["receipt"]}],
 "evidence":[{"id":"receipt","kind":"owner_supplied_result","integrity":"unsigned_evidence"}],
 "tooling_failures":[],"costs":{"measurement_requests":1,"measurement_bytes":0,"model_calls":0,"model_input_tokens":0,"model_output_tokens":0,"model_latency_ms":0}
}
EOF`)
	html := filepath.Join(t.TempDir(), "report.html")
	out, err := runCheck(t, server.URL+"/login", "--actions", runner, "--json", "--output", html, "--require-prevented", "sign-in")
	if err != nil {
		t.Fatal(err)
	}
	var report checkReport
	if err := json.Unmarshal([]byte(out), &report); err != nil || report.Summary.Exposed != 1 ||
		report.Actions == nil || report.Actions.Origin != server.URL || !report.Actions.prevented("sign-in") {
		t.Fatalf("unexpected result: %v\n%s", err, out)
	}
	data, err := os.ReadFile(html)
	if err != nil {
		t.Fatal(err)
	}
	text, err := runCheck(t, server.URL, "--actions", runner, "--require-prevented", "missing")
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 2 {
		t.Fatalf("missing action must fail: %v", err)
	}
	for _, rendered := range []string{out, text, string(data), checkMarkdown(report)} {
		if !strings.Contains(rendered, "sign-in") || !strings.Contains(rendered, "prevented") || strings.Contains(rendered, "private-") {
			t.Fatalf("unexpected output: %s", rendered)
		}
	}
}

func TestCheckActionsRejectsRunnerFailures(t *testing.T) {
	for _, script := range []string{"exit 1", "echo not-json", "head -c 1048577 /dev/zero"} {
		_, err := runCheckActions(context.Background(), writeTestRunner(t, script), "https://example.test")
		if err == nil {
			t.Fatalf("runner failure was ignored: %s", script)
		}
	}
	if _, err := runCheck(t, "https://example.test", "--require-prevented", "x"); err == nil {
		t.Fatal("accepted a gate without a runner")
	}
}

func TestCheckActionsRequireEveryAttemptPrevented(t *testing.T) {
	for _, other := range []string{"completed", "not_attempted", "inconclusive", "partially_completed", "prevented"} {
		a := checkActions{Results: []assessment.ActionResult{
			{Workflow: "sign-in", Outcome: "prevented"},
			{Workflow: "sign-in", Outcome: other},
		}}
		if a.prevented("sign-in") != (other == "prevented") {
			t.Errorf("incorrect gate for %q", other)
		}
	}
}
