package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/coverage"
	"github.com/webdecoy/botrange/internal/schemaio"
)

func runCoverage(t *testing.T, evidence []byte, flags ...string) (string, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "observations.json")
	if err := os.WriteFile(path, evidence, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := newRoot()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs(append([]string{"coverage", "../../examples/coverage/policy.json", path}, flags...))
	err := cmd.Execute()
	return out.String(), err
}

func TestCoverageDemo(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("local coverage demo requires Python 3")
	}
	for _, broken := range []bool{false, true} {
		args := []string{"../../examples/coverage/demo.py"}
		if broken {
			args = append(args, "--broken")
		}
		evidence, err := exec.Command(python, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("demo: %v\n%s", err, evidence)
		}
		out, err := runCoverage(t, evidence, "--strict", "--json")
		var exit *ExitError
		if broken && (!errors.As(err, &exit) || exit.ExitCode() != 2) || !broken && err != nil {
			t.Fatalf("strict exit: %v\n%s", err, out)
		}
		path := filepath.Join(t.TempDir(), "report.json")
		if err := os.WriteFile(path, []byte(out), 0600); err != nil {
			t.Fatal(err)
		}
		if err := schemaio.ValidateFile("../../schemas/coverage.v1.schema.json", path); err != nil {
			t.Fatal(err)
		}
		var report coverage.Report
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			t.Fatal(err)
		}
		want := coverage.Counts{Pass: 12}
		if broken {
			want = coverage.Counts{Pass: 9, Fail: 3}
		}
		if report.Total != want || report.Restrictions.Pass != 2 || report.Source != "synthetic" || len(report.Results) != 12 {
			t.Fatalf("unexpected report %s", out)
		}
		plain, err := runCoverage(t, evidence)
		if err != nil || !strings.Contains(plain, "All cases") {
			t.Fatalf("plain: %v\n%s", err, plain)
		}
		for _, text := range []string{plain, out} {
			for _, reason := range []string{"invitation_consumed", "unexpected_outcome", "markdown.forbidden.staff_note", "different.price_minor"} {
				if strings.Contains(text, reason) != broken {
					t.Fatalf("wrong result for %s\n%s", reason, text)
				}
			}
			for _, value := range []string{"2500", "2000", "one_per_guest", "USD"} {
				if strings.Contains(text, value) {
					t.Errorf("printed content value %s", value)
				}
			}
		}
	}
}

func TestCoverageStrictNeedsAllEvidence(t *testing.T) {
	for _, entry := range []string{"", `{"id":"index","purpose":"ai-search","identity":"unknown","outcome":"served"}`} {
		data := []byte(`{"schema":"coverage-observations.v1","source":"owner","suite":"store-v1","observations":[` + entry + `]}`)
		out, err := runCoverage(t, data, "--strict")
		var exit *ExitError
		if !errors.As(err, &exit) || exit.Code != 2 || !strings.Contains(out, "missing_observation") || (entry != "" && !strings.Contains(out, "identity_mismatch")) {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	out, err := runCoverage(t, []byte("{}"), "--strict", "--json")
	var exit *ExitError
	if err == nil || errors.As(err, &exit) || out != "" {
		t.Fatalf("malformed input: %v\n%s", err, out)
	}
}

func TestVisitorsCommand(t *testing.T) {
	execute := func(args ...string) (string, error) {
		cmd := newRoot()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}
	for _, args := range [][]string{
		{"visitors", "https://example.test"}, {"visitors", "--order", "qa,preview,qa"}, {"visitors", "--print-policy", "--order", "qa,uptime,preview"},
		{"visitors", "replay"}, {"visitors", "replay", "https://example.test"}, {"visitors", "--observations", "--json"}, {"visitors", "--observations", "--strict"}, {"visitors", "--print-policy", "--block-monitor"},
	} {
		if out, err := execute(args...); err == nil || out != "" {
			t.Fatalf("accepted %v: %s", args, out)
		}
	}
	text, err := execute("visitors", "--no-browser", "--block-monitor")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"synthetic evidence", "uptime (monitor)", "HTTP 403, detector block", "preview (link-preview)", "HTTP 200, detector allow", "qa (qa-browser)", "browser_disabled", "1 pass, 1 fail, 0 inconclusive, 1 untested"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %s: %s", want, text)
		}
	}
	base := []string{"visitors", "--no-browser", "--block-monitor"}
	raw, err := execute(append(base, "--observations")...)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	save := func(name, data string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := schemaio.ValidateFile("../../schemas/coverage.v1.schema.json", path); err != nil {
			t.Fatal(err)
		}
		return path
	}
	policy, err := execute("visitors", "--print-policy")
	if err != nil {
		t.Fatal(err)
	}
	plan := save("policy.json", policy)
	path := save("visits.json", raw)
	out, err := execute(append(base, "--json", "--strict")...)
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 2 {
		t.Fatalf("strict exit: %v %s", err, out)
	}
	save("report.json", out)
	replay, err := execute("coverage", plan, path, "--json", "--strict")
	if !errors.As(err, &exit) || exit.Code != 2 || replay != out {
		t.Fatalf("offline mismatch: %v\n%s\n%s", err, out, replay)
	}

	fresh, err := execute("visitors", "replay", path, "--strict", "--json")
	if !errors.As(err, &exit) || exit.Code != 2 {
		t.Fatalf("strict replay: %v %s", err, fresh)
	}
	reportPath := filepath.Join(dir, "replay.json")
	if err := os.WriteFile(reportPath, []byte(fresh), 0600); err != nil {
		t.Fatal(err)
	}
	if err := schemaio.ValidateFile("../../schemas/visitor-replay.v1.schema.json", reportPath); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"response":"different"`, `"response":"unavailable"`, `"response":"same"`} {
		if !strings.Contains(fresh, want) {
			t.Fatalf("missing %s: %s", want, fresh)
		}
	}
	table, err := execute("visitors", "replay", path, "--no-browser", "--order", "preview,uptime,qa")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"RECORDED", "FRESH", "SEQUENCE", "RESPONSE", "#1 HTTP 403 block fail", "#2 HTTP 200 allow pass", "moved", "different", "browser_disabled"} {
		if !strings.Contains(table, want) {
			t.Fatalf("missing %s: %s", want, table)
		}
	}
}
