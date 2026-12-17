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
