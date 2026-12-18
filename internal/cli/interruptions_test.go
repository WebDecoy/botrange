package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/coverage"
	"github.com/webdecoy/botrange/internal/schemaio"
)

func TestCoverageInterruptionsCLI(t *testing.T) {
	run := func(flags ...string) (string, error) {
		t.Helper()
		const dir = "../../examples/coverage/interruptions/"
		cmd := newRoot()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs(append([]string{"coverage", dir + "policy.json", dir + "observations.json"}, flags...))
		err := cmd.Execute()
		return out.String(), err
	}
	text, err := run("--interruptions")
	if err != nil || !strings.Contains(text, "1/3 33.3%") || !strings.Contains(text, "2/3 66.7%") || !strings.Contains(text, "0/1 unavailable") {
		t.Fatalf("%v\n%s", err, text)
	}
	t.Log(text)
	data, err := run("--interruptions", "--json")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "output.json")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := schemaio.ValidateFile("../../schemas/coverage-interruptions.v1.schema.json", path); err != nil {
		t.Fatal(err)
	}
	var r coverage.Interruptions
	if err := json.Unmarshal([]byte(data), &r); err != nil || len(r.Groups) != 2 || r.Source != "synthetic" {
		t.Fatal(err, data)
	}
	monitor, qa := r.Groups[0], r.Groups[1]
	if monitor.Planned != 4 || monitor.Measured != 3 || monitor.Unavailable != 1 || monitor.Served != 2 || monitor.Flagged != 2 || monitor.FlaggedAndServed != 1 || monitor.Blocked != 1 || monitor.InterruptionRate.Interval == nil || monitor.InterruptionRate.Interval.Confidence != 0.95 {
		t.Fatal(data)
	}
	if qa.Measured != 1 || qa.KnownActions != 0 || qa.FlagRate.Value != nil || qa.FlagRate.Reason == "" || qa.InterruptionRate.Interval != nil {
		t.Fatal(data)
	}
	if normal, err := run("--json"); err != nil || !strings.Contains(normal, "coverage-report.v1") || strings.Contains(normal, "flag_rate") {
		t.Fatal(err, normal)
	}
	for _, flags := range [][]string{{"--interruptions", "--strict"}, {"--interruptions", "--record", "test", "--history-dir", t.TempDir()}} {
		if _, err := run(flags...); err == nil {
			t.Fatalf("accepted %q", flags)
		}
	}
}
