package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/compatibility"
	"github.com/webdecoy/botrange/internal/coverage"
	"github.com/webdecoy/botrange/internal/schemaio"
)

func TestCompatibilityCommandsExposeAndEnforceMatrix(t *testing.T) {
	show := newCompatibilityShow()
	var shown bytes.Buffer
	show.SetOut(&shown)
	if err := show.Execute(); err != nil {
		t.Fatal(err)
	}
	var doc compatibility.Document
	if err := json.Unmarshal(shown.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(doc, compatibility.Current()) {
		t.Fatalf("unexpected compatibility document: %+v", doc)
	}

	check := newCompatibilityCheck()
	var checked bytes.Buffer
	check.SetOut(&checked)
	check.SetArgs([]string{"--contract", "detector-adapter", "--version", "botrange.adapter.v1", "--mode", "read"})
	if err := check.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(checked.String(), "compatibility=supported") {
		t.Fatalf("missing success result: %q", checked.String())
	}

	rejected := newCompatibilityCheck()
	rejected.SetArgs([]string{"--contract", "manifest", "--version", "manifest.v2"})
	if err := rejected.Execute(); err == nil {
		t.Fatal("unsupported manifest version was accepted")
	}
}

// Run only fixed, offline command arguments. The support guide is checked
// against these examples and is never executed as a shell script.
func TestCompatibilitySupportExamples(t *testing.T) {
	t.Chdir("../..")
	guide, err := os.ReadFile("SUPPORT.md")
	if err != nil {
		t.Fatal(err)
	}
	run := func(want int, line string) string {
		t.Helper()
		if !bytes.Contains(guide, []byte("\nbin/botrange "+line+"\n")) {
			t.Fatalf("missing example in SUPPORT.md: %s", line)
		}
		cmd := newRoot()
		cmd.SetArgs(strings.Fields(line))
		var out bytes.Buffer
		cmd.SetOut(&out)
		err := cmd.Execute()
		code := 0
		var exit interface{ ExitCode() int }
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		} else if err != nil {
			code = 1
		}
		if code != want {
			t.Fatalf("%s: exit %d, want %d: %v", line, code, want, err)
		}
		if want == 1 && (!strings.Contains(err.Error(), "coverage-review.v1") || out.Len() != 0) {
			t.Fatalf("unsupported version: %v %q", err, out.String())
		}
		return out.String()
	}
	if version := run(0, "version"); version != Version+"\n" {
		t.Fatalf("unexpected version %q", version)
	}
	matrix := run(0, "compatibility show")
	path := filepath.Join(t.TempDir(), "matrix.json")
	if err := os.WriteFile(path, []byte(matrix), 0600); err != nil {
		t.Fatal(err)
	}
	if err := schemaio.ValidateFile("schemas/compatibility.v1.schema.json", path); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"compatibility check --contract coverage-review --version coverage-review.v1 --mode write",
		"compatibility check --contract coverage-snapshot --version coverage-snapshot.v1 --mode read",
		"compatibility check --contract scoring --version 0.1.0-alpha.3 --mode read",
	} {
		if result := run(0, line); !strings.HasPrefix(result, "compatibility=supported ") {
			t.Fatalf("%s: %s", line, result)
		}
	}
	run(1, "compatibility check --contract coverage-review --version coverage-review.v2 --mode write")
	const command = "coverage examples/coverage/review/policy.json examples/coverage/review/observations.json --json"
	plain := run(0, command)
	if strict := run(2, command+" --strict"); strict != plain {
		t.Fatal("strict changed the report")
	}
	var report coverage.Report
	if err := json.Unmarshal([]byte(plain), &report); err != nil {
		t.Fatal(err)
	}
	if report.Schema != "coverage-report.v1" || report.Total != (coverage.Counts{Pass: 2, Fail: 1, Inconclusive: 1, Untested: 2}) {
		t.Fatal(plain)
	}
}

// Keep the migration advice tied to actual artifacts, including formats
// written to disk instead of stdout.
func TestCompatibilityCoverageArtifacts(t *testing.T) {
	dir := t.TempDir()
	const policy = reviewFixture + "policy.json"
	const observations = reviewFixture + "observations.json"
	check := func(path, contract, schema string) {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Schema string `json:"schema"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		if doc.Schema != contract+".v1" {
			t.Fatalf("%s: got %q", contract, doc.Schema)
		}
		for _, mode := range []string{"read", "write"} {
			if err := compatibility.Check(contract, doc.Schema, mode); err != nil {
				t.Fatal(err)
			}
		}
		if err := schemaio.ValidateFile("../../schemas/"+schema+".v1.schema.json", path); err != nil {
			t.Fatal(err)
		}
	}
	check(policy, "coverage-policy", "coverage")
	check(observations, "coverage-observations", "coverage")
	run := func(name string, args ...string) []byte {
		t.Helper()
		cmd := newRoot()
		cmd.SetArgs(args)
		var out bytes.Buffer
		cmd.SetOut(&out)
		if err := cmd.Execute(); err != nil {
			t.Fatal(args, err)
		}
		path := filepath.Join(dir, name+".json")
		if err := os.WriteFile(path, out.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		schema := name
		if name == "coverage-report" {
			schema = "coverage"
		}
		check(path, name, schema)
		return out.Bytes()
	}
	history := filepath.Join(dir, "records")
	plain := run("coverage-report", "coverage", policy, observations, "--record", "build-1", "--history-dir", history, "--json")
	files, err := os.ReadDir(history)
	if err != nil || len(files) != 1 {
		t.Fatalf("snapshots: %v %v", files, err)
	}
	check(filepath.Join(history, files[0].Name()), "coverage-snapshot", "coverage-snapshot")
	run("coverage-history", "history", history, "--json")
	interruptions := run("coverage-interruptions", "coverage", policy, observations, "--interruptions", "--json")
	review := run("coverage-review", "coverage", policy, observations, "--report", filepath.Join(dir, "review"), "--json")
	var legacy coverage.Report
	var updated coverage.Review
	var groups coverage.Interruptions
	if err := json.Unmarshal(plain, &legacy); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(review, &updated); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(interruptions, &groups); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(groups, updated.Permitted) || len(legacy.Results) != len(updated.Cases) {
		t.Fatal("inconsistent permitted summary or case count")
	}
	for i, v := range legacy.Results {
		if !reflect.DeepEqual(v, updated.Cases[i].Result) {
			t.Fatalf("case %d lost original evidence", i)
		}
	}
	if updated.Counts.Untested+updated.Counts.Skipped != legacy.Total.Untested || updated.Counts.Skipped != 1 || updated.Counts.Passed != legacy.Total.Pass || updated.Counts.Failed != legacy.Total.Fail || updated.Counts.Inconclusive != legacy.Total.Inconclusive {
		t.Fatal("migration changed counts")
	}
}
