package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/coverage"
	"github.com/webdecoy/botrange/internal/schemaio"
)

const reviewFixture = "../../examples/coverage/review/"

func reviewCommand(dir string, flags ...string) (string, error) {
	cmd := newRoot()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs(append([]string{"coverage", reviewFixture + "policy.json", reviewFixture + "observations.json", "--report", dir}, flags...))
	err := cmd.Execute()
	return out.String(), err
}

func TestCoverageReviewFormats(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "review")
	stdout, err := reviewCommand(dir, "--strict")
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 2 {
		t.Fatalf("expected strict failure after export: %v", err)
	}
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	text := read(filepath.Join(dir, "report.txt"))
	raw := read(filepath.Join(dir, "report.json"))
	page := html.UnescapeString(read(filepath.Join(dir, "report.html")))
	if text != stdout || strings.Contains(page, "ZgotmplZ") || strings.Contains(page, "<script") {
		t.Fatal("unexpected rendering")
	}
	if err := schemaio.ValidateFile("../../schemas/coverage-review.v1.schema.json", filepath.Join(dir, "report.json")); err != nil {
		t.Fatal(err)
	}
	var r coverage.Review
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatal(err)
	}
	want := coverage.ReviewCounts{Planned: 6, Measured: 3, Passed: 2, Failed: 1, Untested: 1, Skipped: 1, Inconclusive: 1}
	if r.Counts != want || r.Version != Version || r.Generated.IsZero() || r.Generated.Location() != time.UTC {
		t.Fatalf("metadata or counts: %+v", r)
	}
	if r.Cases[4].Result.Status != "untested" || r.Cases[4].Evidence != "skipped" {
		t.Fatal("lost original skipped result")
	}
	if r.PolicyHash != fmt.Sprintf("%x", sha256.Sum256([]byte(read(reviewFixture+"policy.json")))) || r.EvidenceHash != fmt.Sprintf("%x", sha256.Sum256([]byte(read(reviewFixture+"observations.json")))) {
		t.Fatal("wrong input digest")
	}
	both := func(values ...string) {
		t.Helper()
		for _, v := range values {
			if v == "" || !strings.Contains(text, v) || !strings.Contains(page, v) {
				t.Fatalf("missing shared value %q", v)
			}
		}
	}
	both("3 of 6", "2 passed", "1 failed", "1 inconclusive", "1 skipped", "1 untested")
	both(r.Version, r.Revision, r.Schema, r.Permitted.Source, r.Permitted.Suite, r.PolicyHash, r.EvidenceHash, reviewStamp(r), r.Scope, r.Limits, r.Method, r.Rates)
	for _, row := range r.Cases {
		both(row.Result.ID, row.Explanation, observed(row.Result))
	}
	for _, g := range r.Permitted.Groups {
		both(baselineMetric(g.InterruptionRate), baselineMetric(g.FlagRate))
	}
	if _, err := reviewCommand(dir); err == nil || read(filepath.Join(dir, "report.json")) != raw {
		t.Fatal("reused existing report directory")
	}
	other := filepath.Join(t.TempDir(), "other")
	out, err := reviewCommand(other, "--json")
	if err != nil || out != read(filepath.Join(other, "report.json")) {
		t.Fatal("JSON stdout mismatch", err)
	}
	var repeated coverage.Review
	if err := json.Unmarshal([]byte(out), &repeated); err != nil {
		t.Fatal(err)
	}
	repeated.Generated = r.Generated
	if !reflect.DeepEqual(r, repeated) {
		t.Fatal("unchanged inputs yielded different results")
	}

}

func TestCoverageReviewConflicts(t *testing.T) {
	for _, flags := range [][]string{{"--record", "build"}, {"--history-dir", "other"}, {"--interruptions"}} {
		dir := filepath.Join(t.TempDir(), "unexpected")
		if _, err := reviewCommand(dir, flags...); err == nil {
			t.Fatalf("accepted %q", flags)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("wrote files for %q", flags)
		}
	}
}

func TestCoverageReviewRejectsInvalidInputBeforeWriting(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "review")
	bad := filepath.Join(dir, "malformed.json")
	if err := os.WriteFile(bad, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	if err := exportReview(&stdout, reviewFixture+"policy.json", bad, out, false, false); err == nil {
		t.Fatal("accepted invalid observations")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) || stdout.Len() != 0 {
		t.Fatal("partial report on input failure")
	}
}

func TestCoverageReviewWriteFailureAndRetry(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "review")
	stop := errors.New("simulated write failure")
	err := publishReview(dir, func(stage string) error {
		if err := os.WriteFile(filepath.Join(stage, "report.txt"), []byte("partial"), 0600); err != nil {
			return err
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatal("partial report was visible at destination")
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatalf("write error lost: %v", err)
	}
	if entries, err := os.ReadDir(parent); err != nil || len(entries) > 0 {
		t.Fatalf("left partial export: %v, %v", entries, err)
	}
	if _, err := reviewCommand(dir); err != nil {
		t.Fatalf("retry: %v", err)
	}
	for _, name := range []string{"report.txt", "report.html", "report.json"} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || info.Size() == 0 {
			t.Fatalf("invalid retry output %s: %v", name, err)
		}
	}
}

func TestCoverageReviewPreservesEmptyDirectory(t *testing.T) {
	dir := t.TempDir()
	if _, err := reviewCommand(dir); err == nil {
		t.Fatal("replaced existing directory")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) > 0 {
		t.Fatalf("changed empty directory: %v %v", files, err)
	}
}

func TestCoverageReviewRejectsContradictions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "review")
	raw, err := reviewCommand(dir, "--json")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func(*coverage.Review)
		want   string
	}{
		{"pass marked skipped", func(r *coverage.Review) { r.Cases[0].Evidence = "skipped" }, "/cases/0"},
		{"inconclusive marked measured", func(r *coverage.Review) { r.Cases[5].Evidence = "measured" }, "/cases/5"},
		{"missing marked skipped", func(r *coverage.Review) { r.Cases[3].Evidence = "skipped" }, "/cases/3"},
		{"skip marked untested", func(r *coverage.Review) { r.Cases[4].Evidence = "untested" }, "/cases/4"},
		{"wrong pass fail split", func(r *coverage.Review) { r.Counts.Failed--; r.Counts.Passed++ }, "case totals"},
		{"wrong conclusive count", func(r *coverage.Review) { r.Counts.Measured++ }, "case totals"},
		{"wrong service count", func(r *coverage.Review) { r.Permitted.Groups[0].Measured++ }, "permitted"},
		{"duplicate case", func(r *coverage.Review) { r.Cases[1].Result.ID = r.Cases[0].Result.ID }, "duplicate"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var r coverage.Review
			if err := json.Unmarshal([]byte(raw), &r); err != nil {
				t.Fatal(err)
			}
			test.change(&r)
			bad, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(t.TempDir(), "invalid.json")
			if err := os.WriteFile(file, bad, 0600); err != nil {
				t.Fatal(err)
			}
			err = schemaio.ValidateFile("../../schemas/coverage-review.v1.schema.json", file)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("wanted %q, got %v", test.want, err)
			}
		})
	}
}

func TestCoverageReviewDifferentDenominators(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.json")
	e := filepath.Join(dir, "observations.json")
	if err := os.WriteFile(p, []byte(`{"schema":"coverage-policy.v1","suite":"share","cases":[{"id":"preview","purpose":"link-preview","identity":"declared","expect":"served"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e, []byte(`{"schema":"coverage-observations.v1","suite":"share","source":"synthetic","observations":[{"id":"preview","purpose":"link-preview","identity":"declared","outcome":"served"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	var text bytes.Buffer
	dst := filepath.Join(dir, "review")
	if err := exportReview(&text, p, e, dst, false, false); err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile(filepath.Join(dst, "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), "Observed service outcomes · 1 of 1") || !strings.Contains(strings.Join(strings.Fields(text.String()), " "), "link-preview declared 1 1 0 1 0 0 0") {
		t.Fatal("missing observed service outcome for the inconclusive preview")
	}
	for _, output := range []string{text.String(), string(page)} {
		if !strings.Contains(output, "Conclusive policy verdicts · 0 of 1") || !strings.Contains(strings.ToLower(output), "observed service outcomes") || strings.Contains(strings.ToLower(output), "measured") {
			t.Errorf("ambiguous or missing denominator in report")
		}
	}
}

func TestCoverageReviewConcurrentDestination(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "review")
	err := publishReview(dir, func(stage string) error {
		// Another exporter finishes while this one is still writing.
		if err := os.Mkdir(dir, 0700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "report.txt"), []byte("first"), 0600); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(stage, "report.txt"), []byte("second"), 0600)
	})
	if err == nil {
		t.Fatal("second writer replaced completed export")
	}
	if data, err := os.ReadFile(filepath.Join(dir, "report.txt")); err != nil || string(data) != "first" {
		t.Fatalf("changed earlier report: %q %v", data, err)
	}
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 1 {
		t.Fatalf("staging directory not cleaned up: %v %v", entries, err)
	}
}
