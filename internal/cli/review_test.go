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
