package coverage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReviewMissingBrowserAndMixedEvidence(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.json")
	e := filepath.Join(dir, "evidence.json")
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(p, plan(`{"id":"browser","purpose":"qa-browser","identity":"declared","expect":"served"},{"id":"mail","purpose":"email-scanner","identity":"declared","expect":"served"}`))
	for _, reason := range []string{"browser_not_found", "browser_start_failed", "browser_disabled"} {
		write(e, `{"schema":"coverage-observations.v1","suite":"test-v1","source":"owner","unavailable":{"browser":"`+reason+`"},"observations":[{"id":"mail","purpose":"email-scanner","identity":"declared","outcome":"unknown","invitation":{"consumed":true}}]}`)
		r, err := ReviewFiles(p, e, "test")
		if err != nil {
			t.Fatal(err)
		}
		c := r.Counts
		if c.Measured != 1 || c.Failed != 1 || c.Inconclusive != 0 || c.Skipped+c.Untested != 1 || (c.Skipped == 1) != (reason == "browser_disabled") {
			t.Fatal(reason, c)
		}
		msg := r.Cases[1].Explanation
		if !strings.Contains(msg, "unknown") || !strings.Contains(msg, "incomplete") || !strings.Contains(msg, "consumed") {
			t.Fatal(msg)
		}
	}
}

func TestReviewOmitsFactValues(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.json")
	e := filepath.Join(dir, "evidence.json")
	const context = `{"item":"ticket","role":"guest","revision":"r1"}`
	policy := plan(`{"id":"catalog","purpose":"agent-reader","identity":"verified","expect":"served","compare":{"context":` + context + `,"required":["price","unit"],"forbidden":["note"]}}`)
	evidence := observed(`{"id":"catalog","purpose":"agent-reader","identity":"verified","outcome":"served","html":{"context":` + context + `,"facts":{"price":"privateamount","unit":"seat"}},"markdown":{"context":` + context + `,"facts":{"price":"differentamount","note":"privatetext"}}}`)
	if err := os.WriteFile(p, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e, []byte(evidence), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := ReviewFiles(p, e, "test")
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(r)
	if err != nil || strings.Contains(string(data), "private") || strings.Contains(string(data), "differentamount") {
		t.Fatal("unexpected raw fact in report", err)
	}
	for _, want := range []string{"disagree on price", "lacks the required field unit", "includes the prohibited field note"} {
		if !strings.Contains(r.Cases[0].Explanation, want) {
			t.Fatal(r.Cases[0])
		}
	}
}
