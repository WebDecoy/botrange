package coverage

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const monitor = `{"id":"ping","purpose":"monitor","identity":"verified","expect":"served"}`
const ping = `{"id":"ping","purpose":"monitor","identity":"verified","outcome":"served"}`

func plan(cases string) string {
	return `{"schema":"coverage-policy.v1","suite":"test-v1","cases":[` + cases + `]}`
}

func observed(entries string) string {
	return `{"schema":"coverage-observations.v1","source":"owner","suite":"test-v1","observations":[` + entries + `]}`
}

func run(t *testing.T, p, e string) (Report, error) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, blob string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(blob), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return EvaluateFiles(write("policy", p), write("evidence", e))
}

func TestCoverageJoinAndCounts(t *testing.T) {
	p := plan(monitor + `,
	{"id":"read","purpose":"user-retrieval","identity":"verified","expect":"served"},
	{"id":"train","purpose":"ai-training","identity":"verified","expect":"blocked"},
	{"id":"index","purpose":"ai-search","identity":"verified","expect":"served"}`)
	e := observed(`{"id":"index","purpose":"ai-search","identity":"unknown","outcome":"served"},
	{"id":"train","purpose":"ai-training","identity":"verified","outcome":"blocked"},` + strings.Replace(ping, "served", "challenged", 1))
	report, err := run(t, p, e)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != (Counts{Pass: 1, Fail: 1, Untested: 1, Inconclusive: 1}) || report.ServedControls != (Counts{Fail: 1, Untested: 1, Inconclusive: 1}) || report.Restrictions != (Counts{Pass: 1}) {
		t.Fatalf("wrong summary %+v", report)
	}
	for i, want := range []string{"fail", "untested", "pass", "inconclusive"} {
		if report.Results[i].Status != want {
			t.Errorf("case %d = %+v, want %s", i, report.Results[i], want)
		}
	}
}

func TestCoverageInvalidDocuments(t *testing.T) {
	p, e := plan(monitor), observed(ping)
	for _, tc := range []struct{ name, policy, evidence string }{
		{"empty plan", plan(""), e},
		{"duplicate case", plan(monitor + "," + monitor), e},
		{"duplicate evidence", p, observed(ping + "," + ping)},
		{"unplanned", p, strings.Replace(e, "ping", "other", 1)},
		{"wrong purpose", p, strings.Replace(e, "monitor", "ai-search", 1)},
		{"wrong revision", p, strings.Replace(e, "test-v1", "test-v2", 1)},
		{"unknown identity in policy", strings.Replace(p, "verified", "unknown", 1), e},
		{"unknown property", p, strings.Replace(e, `"outcome"`, `"private_value":"secret","outcome"`, 1)},
		{"duplicate key", p, strings.Replace(e, `"outcome"`, `"outcome":"blocked","outcome"`, 1)},
		{"null outcome", p, strings.Replace(e, `"served"`, "null", 1)},
		{"wrong type", p, strings.Replace(e, `"served"`, "true", 1)},
		{"trailing JSON", p, e + "{}"},
		{"unsupported policy", strings.Replace(p, ".v1", ".v2", 1), e},
		{"invalid source", p, strings.Replace(e, "owner", "private_value", 1)},
		{"invalid purpose", strings.Replace(p, "monitor", "other", 1), e},
		{"oversized", p, e + strings.Repeat(" ", maxBytes)},
		{"unexpected invitation", p, strings.Replace(e, `"outcome"`, `"invitation":{},"outcome"`, 1)},
		{"reader without comparison", strings.Replace(p, "monitor", "agent-reader", 1), strings.Replace(e, "monitor", "agent-reader", 1)},
		{"contradiction", plan(`{"id":"x","purpose":"agent-reader","identity":"declared","expect":"served","compare":{"context":{"item":"x","role":"a","revision":"a"},"required":["x"],"forbidden":["x"]}}`), observed("")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, err := run(t, tc.policy, tc.evidence)
			if err == nil || len(report.Results) != 0 || strings.Contains(err.Error(), "private_value") {
				t.Fatalf("report=%+v err=%v", report, err)
			}
		})
	}
}

func TestCoverageEvidenceLimits(t *testing.T) {
	for _, tc := range []struct{ name, identity, outcome, status string }{
		{"claimed", "declared", "served", "inconclusive"},
		{"unknown", "unknown", "blocked", "inconclusive"},
		{"unmeasured", "verified", "unknown", "inconclusive"},
		{"allowed", "verified", "served", "pass"},
		{"denied", "verified", "blocked", "fail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := run(t, plan(monitor), observed(strings.NewReplacer("verified", tc.identity, "served", tc.outcome).Replace(ping)))
			if err != nil || r.Results[0].Status != tc.status {
				t.Fatalf("%+v %v", r, err)
			}
		})
	}
}

func TestInvitation(t *testing.T) {
	yes, no := true, false
	for _, purpose := range []string{"link-preview", "email-scanner"} {
		r := rule{Purpose: purpose, Identity: "declared", Expect: "served"}
		for _, tc := range []struct {
			inv            Invitation
			status, reason string
		}{
			{Invitation{&no, &no, &yes}, "pass", ""},
			{Invitation{}, "inconclusive", "incomplete_invitation"},
			{Invitation{&no, &no, nil}, "inconclusive", "incomplete_invitation"},
			{Invitation{nil, &yes, nil}, "fail", "invitation_consumed"},
			{Invitation{&yes, &no, &yes}, "fail", "session_created"},
			{Invitation{&no, &no, &no}, "fail", "confirmation_failed"},
		} {
			got := evaluate(r, Observation{ID: "test", Identity: "declared", Outcome: "served", Invitation: tc.inv})
			if got.Status != tc.status || (tc.reason != "" && !slices.Contains(got.Reasons, tc.reason)) {
				t.Errorf("%s %+v, got %+v", purpose, tc, got)
			}
		}
	}
}

func TestContentComparison(t *testing.T) {
	ctx := viewContext{"ticket", "guest", "r1"}
	r := rule{Purpose: "agent-reader", Identity: "verified", Expect: "served", Compare: &comparison{ctx, []string{"unit"}, []string{"private"}}}
	good := &view{ctx, map[string]string{"unit": "seat"}}
	for _, tc := range []struct {
		name           string
		html, md       *view
		status, reason string
	}{
		{"equal", good, good, "pass", ""},
		{"absent", good, nil, "inconclusive", "markdown.missing_view"},
		{"empty", good, &view{ctx, map[string]string{}}, "fail", "markdown.missing.unit"},
		{"changed", good, &view{ctx, map[string]string{"unit": "row"}}, "fail", "different.unit"},
		{"wrong item", good, &view{viewContext{"other", "guest", "r1"}, good.Facts}, "inconclusive", "markdown.context_mismatch"},
		{"wrong role", &view{viewContext{"ticket", "staff", "r1"}, good.Facts}, good, "inconclusive", "html.context_mismatch"},
		{"stale", good, &view{viewContext{"ticket", "guest", "r2"}, good.Facts}, "inconclusive", "markdown.context_mismatch"},
		{"failure survives missing view", &view{ctx, map[string]string{"unit": "seat", "private": "x"}}, nil, "fail", "html.forbidden.private"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluate(r, Observation{ID: "test", Identity: "verified", Outcome: "served", HTML: tc.html, Markdown: tc.md})
			if got.Status != tc.status || (tc.reason != "" && !slices.Contains(got.Reasons, tc.reason)) {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestVisitorEvidenceValidation(t *testing.T) {
	p := plan(`{"id":"qa","purpose":"qa-browser","identity":"declared","expect":"served"}`)
	entry := `{"id":"qa","purpose":"qa-browser","identity":"declared","outcome":"served"}`
	for _, s := range []string{
		strings.Replace(observed(entry), `"outcome"`, `"http_status":600,"outcome"`, 1),
		strings.Replace(observed(entry), `"outcome"`, `"detector_action":"private","outcome"`, 1),
		strings.Replace(observed(entry), `"observations"`, `"unavailable":{"qa":"browser_disabled"},"observations"`, 1),
		strings.Replace(observed(""), `"observations"`, `"unavailable":{"qa":"private"},"observations"`, 1),
		strings.Replace(observed(""), `"observations"`, `"unavailable":{"other":"browser_disabled"},"observations"`, 1),
	} {
		if _, err := run(t, p, s); err == nil || strings.Contains(err.Error(), "private") {
			t.Errorf("accepted or leaked invalid observation %s, err=%v", s, err)
		}
	}
	noMonitor := strings.Replace(observed(""), `"observations"`, `"unavailable":{"ping":"browser_disabled"},"observations"`, 1)
	if _, err := run(t, plan(monitor), noMonitor); err == nil {
		t.Fatal("accepted browser skip for a monitor")
	}
}
