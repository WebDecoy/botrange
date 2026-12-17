package visitorfixture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/webdecoy/botrange/internal/coverage"
	"github.com/webdecoy/botrange/internal/sitecheck"
)

func TestLocalVisitors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		opts   Options
		reason string
	}{
		{"disabled", Options{NoBrowser: true}, "browser_disabled"},
		{"missing", Options{}, "browser_not_found"},
		{"startup", Options{Chrome: filepath.Join(t.TempDir(), "missing")}, "browser_start_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, data, err := Run(t.Context(), tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if report.Total != (coverage.Counts{Pass: 2, Untested: 1}) || report.Source != "synthetic" {
				t.Fatalf("unexpected report %+v", report)
			}
			for _, r := range report.Results[:2] {
				if r.Status != "pass" || r.HTTPStatus != 200 || r.DetectorAction != "allow" || r.ObservedIdentity != "declared" {
					t.Fatalf("bad visit %+v", r)
				}
			}
			qa := report.Results[2]
			if qa.ID != "qa" || qa.Status != "untested" || qa.Outcome != "" || qa.HTTPStatus != 0 || qa.DetectorAction != "" || !reflect.DeepEqual(qa.Reasons, []string{tc.reason}) {
				t.Fatalf("missing browser given a verdict %+v", qa)
			}
			var e coverage.Evidence
			if err := json.Unmarshal(data, &e); err != nil {
				t.Fatal(err)
			}
			if len(e.Observations) != 2 {
				t.Fatalf("wrong observation count: %s", data)
			}
			i := e.Observations[1].Invitation
			if i.SessionCreated == nil || *i.SessionCreated || i.Consumed == nil || *i.Consumed || i.UserConfirmed == nil || !*i.UserConfirmed {
				t.Fatalf("preview did not preserve the link: %s", data)
			}
			for _, private := range []string{"127.0.0.1", "http://", "X-BotRange", "BotRange preview", "<script>", "/confirm", "/health"} {
				if bytes.Contains(data, []byte(private)) {
					t.Fatalf("unexpected raw content: %s", data)
				}
			}
		})
	}
}

func TestMonitorRegression(t *testing.T) {
	testMonitor(t, Options{NoBrowser: true})
}

func TestDeclaredChrome(t *testing.T) {
	if os.Getenv("BOTRANGE_TEST_CHROME") != "1" {
		t.Skip("set BOTRANGE_TEST_CHROME=1 to run the local Chrome fixture")
	}
	chrome := sitecheck.FindChrome()
	if chrome == "" {
		t.Fatal("Chrome required for this test")
	}
	testMonitor(t, Options{Chrome: chrome})
}

func testMonitor(t *testing.T, opts Options) {
	t.Helper()
	before, data, err := Run(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !opts.NoBrowser && (before.Total.Pass != 3 || before.Results[2].HTTPStatus != 200 || before.Results[2].DetectorAction != "allow") {
		t.Fatalf("QA visit failed: %+v", before)
	}
	opts.BlockMonitor = true
	after, _, err := Run(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	m := after.Results[0]
	if m.ID != "uptime" || m.Status != "fail" || m.Expect != "served" || m.Outcome != "blocked" || m.HTTPStatus != 403 || m.DetectorAction != "block" ||
		after.Total.Fail != 1 || before.Results[0].Status != "pass" || !reflect.DeepEqual(before.Results[1:], after.Results[1:]) {
		t.Fatalf("expected only the monitor to change: %+v / %+v", before, after)
	}
	verified := bytes.Replace(policy, []byte(`"identity": "declared"`), []byte(`"identity": "verified"`), 1)
	stricter, err := coverage.EvaluateJSON(verified, data)
	if err != nil || stricter.Results[0].Status != "inconclusive" || !reflect.DeepEqual(stricter.Results[0].Reasons, []string{"identity_mismatch"}) {
		t.Fatalf("a name cannot establish a verified identity: %v %+v", err, stricter)
	}
}

func TestFixtureRejectsUndeclaredAndRepeatedConfirmation(t *testing.T) {
	handler := new(fixture).handler("/test")
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/test/qa", 400}, {"GET", "/health", 404},
		{"POST", "/test/confirm", 204}, {"POST", "/test/confirm", 409},
	} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(tc.method, tc.path, nil))
		if recorder.Code != tc.status || recorder.Header().Get(decision) != "" {
			t.Fatalf("%s = %d, %v", tc.path, recorder.Code, recorder.Header())
		}
	}
}

func TestInsufficientEvidence(t *testing.T) {
	for _, tc := range []struct {
		code   int
		action string
		ready  bool
	}{
		{http.StatusForbidden, "", false}, {http.StatusOK, "allow", false}, {http.StatusBadGateway, "private", false},
	} {
		o := coverage.Observation{Outcome: "unknown"}
		observe(&o, tc.code, tc.action, tc.ready)
		if o.Outcome != "unknown" || o.DetectorAction == "private" {
			t.Fatalf("bad verdict %+v", o)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, data, err := Run(ctx, Options{NoBrowser: true}); !errors.Is(err, context.Canceled) || len(data) != 0 {
		t.Fatalf("canceled run produced evidence %s %v", data, err)
	}
}
