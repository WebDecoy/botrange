package visitorfixture

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/coverage"
	"github.com/webdecoy/botrange/internal/sitecheck"
)

func saveVisits(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "visits.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReplayLocalVisitors(t *testing.T) {
	_, data, err := Run(t.Context(), Options{Order: []string{"preview", "uptime", "qa"}, NoBrowser: true})
	if err != nil {
		t.Fatal(err)
	}
	path := saveVisits(t, data)
	for _, tc := range []struct {
		name               string
		opts               Options
		sequence, response string
	}{
		{"fresh", Options{}, "same", "same"},
		{"regression", Options{BlockMonitor: true}, "same", "different"},
		{"reorder", Options{Order: []string{"uptime", "preview", "qa"}, NoBrowser: true}, "moved", "same"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, err := Replay(t.Context(), path, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			m, p, q := report.Results[0], report.Results[1], report.Results[2]
			if m.RecordedPosition != 2 || p.RecordedPosition != 1 || m.Sequence != tc.sequence || p.Sequence != tc.sequence || m.Response != tc.response || p.Response != "same" || p.Fresh.Status != "pass" {
				t.Fatalf("wrong replay %+v", report)
			}
			if q.Response != "unavailable" || q.Sequence != "unavailable" || q.FreshPosition != 0 || q.Fresh.Status != "untested" {
				t.Fatalf("missing browser credited: %+v", q)
			}
			if tc.opts.BlockMonitor && (m.Fresh.HTTPStatus != 403 || m.Recorded.HTTPStatus != 200 || m.Fresh.DetectorAction != "block") {
				t.Fatal(m)
			}
		})
	}
}

func TestReplayBrowserGapDoesNotReorderOtherVisits(t *testing.T) {
	_, data, err := Run(t.Context(), Options{NoBrowser: true})
	if err != nil {
		t.Fatal(err)
	}
	var e coverage.Evidence
	if err := json.Unmarshal(data, &e); err != nil {
		t.Fatal(err)
	}
	e.Unavailable = nil
	e.Observations = slices.Insert(e.Observations, 0, coverage.Observation{ID: "qa", Identity: "declared", Purpose: "qa-browser", Outcome: "served", HTTPStatus: 200, DetectorAction: "allow"})
	e.Observations[1].DetectorAction = ""
	data, err = json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	report, err := Replay(t.Context(), saveVisits(t, data), Options{NoBrowser: true})
	if err != nil {
		t.Fatal(err)
	}
	m, p, q := report.Results[0], report.Results[1], report.Results[2]
	if m.Sequence != "shifted" || p.Sequence != "shifted" || q.Sequence != "unavailable" || m.Response != "inconclusive" || p.Response != "same" || q.Response != "unavailable" {
		t.Fatal(report)
	}
}

func TestReplayRejectsOtherEvidenceAndOrders(t *testing.T) {
	_, data, err := Run(t.Context(), Options{NoBrowser: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(string(data), "synthetic", "owner", 1),
		strings.Replace(string(data), "declared", "verified", 1),
		strings.Replace(string(data), "visitors-v1", "visitors-v2", 1),
		strings.Replace(string(data), `"unavailable":{"qa":"browser_disabled"},`, "", 1),
		strings.Replace(string(data), `"observations":`, `"url":"private","observations":`, 1),
	} {
		if _, err := Replay(t.Context(), saveVisits(t, []byte(bad)), Options{NoBrowser: true}); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatalf("invalid recording: %v", err)
		}
	}
	for _, order := range [][]string{{}, {"preview", "uptime"}, {"qa", "qa", "preview"}, {"qa", "uptime", "other"}, {"preview", "qa", "uptime", "qa"}} {
		if _, data, err := Run(t.Context(), Options{Order: order, NoBrowser: true}); err == nil || data != nil {
			t.Fatalf("accepted %v", order)
		}
	}
}

func TestReplayDeclaredChrome(t *testing.T) {
	if os.Getenv("BOTRANGE_TEST_CHROME") != "1" {
		t.Skip("set BOTRANGE_TEST_CHROME=1 for Chrome replay")
	}
	opts := Options{Chrome: sitecheck.FindChrome(), Order: []string{"qa", "preview", "uptime"}}
	_, data, err := Run(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	report, err := Replay(t.Context(), saveVisits(t, data), Options{Chrome: opts.Chrome})
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range report.Results {
		if r.Sequence != "same" || r.Response != "same" || r.Fresh.Status != "pass" || r.FreshPosition != 3-i {
			t.Fatal(report)
		}
	}
}
