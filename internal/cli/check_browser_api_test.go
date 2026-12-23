package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/sitecheck"
)

func TestBrowserAPIReportFormats(t *testing.T) {
	var zero uint32
	r := sitecheck.Result{Target: "https://example.test", Probes: []sitecheck.ProbeResult{{Probe: sitecheck.ProbeBrowser, Attempts: []sitecheck.Attempt{
		{BrowserAPI: []sitecheck.BrowserAPISnapshot{{Status: "reported", Rows: []sitecheck.BrowserAPICounter{{Script: "demo", API: "Document.title", Operation: "read", Count: &zero}}}, {Status: "unmonitored"}}},
		{BrowserAPI: []sitecheck.BrowserAPISnapshot{{Status: "unavailable"}}},
	}}}}
	report := checkReport{Results: []sitecheck.Result{r}}
	var terminal, html bytes.Buffer
	printCheck(&terminal, r)
	if err := checkHTML.Execute(&html, report); err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{terminal.String(), html.String(), checkMarkdown(report)} {
		for _, want := range []string{browserAPIHeading, "demo", "Document.title", "read", "0", "Scripts supplied no API counters on 1 page load.", "BotRange could not read API counters on 1 page load.", browserAPINote} {
			if !strings.Contains(output, want) {
				t.Errorf("missing %q in %s", want, output)
			}
		}
	}
	data, err := json.Marshal(report)
	if err != nil || !strings.Contains(string(data), `"count":0`) || !strings.Contains(string(data), `"browser_api_interactions":[`) {
		t.Fatalf("%s %v", data, err)
	}
	rows := browserAPIReport(r).Rows
	if len(rows) != 1 || rows[0].Count != "0" || rows[0].Load != "1" || rows[0].Attempt != "1" {
		t.Fatalf("%+v", rows)
	}
}

func TestBrowserAPIAllUnmonitored(t *testing.T) {
	p := sitecheck.ProbeResult{Probe: sitecheck.ProbeBrowser}
	for range 3 {
		p.Attempts = append(p.Attempts, sitecheck.Attempt{Outcome: sitecheck.Challenged, BrowserAPI: []sitecheck.BrowserAPISnapshot{{Status: "unmonitored"}, {Status: "unmonitored"}}})
	}
	r := sitecheck.Result{Probes: []sitecheck.ProbeResult{p}}
	report := checkReport{Results: []sitecheck.Result{r}}
	var terminal, html bytes.Buffer
	printCheck(&terminal, r)
	if err := checkHTML.Execute(&html, report); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{terminal.String(), html.String(), checkMarkdown(report)} {
		if !strings.Contains(out, "All 3 automated-browser attempts ended in a challenge after a retry. Scripts supplied no API counters on 6 page loads. BotRange could not determine which APIs the scripts used.") {
			t.Fatal(out)
		}
		for _, header := range []string{"ATTEMPT", "<th>Attempt</th>", "| Attempt |"} {
			if strings.Contains(out, header) {
				t.Errorf("unexpected empty table in %s", out)
			}
		}
	}
	data, err := json.Marshal(report)
	if err != nil || strings.Count(string(data), `"status":"unmonitored"`) != 6 {
		t.Fatalf("lost per-load coverage: %s %v", data, err)
	}
}
