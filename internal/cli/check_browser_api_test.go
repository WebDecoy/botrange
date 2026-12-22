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
		for _, want := range []string{browserAPIHeading, "demo", "Document.title", "read", "0", "unmonitored", "unavailable", browserAPINote} {
			if !strings.Contains(output, want) {
				t.Errorf("missing %q in %s", want, output)
			}
		}
	}
	data, err := json.Marshal(report)
	if err != nil || !strings.Contains(string(data), `"count":0`) || !strings.Contains(string(data), `"browser_api_interactions":[`) {
		t.Fatalf("%s %v", data, err)
	}
	rows := browserAPIRows(r)
	if len(rows) != 3 || rows[0].Count != "0" || rows[1].Load != "2" || rows[2].Attempt != "2" {
		t.Fatalf("%+v", rows)
	}
}
