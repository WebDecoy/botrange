package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"strings"

	"github.com/webdecoy/botrange/internal/sitecheck"
)

// checkReport is the whole result of one check, as printed with --json and
// written with --output.
type checkReport struct {
	Schema           string             `json:"schema"`
	RequestsPerProbe int                `json:"requests_per_probe"`
	Results          []sitecheck.Result `json:"results"`
	Actions          *checkActions      `json:"actions,omitempty"`
	Summary          checkSummary       `json:"summary"`
	Notes            []string           `json:"notes"`
	Limitation       string             `json:"limitation"`
}

// checkSummary counts the pages checked by how they fared.
type checkSummary struct {
	Pages        int `json:"pages"`
	Exposed      int `json:"exposed"`
	Partial      int `json:"partial"`
	Protected    int `json:"protected"`
	Inconclusive int `json:"inconclusive"`
	NoPage       int `json:"no_page"`
	Unreachable  int `json:"unreachable"`
}

func summarizeCheck(results []sitecheck.Result) checkSummary {
	summary := checkSummary{Pages: len(results)}
	for _, result := range results {
		switch result.Exposure {
		case sitecheck.Exposed:
			summary.Exposed++
		case sitecheck.Partial:
			summary.Partial++
		case sitecheck.Protected:
			summary.Protected++
		case sitecheck.NoPage:
			summary.NoPage++
		case sitecheck.Unreachable:
			summary.Unreachable++
		default:
			summary.Inconclusive++
		}
	}
	return summary
}

func (s checkSummary) Sentence() string {
	parts := []string{}
	for _, part := range []struct {
		count int
		label string
	}{{s.Exposed, "exposed"}, {s.Partial, "partly protected"}, {s.Protected, "protected"}, {s.Inconclusive, "inconclusive"}, {s.NoPage, "with no page to check"}, {s.Unreachable, "did not answer"}} {
		if part.count > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", part.count, part.label))
		}
	}
	return fmt.Sprintf("%d pages checked: %s.", s.Pages, strings.Join(parts, ", "))
}

func checkReportFormat(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".html", ".htm":
		return "html", nil
	case ".md", ".markdown":
		return "markdown", nil
	case ".json":
		return "json", nil
	}
	return "", fmt.Errorf("--output must end in .html, .md or .json")
}

func writeCheckReport(path, format string, report checkReport) error {
	var data []byte
	var err error
	switch format {
	case "json":
		if data, err = json.MarshalIndent(report, "", "  "); err == nil {
			data = append(data, '\n')
		}
	case "markdown":
		data = []byte(checkMarkdown(report))
	default:
		var buffer bytes.Buffer
		err = checkHTML.Execute(&buffer, report)
		data = buffer.Bytes()
	}
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func checkMarkdown(report checkReport) string {
	cell := strings.NewReplacer("|", "\\|", "\n", " ").Replace
	var out strings.Builder
	out.WriteString("# BotRange check\n\n")
	if len(report.Results) > 1 {
		out.WriteString(report.Summary.Sentence() + "\n\n")
	}
	for _, result := range report.Results {
		out.WriteString("## " + cell(checkTitle(result)) + "\n\n")
		for _, detail := range checkDetails(result) {
			out.WriteString(detail + "\n\n")
		}
		if len(result.Probes) > 0 {
			out.WriteString("| Visitor | Got through | Answer |\n| --- | --- | --- |\n")
			for _, probe := range result.Probes {
				fmt.Fprintf(&out, "| %s | %s | %s |\n", probe.Probe.Name, checkCount(probe), cell(probe.Summary()))
			}
			out.WriteString("\n")
		}
		if api := browserAPIReport(result); api != nil {
			fmt.Fprintf(&out, "### %s\n\n", browserAPIHeading)
			if len(api.Rows) > 0 {
				out.WriteString("| Attempt | Load | Script | API | Operation | Count |\n| --- | --- | --- | --- | --- | --- |\n")
				for _, r := range api.Rows {
					fmt.Fprintf(&out, "| %s | %s | %s | %s | %s | %s |\n", r.Attempt, r.Load, r.Script, r.API, r.Operation, r.Count)
				}
				out.WriteString("\n")
			}
			out.WriteString(api.Summary + "\n\n")
		}
		out.WriteString(cell(checkVerdict(result)) + "\n\n")
	}
	if a := report.Actions; a != nil {
		fmt.Fprintf(&out, "## Application actions for %s\n\n", cell(a.Origin))
		out.WriteString("| Workflow | Outcome | Evidence |\n| --- | --- | --- |\n")
		for _, row := range a.Results {
			fmt.Fprintf(&out, "| %s | %s | %s |\n", row.Workflow, row.Outcome, row.Answer())
		}
		out.WriteString("\n")
	}
	for _, note := range report.Notes {
		out.WriteString(noteLine(note) + "\n\n")
	}
	out.WriteString(report.Limitation + "\n")
	return out.String()
}

var checkHTML = template.Must(template.New("check").Funcs(template.FuncMap{
	"apiReport": browserAPIReport, "apiHeading": func() string { return browserAPIHeading },
	"noteLine": noteLine,
	"title":    checkTitle, "details": checkDetails, "count": checkCount, "verdict": checkVerdict,
	"many": func(results []sitecheck.Result) bool { return len(results) > 1 },
}).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BotRange check</title>
<style>
:root{color-scheme:light dark;--text:#16181d;--muted:#5b6270;--line:#d9dde4;--page:#fff;--bad:#b3261e;--mid:#8a5a00;--good:#1a6b3c}
@media (prefers-color-scheme:dark){:root{--text:#e8eaee;--muted:#9aa3b2;--line:#333a46;--page:#111418;--bad:#ff8a80;--mid:#f0b840;--good:#6fd39a}}
body{margin:0 auto;max-width:52rem;padding:2rem 1rem;background:var(--page);color:var(--text);font:1rem/1.5 system-ui,sans-serif}
h1{font-size:1.5rem}h2{font-size:1rem;margin:2rem 0 .5rem;overflow-wrap:anywhere}
table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid var(--line);padding:.4rem .5rem;text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:.85rem}.verdict{font-weight:600}
.exposed{color:var(--bad)}.partial{color:var(--mid)}.protected{color:var(--good)}.muted{color:var(--muted)}
</style>
</head>
<body>
<h1>BotRange check</h1>
{{if many .Results}}<p>{{.Summary.Sentence}}</p>{{end}}
{{range .Results}}<h2>{{title .}}</h2>
{{range details .}}<p class="muted">{{.}}</p>
{{end}}{{if .Probes}}<table><thead><tr><th>Visitor</th><th>Got through</th><th>Answer</th></tr></thead><tbody>
{{range .Probes}}<tr><td>{{.Probe.Name}}</td><td>{{count .}}</td><td>{{.Summary}}</td></tr>
{{end}}</tbody></table>{{end}}
{{with apiReport .}}<h3>{{apiHeading}}</h3>
{{with .Rows}}
<table><thead><tr><th>Attempt</th><th>Load</th><th>Script</th><th>API</th><th>Operation</th><th>Count</th></tr></thead><tbody>
{{range .}}<tr><td>{{.Attempt}}</td><td>{{.Load}}</td><td>{{.Script}}</td><td>{{.API}}</td><td>{{.Operation}}</td><td>{{.Count}}</td></tr>{{end}}
</tbody></table>{{end}}<p class="muted">{{.Summary}}</p>{{end}}
<p class="verdict {{.Exposure}}">{{verdict .}}</p>
{{end}}{{with .Actions}}<h2>Application actions for {{.Origin}}</h2>
<table><thead><tr><th>Workflow</th><th>Outcome</th><th>Evidence</th></tr></thead><tbody>
{{range .Results}}<tr><td>{{.Workflow}}</td><td>{{.Outcome}}</td><td>{{.Answer}}</td></tr>
{{end}}</tbody></table>
{{end}}{{range .Notes}}<p class="muted">{{noteLine .}}</p>
{{end}}<p class="muted">{{.Limitation}}</p>
</body>
</html>
`))

// noteLine prints a note as a sentence. Notes are stored as fragments so the
// JSON report stays plain; every place a person reads one ends it with a period.
func noteLine(note string) string {
	if !strings.HasSuffix(note, ".") {
		note += "."
	}
	return "Note: " + note
}
