package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"

	"github.com/webdecoy/botrange/internal/scoring"
)

func WriteJSON(path string, report scoring.Report) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o640)
}

func WriteHTML(path string, report scoring.Report) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer file.Close()
	view := struct {
		Title       string
		RunID       string
		Worst       string
		Coverage    scoring.Coverage
		JSON        string
		Limitations []string
	}{Title: "BotRange report", RunID: report.RunID, Coverage: report.Coverage, JSON: string(data), Limitations: report.Limitations}
	if report.WorstFinding != nil {
		view.Worst = report.WorstFinding.Summary
	} else {
		view.Worst = "No observed miss. Review unavailable, failed, skipped, and below-minimum cells before drawing conclusions."
	}
	return page.Execute(file, view)
}

var page = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Title}}</title></head>
<body><main><h1>{{.Title}}</h1><p>Run <code>{{.RunID}}</code></p><h2>Worst finding</h2><p>{{.Worst}}</p><h2>Coverage</h2><table><tr><th>Planned</th><th>Executed</th><th>Observed</th><th>Unavailable</th><th>Not applicable</th><th>Skipped</th><th>Errors</th><th>Invalid</th><th>Missing</th></tr><tr><td>{{.Coverage.Planned}}</td><td>{{.Coverage.Executed}}</td><td>{{.Coverage.Observed}}</td><td>{{.Coverage.Unavailable}}</td><td>{{.Coverage.NotApplicable}}</td><td>{{.Coverage.Skipped}}</td><td>{{.Coverage.AdapterError}} adapter, {{.Coverage.TargetError}} target</td><td>{{.Coverage.InvalidRun}}</td><td>{{.Coverage.Missing}}</td></tr></table><h2>Limitations</h2><ul>{{range .Limitations}}<li>{{.}}</li>{{end}}</ul><h2>Complete report.v1 JSON</h2><pre>{{.JSON}}</pre></main></body></html>`))

var _ = fmt.Sprintf
