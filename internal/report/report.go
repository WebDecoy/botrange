package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"strconv"

	"github.com/webdecoy/botrange/internal/model"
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
		Replays     []replayView
		OWASP       []scoring.OWASPEvidence
		Registry    scoring.OWASPRegistryMetadata
		Verified    scoring.VerifiedAgentMetrics
		Discovery   *model.DiscoveryPlan
		Diff        *scoring.ReleaseDiff
	}{Title: "BotRange report", RunID: report.RunID, Coverage: report.Coverage, JSON: string(data), Limitations: report.Limitations, Replays: replayCommands(report), OWASP: report.OWASPEvidence, Registry: report.OWASPRegistry, Verified: report.VerifiedAgents, Discovery: report.Discovery, Diff: report.Diff}
	if report.WorstFinding != nil {
		view.Worst = report.WorstFinding.Summary
	} else {
		view.Worst = "No observed miss. Review unavailable, failed, skipped, and below-minimum cells before drawing conclusions."
	}
	return page.Execute(file, view)
}

type replayView struct {
	Fingerprint string
	Command     string
}

func replayCommands(report scoring.Report) []replayView {
	commands := make([]replayView, 0, len(report.Findings))
	for _, finding := range report.Findings {
		path := ""
		for _, item := range finding.Evidence {
			if item.Kind == "finding-private" {
				path = item.Path
				break
			}
			if path == "" && item.Kind == "finding-shareable" {
				path = item.Path
			}
		}
		if path != "" {
			commands = append(commands, replayView{Fingerprint: finding.Fingerprint, Command: "botrange replay " + strconv.Quote(path)})
		}
	}
	return commands
}

var page = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Title}}</title></head>
<body><main><h1>{{.Title}}</h1><p>Run <code>{{.RunID}}</code></p><h2>Worst finding</h2><p>{{.Worst}}</p><h2>Coverage</h2><table><tr><th>Planned</th><th>Executed</th><th>Observed</th><th>Unavailable</th><th>Not applicable</th><th>Skipped</th><th>Errors</th><th>Invalid</th><th>Missing</th></tr><tr><td>{{.Coverage.Planned}}</td><td>{{.Coverage.Executed}}</td><td>{{.Coverage.Observed}}</td><td>{{.Coverage.Unavailable}}</td><td>{{.Coverage.NotApplicable}}</td><td>{{.Coverage.Skipped}}</td><td>{{.Coverage.AdapterError}} adapter, {{.Coverage.TargetError}} target</td><td>{{.Coverage.InvalidRun}}</td><td>{{.Coverage.Missing}}</td></tr></table>{{with .Discovery}}<h2>Discovery route coverage</h2><p>Non-scoring: <code>{{.NonScoring}}</code>. Observed routes: {{.ObservedRoutes}}. Supplied routes: {{.SuppliedRoutes}}.</p><table><tr><th>Selector</th><th>State</th><th>Matched routes</th><th>Reason</th></tr>{{range .Selectors}}<tr><td>{{.Selector}}</td><td>{{.State}}</td><td>{{len .MatchedRoutes}}</td><td>{{.Reason}}</td></tr>{{end}}</table>{{end}}<h2>Verified agents</h2><p>Recognition: <code>{{.Verified.RecognitionRate.State}}</code>, {{.Verified.RecognitionRate.Numerator}} / {{.Verified.RecognitionRate.Denominator}}. Baseline cells: {{.Verified.BaselineCells}}. Hostile action cells: {{.Verified.HostileActionCells}}.</p><p>{{.Verified.Limitation}}</p><ul>{{range $action, $count := .Verified.PolicyActions}}<li>{{$action}}: {{$count}}</li>{{end}}</ul>{{with .Diff}}<h2>Release diff</h2><p>Baseline <code>{{.BaselineRunID}}</code>. Comparable: <code>{{.Comparable}}</code>. New {{.New}}, fixed {{.Fixed}}, unchanged {{.Unchanged}}, unavailable {{.Unavailable}}.</p>{{if .Reasons}}<ul>{{range .Reasons}}<li>{{.}}</li>{{end}}</ul>{{end}}<table><tr><th>State</th><th>Scenario</th><th>Route selector</th><th>Severity</th><th>Summary</th></tr>{{range .Entries}}<tr><td>{{.State}}</td><td>{{.ScenarioID}}</td><td>{{.RouteSelector}}</td><td>{{.Severity}}</td><td>{{.Summary}}{{if .Reason}}: {{.Reason}}{{end}}</td></tr>{{end}}</table>{{end}}{{if .OWASP}}<h2>OWASP evidence view</h2><p>Registry <code>{{.Registry.Schema}}</code> version <code>{{.Registry.Version}}</code>, SHA-256 <code>{{.Registry.SHA256}}</code>. ASVS <code>{{.Registry.ASVSVersion}}</code>, API Security <code>{{.Registry.APISecurityVersion}}</code>, OAT ontology <code>{{.Registry.OATOntologyVersion}}</code>. Independent review: <code>{{.Registry.IndependentReview}}</code>.</p><p>Scenario evidence only. This does not establish application-wide compliance or exposure.</p><table><tr><th>OAT</th><th>State</th><th>Observed</th><th>Not applicable</th><th>Untested</th><th>Related references</th></tr>{{range .OWASP}}<tr><td>{{.OAT}}</td><td>{{.State}}</td><td>{{.Observed}} / {{.Planned}}</td><td>{{.NotApplicable}}</td><td>{{.Untested}}</td><td>{{range .ASVS}}<code>{{.}}</code> {{end}}{{range .APISecurityTop10}}<code>{{.}}</code> {{end}}{{range .RelatedReferences}}<code>{{.}}</code> {{end}}</td></tr>{{end}}</table>{{end}}{{if .Replays}}<h2>Replay findings</h2><p>Copy a command below. This report never launches a local process.</p><ul>{{range .Replays}}<li><code>{{.Fingerprint}}</code>: <code>{{.Command}}</code></li>{{end}}</ul>{{end}}<h2>Limitations</h2><ul>{{range .Limitations}}<li>{{.}}</li>{{end}}</ul><h2>Complete report.v1 JSON</h2><pre>{{.JSON}}</pre></main></body></html>`))

var _ = fmt.Sprintf
