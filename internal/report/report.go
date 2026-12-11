package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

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
		OAT         []scoring.OATMetrics
		Strata      []scoring.AttackStratumMetrics
		Cells       []scoring.CellMatrixEntry
		Baseline    scoring.BaselineMetrics
		JSON        string
		Limitations []string
		Replays     []replayView
		OWASP       []scoring.OWASPEvidence
		Registry    scoring.OWASPRegistryMetadata
		Verified    scoring.VerifiedAgentMetrics
		Discovery   *model.DiscoveryPlan
		Diff        *scoring.ReleaseDiff
	}{Title: "BotRange report", RunID: report.RunID, Coverage: report.Coverage, OAT: report.OAT, Strata: report.AttackStrata, Cells: report.CellMatrix, Baseline: report.LegitimateBaseline, JSON: string(data), Limitations: report.Limitations, Replays: replayCommands(report), OWASP: report.OWASPEvidence, Registry: report.OWASPRegistry, Verified: report.VerifiedAgents, Discovery: report.Discovery, Diff: report.Diff}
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

var page = template.Must(template.New("report").Funcs(template.FuncMap{
	"metric":    metricSummary,
	"coverage":  coverageSummary,
	"condition": conditionSummary,
	"effects":   effectSummary,
	"trials":    trialSummary,
	"oats":      func(values []string) string { return strings.Join(values, ", ") },
}).Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Title}}</title></head>
<body><main>
<h1>{{.Title}}</h1><p>Run <code>{{.RunID}}</code></p>
<h2>Worst finding</h2><p>{{.Worst}}</p>
<h2>Coverage</h2><table><tr><th>Planned</th><th>Executed</th><th>Observed</th><th>Unavailable</th><th>Not applicable</th><th>Skipped</th><th>Errors</th><th>Invalid</th><th>Missing</th></tr><tr><td>{{.Coverage.Planned}}</td><td>{{.Coverage.Executed}}</td><td>{{.Coverage.Observed}}</td><td>{{.Coverage.Unavailable}}</td><td>{{.Coverage.NotApplicable}}</td><td>{{.Coverage.Skipped}}</td><td>{{.Coverage.AdapterError}} adapter, {{.Coverage.TargetError}} target</td><td>{{.Coverage.InvalidRun}}</td><td>{{.Coverage.Missing}}</td></tr></table>
<h2>Component metrics by OAT</h2><table><tr><th>OAT</th><th>Coverage</th><th>Classification</th><th>Mitigation</th><th>Business effects</th><th>Median requests</th><th>Median latency ms</th></tr>{{range .OAT}}<tr><td>{{.OAT}}</td><td>{{coverage .Coverage}}</td><td>{{metric .ClassificationRate}}</td><td>{{metric .MitigationRate}}</td><td>{{effects .BusinessEffects}}</td><td>{{with .MedianRequestsToVerdict}}{{.}}{{else}}unavailable{{end}}</td><td>{{with .MedianVerdictLatencyMillis}}{{.}}{{else}}unavailable{{end}}</td></tr>{{end}}</table>
<h2>Attack metrics by complete dimension stratum</h2><p>Each row keeps scenario, runtime, controller, identity, condition, posture, label mode and route separate. Below-minimum rows remain unavailable. Trial distributions stay visible for R3 and model-driven strata.</p><table><tr><th>OAT</th><th>Scenario</th><th>Route</th><th>Runtime</th><th>Controller</th><th>Identity</th><th>Condition</th><th>Posture</th><th>Label</th><th>Coverage</th><th>Classification</th><th>Mitigation</th><th>Business effects</th><th>Trials</th></tr>{{range .Strata}}<tr><td>{{.OAT}}</td><td>{{.ScenarioID}} v{{.ScenarioVersion}}</td><td>{{.RouteSelector}}</td><td>{{.Runtime}}</td><td>{{.Controller}}</td><td>{{.Identity}}</td><td>{{condition .Condition}}</td><td>{{.Posture}}</td><td>{{.LabelMode}}</td><td>{{coverage .Coverage}}</td><td>{{metric .ClassificationRate}}</td><td>{{metric .MitigationRate}}</td><td>{{effects .BusinessEffects}}</td><td>{{trials .TrialOutcomes}}</td></tr>{{end}}</table>
<h2>Complete planned cell matrix</h2><p>Every manifest cell appears once. Missing and unavailable results are retained with their reasons.</p><table><tr><th>Cell</th><th>Run set and trial</th><th>Kind</th><th>Scenario and OAT</th><th>Runtime</th><th>Controller</th><th>Identity</th><th>Condition</th><th>Posture</th><th>Label</th><th>Plan</th><th>Outcome</th><th>Classification</th><th>Identity outcome</th><th>Action</th><th>Business effect</th><th>Traffic</th><th>Reset</th></tr>{{range .Cells}}<tr><td><code>{{.CellID}}</code></td><td><code>{{.RunSetID}}</code>; {{.Trial}}</td><td>{{.Kind}}{{with .CorpusStratum}}: {{.}}{{end}}</td><td>{{.ScenarioID}} v{{.ScenarioVersion}}; {{oats .OAT}}{{with .RouteSelector}}; {{.}}{{end}}</td><td>{{.Runtime}}</td><td>{{.Controller}}</td><td>{{.Identity}}</td><td>{{condition .Condition}}</td><td>{{.Posture}}</td><td>{{.LabelMode}}</td><td>{{.PlanState}}{{with .PlanReason}}: {{.}}{{end}}</td><td>{{.Outcome.State}}{{with .Outcome.Reason}}: {{.}}{{end}}</td><td>{{.Outcome.Classification}}</td><td>{{.Outcome.Identity}}</td><td>{{.Outcome.Action}}</td><td>{{.Outcome.BusinessEffect}}</td><td>{{.Outcome.Requests}} requests; {{.Outcome.Bytes}} bytes; {{.Outcome.Mutations}} mutations</td><td>{{.Outcome.StateReset}}{{with .Outcome.StateResetReason}}: {{.}}{{end}}</td></tr>{{end}}</table>
<h2>Legitimate automated baseline</h2><p>False-positive rate: {{metric .Baseline.FalsePositiveRate}}.</p><p>{{.Baseline.Limitation}}</p><table><tr><th>Stratum</th><th>False-positive rate</th></tr>{{range $stratum, $value := .Baseline.ByStratum}}<tr><td>{{$stratum}}</td><td>{{metric $value}}</td></tr>{{end}}</table>
{{with .Discovery}}<h2>Discovery route coverage</h2><p>Non-scoring: <code>{{.NonScoring}}</code>. Observed routes: {{.ObservedRoutes}}. Supplied routes: {{.SuppliedRoutes}}.</p><table><tr><th>Selector</th><th>State</th><th>Matched routes</th><th>Reason</th></tr>{{range .Selectors}}<tr><td>{{.Selector}}</td><td>{{.State}}</td><td>{{len .MatchedRoutes}}</td><td>{{.Reason}}</td></tr>{{end}}</table>{{end}}
<h2>Verified agents</h2><p>Recognition: {{metric .Verified.RecognitionRate}}. Baseline cells: {{.Verified.BaselineCells}}. Hostile action cells: {{.Verified.HostileActionCells}}.</p><p>{{.Verified.Limitation}}</p><ul>{{range $action, $count := .Verified.PolicyActions}}<li>{{$action}}: {{$count}}</li>{{end}}</ul>
{{with .Diff}}<h2>Release diff</h2><p>Baseline <code>{{.BaselineRunID}}</code>. Comparison axis <code>{{.Comparison.Axis}}</code>{{with .Comparison.BaselineValue}}, from <code>{{.}}</code> to <code>{{$.Diff.Comparison.CurrentValue}}</code>{{end}}. Comparable: <code>{{.Comparable}}</code>. New {{.New}}, fixed {{.Fixed}}, unchanged {{.Unchanged}}, unavailable {{.Unavailable}}.</p>{{if .Reasons}}<ul>{{range .Reasons}}<li>{{.}}</li>{{end}}</ul>{{end}}<table><tr><th>State</th><th>Scenario</th><th>Route selector</th><th>Severity</th><th>Summary</th></tr>{{range .Entries}}<tr><td>{{.State}}</td><td>{{.ScenarioID}}</td><td>{{.RouteSelector}}</td><td>{{.Severity}}</td><td>{{.Summary}}{{if .Reason}}: {{.Reason}}{{end}}</td></tr>{{end}}</table>{{end}}
{{if .OWASP}}<h2>OWASP evidence view</h2><p>Registry <code>{{.Registry.Schema}}</code> version <code>{{.Registry.Version}}</code>, SHA-256 <code>{{.Registry.SHA256}}</code>. ASVS <code>{{.Registry.ASVSVersion}}</code>, API Security <code>{{.Registry.APISecurityVersion}}</code>, OAT ontology <code>{{.Registry.OATOntologyVersion}}</code>. Independent review: <code>{{.Registry.IndependentReview}}</code>.</p><p>Scenario evidence only. This does not establish application-wide compliance or exposure.</p><table><tr><th>OAT</th><th>State</th><th>Observed</th><th>Not applicable</th><th>Untested</th><th>Related references</th></tr>{{range .OWASP}}<tr><td>{{.OAT}}</td><td>{{.State}}</td><td>{{.Observed}} / {{.Planned}}</td><td>{{.NotApplicable}}</td><td>{{.Untested}}</td><td>{{range .ASVS}}<code>{{.}}</code> {{end}}{{range .APISecurityTop10}}<code>{{.}}</code> {{end}}{{range .RelatedReferences}}<code>{{.}}</code> {{end}}</td></tr>{{end}}</table>{{end}}
{{if .Replays}}<h2>Replay findings</h2><p>Copy a command below. This report never launches a local process.</p><ul>{{range .Replays}}<li><code>{{.Fingerprint}}</code>: <code>{{.Command}}</code></li>{{end}}</ul>{{end}}
<h2>Limitations</h2><ul>{{range .Limitations}}<li>{{.}}</li>{{end}}</ul><h2>Complete report.v1 JSON</h2><pre>{{.JSON}}</pre>
</main></body></html>`))

func metricSummary(value scoring.Metric) string {
	if value.State != "observed" || value.Value == nil {
		if value.Reason != "" {
			return fmt.Sprintf("%s: %d/%d; %s", value.State, value.Numerator, value.Denominator, value.Reason)
		}
		return fmt.Sprintf("%s: %d/%d", value.State, value.Numerator, value.Denominator)
	}
	if value.Interval == nil {
		return fmt.Sprintf("observed: %d/%d = %.3f; interval unavailable", value.Numerator, value.Denominator, *value.Value)
	}
	return fmt.Sprintf("observed: %d/%d = %.3f; %s %.0f%% CI %.3f to %.3f", value.Numerator, value.Denominator, *value.Value, value.Interval.Method, value.Interval.Confidence*100, value.Interval.Lower, value.Interval.Upper)
}

func coverageSummary(value scoring.Coverage) string {
	return fmt.Sprintf("%d/%d observed; %d unavailable; %d not applicable; %d skipped; %d adapter errors; %d target errors; %d invalid; %d missing", value.Observed, value.Planned, value.Unavailable, value.NotApplicable, value.Skipped, value.AdapterError, value.TargetError, value.InvalidRun, value.Missing)
}

func conditionSummary(value model.Condition) string {
	return fmt.Sprintf("%s; pace=%d ms; concurrency=%d; network=%s; fingerprint=%s", value.ID, value.PacingMillis, value.Concurrency, value.NetworkClass, value.Fingerprint)
}

func effectSummary(values map[string]int) string {
	parts := make([]string, 0, 4)
	for _, key := range []string{"completed", "partially_completed", "prevented", "unobserved"} {
		if count := values[key]; count > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", key, count))
		}
	}
	if len(parts) == 0 {
		return "none observed"
	}
	return strings.Join(parts, ", ")
}

func trialSummary(values []scoring.TrialOutcome) string {
	if len(values) == 0 {
		return "none"
	}
	states := map[string]int{}
	classifications := map[string]int{}
	actions := map[string]int{}
	for _, value := range values {
		states[value.State]++
		classifications[value.Classification]++
		actions[value.Action]++
	}
	return fmt.Sprintf("%d trials; states %s; classifications %s; actions %s", len(values), countSummary(states), countSummary(classifications), countSummary(actions))
}

func countSummary(values map[string]int) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", key, values[key]))
	}
	return strings.Join(parts, ", ")
}
