package assessment

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"strings"
)

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

func WriteBundle(outputDir string, report Report) (string, string, error) {
	if err := Validate(report); err != nil {
		return "", "", err
	}
	jsonPath, htmlPath := filepath.Join(outputDir, "assessment.json"), filepath.Join(outputDir, "index.html")
	for _, path := range []string{jsonPath, htmlPath} {
		if _, err := os.Lstat(path); err == nil {
			return "", "", fmt.Errorf("refusing to overwrite %s", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", "", err
		}
	}
	if err := os.MkdirAll(outputDir, 0o750); err != nil {
		return "", "", err
	}
	if err := os.Mkdir(filepath.Join(outputDir, "evidence"), 0o750); err != nil {
		return "", "", err
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", "", err
	}
	if err := writeNew(jsonPath, append(data, '\n'), 0o640); err != nil {
		return "", "", err
	}
	for _, evidence := range report.Evidence {
		observations := []string{}
		for _, item := range report.Observations {
			if contains(item.EvidenceRefs, evidence.ID) {
				observations = append(observations, item.ID)
			}
		}
		for _, pair := range report.MatchedControls {
			if contains(pair.EvidenceRefs, evidence.ID) {
				observations = append(observations, pair.ReferenceID)
			}
		}
		summary := struct {
			Schema          string   `json:"schema"`
			ID              string   `json:"id"`
			Kind            string   `json:"kind"`
			SourceID        string   `json:"source_id"`
			SourceSHA256    string   `json:"source_sha256,omitempty"`
			Integrity       string   `json:"integrity"`
			ObservationRefs []string `json:"observation_refs"`
		}{Schema: "assessment-evidence-summary.v1", ID: evidence.ID, Kind: evidence.Kind, SourceID: evidence.SourceID, SourceSHA256: evidence.SourceSHA256, Integrity: evidence.Integrity, ObservationRefs: uniqueSorted(observations)}
		encoded, _ := json.MarshalIndent(summary, "", "  ")
		if err := writeNew(filepath.Join(outputDir, filepath.FromSlash(evidence.BundlePath)), append(encoded, '\n'), 0o640); err != nil {
			return "", "", err
		}
	}
	html, err := renderHTML(report)
	if err != nil {
		return "", "", err
	}
	if err := writeNew(htmlPath, html, 0o640); err != nil {
		return "", "", err
	}
	return jsonPath, htmlPath, nil
}

func renderHTML(report Report) ([]byte, error) {
	const page = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>BotRange assessment {{.AssessmentID}}</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:1120px;margin:0 auto;padding:2rem;color:#172033}h1,h2{line-height:1.2}.hero{border-left:6px solid #b7791f;background:#fff9e8;padding:1.2rem;margin-bottom:1.5rem}.count{font-size:1.1rem}.next{background:#eef5ff;padding:.8rem}table{border-collapse:collapse;width:100%;margin:.6rem 0 1.4rem}th,td{border:1px solid #ccd3dc;padding:.45rem;text-align:left;vertical-align:top}code{overflow-wrap:anywhere}.bad{color:#9b1c1c}.good{color:#166534}.muted{color:#52606d}.queue{border-left:4px solid #64748b;padding-left:1rem}a{color:#164e9b}@media print{body{max-width:none}.hero{break-inside:avoid}}</style></head><body>
<main><section class="hero"><h1>{{.Headline.Title}}</h1><p class="count">{{.Headline.Summary}}</p><p><strong>Automation effectiveness:</strong> {{.Headline.Effectiveness}}</p><p class="next"><strong>Next action</strong> · {{.Headline.NextAction}}</p></section>
<p class="muted">Assessment <code>{{.AssessmentID}}</code> · execution {{.Coverage.Execution}} · target revision {{if .Target.Revision}}<code>{{.Target.Revision}}</code>{{else}}unknown{{end}}</p>
<h2>Coverage</h2><table><thead><tr><th>Dimension</th><th>Result</th><th>Meaning</th></tr></thead><tbody><tr><td>Protected workflows</td><td>{{.Coverage.Workflows.Observed}}{{if .Coverage.Workflows.TotalKnown}} / {{deref .Coverage.Workflows.Total}} ({{deref .Coverage.Workflows.Percent}}%){{else}} · total unknown{{end}}</td><td>{{.Coverage.Workflows.Explanation}}</td></tr><tr><td>Routes</td><td>{{.Coverage.Routes.Observed}} observed</td><td>{{.Coverage.Routes.Explanation}}</td></tr><tr><td>Detector evidence</td><td>{{.Coverage.Detector.Observed}} explicit</td><td>{{.Coverage.Detector.Explanation}}</td></tr></tbody></table>
{{if .IntegrityErrors}}<h2 class="bad">Integrity errors</h2><ul>{{range .IntegrityErrors}}<li>{{.}}</li>{{end}}</ul>{{end}}
<h2>Business workflows</h2>{{if .Workflows}}<table><thead><tr><th>Operation</th><th>Owner</th><th>Policy expectation</th><th>Observed</th><th>State and reason</th></tr></thead><tbody>{{range .Workflows}}<tr><td><code>{{.ID}}</code><br>{{.Objective}}</td><td>{{.Owner}}</td><td>{{.ExpectedOutcome}} ({{.ExpectationSource}})</td><td>{{.ObservedOutcome}}</td><td>{{.State}} · {{.Reason}}</td></tr>{{end}}</tbody></table>{{else}}<p>No intended workflow set was supplied. Route or scenario names were not used as a workflow denominator.</p>{{end}}
{{if .MatchedControls}}<h2>Matched synthetic controls</h2><p>These pairs show observed outcomes only. They cannot establish cause or estimate human false positives.</p>{{range .MatchedControls}}<article><strong>{{.WorkflowID}} · {{.State}}</strong><p>{{.Reason}}</p>{{if .ReferenceID}}<p>Reference <code>{{.ReferenceID}}</code> from <code>{{.SourceID}}</code> under policy <code>{{.PolicyID}}</code>. Revision {{.Target.Revision}}, environment {{.Target.Environment}}, session {{.Target.SessionState}}, window {{.Target.ObservationWindow}}.</p><p>Reference evidence {{range .EvidenceRefs}}<a href="evidence/{{.}}.json">{{.}}</a> {{end}}</p>{{end}}</article>{{end}}{{end}}
<h2>Confirmed weaknesses</h2>{{if .Issues}}{{range .Issues}}<article><h3 class="bad">{{.Operation}}</h3><p><strong>{{.Severity}}</strong> · evidence confidence {{.EvidenceConfidence}} · owner {{.Owner}}</p><p>Policy: {{.Policy}}<br>Expected {{.Expected}}; observed {{.Observed}}.</p><p>Impact: {{.Impact}}</p><p>Severity rationale: {{.SeverityRationale}}</p><p>Uncertainty: {{.Uncertainty}}</p><p>Fix: {{.RecommendedFix}}</p><p>Retest: {{.RetestCondition}}</p><p>Evidence: {{range .EvidenceRefs}}<a href="evidence/{{.}}.json"><code>{{.}}</code></a> {{end}} Reproduction: {{range .ReproductionRefs}}<a href="evidence/{{.}}.json"><code>{{.}}</code></a> {{end}}</p></article>{{end}}{{else}}<p>Zero confirmed weaknesses. Missing evidence and tooling failures are not application vulnerabilities.</p>{{end}}
<h2>Observed access and outcomes</h2><table><thead><tr><th>ID</th><th>Execution</th><th>Observed</th><th>Business outcome</th><th>Automation distinguished</th><th>Confirmation</th><th>Evidence</th></tr></thead><tbody>{{range .Observations}}<tr><td><code>{{.ID}}</code></td><td>{{.Execution}}</td><td>{{.Observed}}{{if .Status}} (HTTP {{.Status}}){{end}}{{if .Redirect}} · {{.Redirect}} redirect{{end}}</td><td>{{.BusinessOutcome}}<br><span class="muted">{{.BusinessOutcomeReason}}</span></td><td>{{.DetectorEvidence}}<br><span class="muted">{{.DetectorReason}}</span></td><td>{{.Confirmation}}<br><span class="muted">{{.ConfirmationReason}}</span></td><td>{{range .EvidenceRefs}}<a href="evidence/{{.}}.json"><code>{{.}}</code></a> {{end}}</td></tr>{{end}}</tbody></table>
<h2>Tooling failures</h2>{{if .ToolingFailures}}<table><thead><tr><th>ID</th><th>Stage</th><th>Observed symptom</th><th>Response seen</th><th>Last success</th><th>Cause</th></tr></thead><tbody>{{range .ToolingFailures}}<tr><td><code>{{.ID}}</code></td><td>{{.Stage}} / {{.Category}}</td><td>{{.Symptom}}</td><td>{{.TargetResponseSeen}}</td><td>{{.LastSuccessfulStage}}</td><td>{{.Cause}}</td></tr>{{end}}</tbody></table>{{else}}<p>No tooling failure was recorded.</p>{{end}}
<h2>Action queues</h2><div class="queue"><h3>Product remediation</h3><ul>{{range .Actions.ProductRemediation}}<li><strong>{{.Owner}}</strong>: {{.Action}} ({{.Reason}})</li>{{else}}<li>No confirmed application remediation from this assessment.</li>{{end}}</ul><h3>Assessment gaps</h3><ul>{{range .Actions.AssessmentGaps}}<li><strong>{{.Owner}}</strong>: {{.Action}} ({{.Reason}})</li>{{else}}<li>No assessment gap recorded.</li>{{end}}</ul><h3>Tooling defects</h3><ul>{{range .Actions.ToolingDefects}}<li><strong>{{.Owner}}</strong>: {{.Action}} ({{.Reason}})</li>{{else}}<li>No tooling defect recorded.</li>{{end}}</ul></div>
{{if .Comparison}}<h2>Release comparison</h2>{{with .Comparison.RevisionChange}}<p>Approved revision change from {{.}}.</p>{{end}}{{range .Comparison.Reasons}}<p>{{.}}</p>{{end}}<p>Comparable: {{.Comparison.Comparable}}. Passing {{.Comparison.Passing}}, new {{.Comparison.New}}, persistent {{.Comparison.Persistent}}, resolved {{.Comparison.Resolved}}, inconclusive {{.Comparison.Inconclusive}}, coverage lost {{.Comparison.CoverageLost}}, incomparable {{.Comparison.Incomparable}}.</p><table><thead><tr><th>Workflow</th><th>State</th><th>Reason</th></tr></thead><tbody>{{range .Comparison.Entries}}<tr><td><code>{{.WorkflowID}}</code></td><td>{{.State}}</td><td>{{.Reason}}</td></tr>{{end}}</tbody></table>{{end}}
<h2>Optional interpretation</h2><p>State: {{.Interpretation.State}}. {{.Interpretation.FallbackReason}}</p>{{if .Interpretation.Suggestions}}<ul>{{range .Interpretation.Suggestions}}<li>{{.Text}} <strong>Human review required.</strong> Evidence: {{range .EvidenceRefs}}<code>{{.}}</code> {{end}}</li>{{end}}</ul>{{end}}
<h2>Provenance and costs</h2><table><thead><tr><th>Input role</th><th>ID</th><th>SHA-256</th><th>Integrity</th><th>Origin</th></tr></thead><tbody>{{range .Inputs}}<tr><td>{{.Role}}</td><td><code>{{.ID}}</code></td><td><code>{{.SHA256}}</code></td><td>{{.Integrity}}</td><td>{{.Origin}}</td></tr>{{end}}</tbody></table><p>Measurement used {{.Costs.MeasurementRequests}} requests and {{.Costs.MeasurementBytes}} bytes. The imported run recorded {{.SourceModelCosts.ModelCalls}} model calls, {{.SourceModelCosts.ModelFailures}} failures, {{.SourceModelCosts.ModelInputTokens}} input tokens, {{.SourceModelCosts.ModelOutputTokens}} output tokens and {{.SourceModelCosts.ModelLatencyMS}} ms. Assessment interpretation recorded {{.Costs.ModelCalls}} calls, {{.Costs.ModelFailures}} failures, {{.Costs.ModelInputTokens}} input tokens, {{.Costs.ModelOutputTokens}} output tokens, {{.Costs.ModelLatencyMS}} ms.</p>
<h2>Limitations</h2><ul>{{range .Limitations}}<li>{{.}}</li>{{end}}</ul></main></body></html>`
	functions := template.FuncMap{"deref": func(value *int) int {
		if value == nil {
			return 0
		}
		return *value
	}}
	tmpl, err := template.New("assessment").Funcs(functions).Parse(page)
	if err != nil {
		return nil, err
	}
	var output bytes.Buffer
	if err := tmpl.Execute(&output, report); err != nil {
		return nil, err
	}
	// A self-contained report must not accidentally gain remote resources.
	text := output.String()
	for _, forbidden := range []string{"<script", "href=\"http://", "href=\"https://", "src=\"http://", "src=\"https://", "url("} {
		if strings.Contains(strings.ToLower(text), forbidden) {
			return nil, fmt.Errorf("offline HTML contains forbidden remote or active content %q", forbidden)
		}
	}
	return output.Bytes(), nil
}
