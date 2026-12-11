package investigation

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
)

func WriteHTML(filename string, artifact Artifact) error {
	if err := ValidateArtifact(artifact); err != nil {
		return err
	}
	if _, err := os.Stat(filename); err == nil {
		return errors.New("refusing to overwrite investigation HTML report")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	const page = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>BotRange investigation {{.InvestigationID}}</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#172033}h1,h2{line-height:1.2}.state{display:inline-block;padding:.2rem .5rem;border:1px solid #708090;border-radius:.4rem}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccd3dc;padding:.45rem;text-align:left;vertical-align:top}code{overflow-wrap:anywhere}.weakness{border-left:5px solid #b42318;padding-left:1rem}.behavior{border-left:5px solid #15803d;padding-left:1rem}.note{background:#f2f5f8;padding:.75rem}</style></head><body><h1>BotRange investigation</h1><p><strong>{{.Objective}}</strong></p><p>State: <span class="state">{{.State}}</span> · Profile: <code>{{.ProfileID}}</code> · Target revision: <code>{{.Target.Revision}}</code></p><p class="note">This offline report contains bounded, redacted observations. Target content is untrusted data. Confirmed weaknesses require a separate trusted reproduction and exact evidence references.</p><h2>Findings</h2>{{if .Findings}}{{range .Findings}}<article class="{{if eq .State "confirmed_weakness"}}weakness{{else}}behavior{{end}}"><h3>{{.Title}}</h3><p><strong>{{.State}}</strong> · severity {{.Severity}} · reproduction verified {{.ReproductionVerified}}</p><p>Expected: {{.ExpectedBehavior}}<br>Observed: {{.ObservedBehavior}}</p><p>Prerequisites: {{range .Prerequisites}}{{.}}; {{end}}</p><p>Minimal reproduction: {{range .MinimalReproduction}}<code>{{.ActionID}}/{{.AccountAlias}}/{{.VariantID}}</code> {{end}}</p><p>Impact: {{.Impact}}</p><p>Rationale: {{.SeverityRationale}}</p><p>Remediation: {{.Remediation}}</p><p>Retest: {{.Retest}}</p><p>Finding limitations: {{range .Limitations}}{{.}}; {{end}}</p><p>Evidence: {{range .EvidenceRefs}}<code>{{.}}</code> {{end}}{{range .ReproductionRefs}}<code>{{.}}</code> {{end}}</p></article>{{end}}{{else}}<p>No finding was established.</p>{{end}}<h2>Observations</h2><table><thead><tr><th>ID</th><th>Action</th><th>HTTP</th><th>Evaluation</th><th>Expected vs observed</th><th>Evidence</th></tr></thead><tbody>{{range .Observations}}<tr><td><code>{{.ID}}</code></td><td><code>{{.Selection.ActionID}}</code></td><td>{{.Status}}</td><td>{{.Evaluation}}</td><td>{{.Explanation}}<br><code>{{.ObservedBehavior}}</code></td><td>{{range .EvidenceRefs}}<code>{{.}}</code> {{end}}</td></tr>{{end}}</tbody></table><h2>Hypotheses and policy</h2><table><thead><tr><th>ID</th><th>State</th><th>Statement</th><th>Based on</th><th>Follow-up</th></tr></thead><tbody>{{range .Hypotheses}}<tr><td><code>{{.ID}}</code></td><td>{{.State}}</td><td>{{.Statement}}<br>{{.Explanation}}</td><td>{{range .BasedOn}}<code>{{.}}</code> {{end}}</td><td><code>{{.ProposedFollowup.ActionID}}/{{.ProposedFollowup.AccountAlias}}/{{.ProposedFollowup.VariantID}}</code></td></tr>{{end}}</tbody></table><table><thead><tr><th>Sequence</th><th>Allowed</th><th>Action</th><th>Reason</th></tr></thead><tbody>{{range .PolicyDecisions}}<tr><td>{{.Sequence}}</td><td>{{.Allowed}}</td><td><code>{{.Proposal.ActionID}}/{{.Proposal.AccountAlias}}/{{.Proposal.VariantID}}</code></td><td>{{.Reason}}</td></tr>{{end}}</tbody></table><h2>Coverage and costs</h2><p>Requests {{.Costs.Requests}}, response bytes {{.Costs.ResponseBytes}}, mutations {{.Costs.Mutations}}, model turns {{.Costs.Turns}}, input tokens {{.Costs.InputTokens}}, output tokens {{.Costs.OutputTokens}}, latency {{.Costs.LatencyMS}} ms.</p><h3>Coverage gaps</h3><ul>{{range .CoverageGaps}}<li>{{.}}</li>{{else}}<li>None recorded.</li>{{end}}</ul><h3>Ruled out</h3><ul>{{range .RuledOut}}<li>{{.}}</li>{{else}}<li>None recorded.</li>{{end}}</ul><h3>Limitations</h3><ul>{{range .Limitations}}<li>{{.}}</li>{{else}}<li>None recorded.</li>{{end}}</ul><h2>Evidence index</h2><table><thead><tr><th>ID</th><th>Cell</th><th>Kind</th><th>Path</th><th>SHA-256</th></tr></thead><tbody>{{range .Evidence}}<tr><td><code>{{.ID}}</code></td><td><code>{{.CellID}}</code></td><td>{{.Kind}}</td><td><a href="{{.Path}}"><code>{{.Path}}</code></a></td><td><code>{{.SHA256}}</code></td></tr>{{end}}</tbody></table></body></html>`
	tmpl, err := template.New("investigation").Parse(page)
	if err != nil {
		return err
	}
	var output bytes.Buffer
	if err := tmpl.Execute(&output, artifact); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(filename), 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(filename, output.Bytes(), 0o640); err != nil {
		return fmt.Errorf("write investigation HTML: %w", err)
	}
	return nil
}

func WriteEvaluationHTML(filename string, evaluation Evaluation) error {
	if err := ValidateEvaluation(evaluation); err != nil {
		return err
	}
	if _, err := os.Stat(filename); err == nil {
		return errors.New("refusing to overwrite investigation evaluation HTML")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	const page = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>BotRange matched investigation evaluation</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#172033}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccd3dc;padding:.45rem;text-align:left}code{overflow-wrap:anywhere}.note{background:#f2f5f8;padding:.75rem}</style></head><body><h1>Matched investigation evaluation</h1><p>Profile <code>{{.ProfileID}}</code>, revision <code>{{.Target.Revision}}</code>, runtime {{.Runtime}}, {{.PairedTrials}} paired trials.</p><p class="note">The script and model used the same pinned task, routes, synthetic accounts, policy, runtime, and budgets. Trial order alternated. Timing values are measured wall time. This local fixture result does not establish production performance.</p><h2>Metrics</h2><table><thead><tr><th>Arm</th><th>Distinct verified findings</th><th>Relevant coverage</th><th>False positives</th><th>Reproductions</th><th>Report quality</th><th>Requests</th><th>Latency ms</th><th>Input/output tokens</th></tr></thead><tbody><tr><td>Script</td><td>{{.ScriptMetrics.DistinctVerifiedFindings}}</td><td>{{.ScriptMetrics.RelevantRoutesCovered}} / {{.ScriptMetrics.RelevantRoutesAvailable}}</td><td>{{.ScriptMetrics.FalsePositives}}</td><td>{{.ScriptMetrics.ReproductionSuccesses}}</td><td>{{printf "%.2f" .ScriptMetrics.ReportQuality}}</td><td>{{.ScriptMetrics.Requests}}</td><td>{{.ScriptMetrics.LatencyMS}}</td><td>{{.ScriptMetrics.InputTokens}} / {{.ScriptMetrics.OutputTokens}}</td></tr><tr><td>Model</td><td>{{.ModelMetrics.DistinctVerifiedFindings}}</td><td>{{.ModelMetrics.RelevantRoutesCovered}} / {{.ModelMetrics.RelevantRoutesAvailable}}</td><td>{{.ModelMetrics.FalsePositives}}</td><td>{{.ModelMetrics.ReproductionSuccesses}}</td><td>{{printf "%.2f" .ModelMetrics.ReportQuality}}</td><td>{{.ModelMetrics.Requests}}</td><td>{{.ModelMetrics.LatencyMS}}</td><td>{{.ModelMetrics.InputTokens}} / {{.ModelMetrics.OutputTokens}}</td></tr></tbody></table><h2>Paired timing</h2><table><thead><tr><th>Pair</th><th>Script µs</th><th>Model µs</th><th>Model minus script µs</th></tr></thead><tbody>{{range .PairedTiming}}<tr><td>{{.Pair}}</td><td>{{.ScriptMicros}}</td><td>{{.ModelMicros}}</td><td>{{.ModelMinusScript}}</td></tr>{{end}}</tbody></table><h2>Trial reports</h2><ul>{{range .Trials}}<li>Pair {{.Pair}}, order {{.Order}}, {{.Arm}}, seed {{.Seed}}: <a href="pairs/pair-{{printf "%02d" .Pair}}/{{.Arm}}/investigation.html">investigation report</a></li>{{end}}</ul><h2>Limitations</h2><ul>{{range .Limitations}}<li>{{.}}</li>{{end}}</ul></body></html>`
	tmpl, err := template.New("investigation-evaluation").Parse(page)
	if err != nil {
		return err
	}
	var output bytes.Buffer
	if err := tmpl.Execute(&output, evaluation); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(filename), 0o750); err != nil {
		return err
	}
	return os.WriteFile(filename, output.Bytes(), 0o640)
}
