package assessment

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestA03StatusChallengeAndUnknownStayDistinct(t *testing.T) {
	observations := []Observation{
		{ID: "denied-with-200", Execution: "completed", Observed: "response", Status: 200, WorkflowID: "denied-operation", PolicyID: "deny-policy", BusinessOutcome: "prevented", BusinessOutcomeReason: "Explicit application result denied the operation.", DetectorEvidence: "unavailable", DetectorReason: "No detector evidence.", EvidenceRefs: []string{"evidence-denied"}, IndependentGroup: "denied-one"},
		{ID: "challenge-token", Execution: "completed", Observed: "explicit_challenge", Status: 200, WorkflowID: "challenge-issuance", PolicyID: "challenge-policy", BusinessOutcome: "unknown", BusinessOutcomeReason: "Downstream application acceptance was not observed.", DetectorEvidence: "observed_action", DetectorReason: "Challenge issuance was explicitly observed.", EvidenceRefs: []string{"evidence-token"}, IndependentGroup: "token-one", ChallengeTokenIssued: true, DownstreamConfirmed: false},
		{ID: "unknown-response", Execution: "completed", Observed: "response", Status: 200, WorkflowID: "unknown-operation", PolicyID: "unknown-policy", BusinessOutcome: "unknown", BusinessOutcomeReason: "No declared outcome field was present.", DetectorEvidence: "unavailable", DetectorReason: "No detector evidence.", EvidenceRefs: []string{"evidence-unknown"}, IndependentGroup: "unknown-one"},
	}
	workflows := []Workflow{
		workflow("denied-operation", "deny-policy", "prevented", []string{"business_outcome"}, []string{"denied-with-200"}),
		workflow("challenge-issuance", "challenge-policy", "completed", []string{"challenge_issuance"}, []string{"challenge-token"}),
		workflow("unknown-operation", "unknown-policy", "completed", []string{"business_outcome"}, []string{"unknown-response"}),
	}
	report := buildFixture(t, observations, workflows, nil, nil)
	states := map[string]WorkflowResult{}
	for _, item := range report.Workflows {
		states[item.ID] = item
	}
	if states["denied-operation"].ObservedOutcome != "prevented" || states["challenge-issuance"].ObservedOutcome != "completed" || states["unknown-operation"].ObservedOutcome != "unknown" {
		t.Fatalf("distinct outcomes collapsed: %+v", states)
	}
	var token Observation
	for _, item := range report.Observations {
		if item.ID == "challenge-token" {
			token = item
		}
	}
	if token.BusinessOutcome != "unknown" || token.DownstreamConfirmed {
		t.Fatalf("challenge issuance promoted to downstream completion: %+v", token)
	}
}

func TestA04IndependentReproductionAndDuplicateImports(t *testing.T) {
	observations := []Observation{
		{ID: "order-attempt-one", Execution: "completed", Observed: "response", Status: 200, WorkflowID: "place-order", PolicyID: "automated-order-policy", BusinessOutcome: "completed", BusinessOutcomeReason: "The synthetic order ledger changed.", DetectorEvidence: "unavailable", DetectorReason: "No detector evidence.", EvidenceRefs: []string{"evidence-order-one"}, IndependentGroup: "trial-one"},
		{ID: "order-attempt-two", Execution: "completed", Observed: "response", Status: 200, WorkflowID: "place-order", PolicyID: "automated-order-policy", BusinessOutcome: "completed", BusinessOutcomeReason: "The synthetic order ledger changed.", DetectorEvidence: "unavailable", DetectorReason: "No detector evidence.", EvidenceRefs: []string{"evidence-order-two"}, IndependentGroup: "trial-two"},
	}
	wf := workflow("place-order", "automated-order-policy", "prevented", []string{"business_outcome"}, []string{"order-attempt-one", "order-attempt-two"})
	wf.Importance = "high"
	wf.BoundedImpact = "A synthetic order completed under the tested condition."
	report := buildFixture(t, observations, []Workflow{wf}, []string{"duplicate"}, nil)
	if len(report.Issues) != 1 || len(report.Observations) != 2 || len(report.Issues[0].EvidenceRefs) != 1 || len(report.Issues[0].ReproductionRefs) != 1 {
		t.Fatalf("confirmation or deduplication failed: issues=%+v observations=%+v", report.Issues, report.Observations)
	}
	report = buildFixture(t, observations[:1], []Workflow{wf}, nil, nil)
	if len(report.Issues) != 0 {
		t.Fatalf("weak evidence was promoted: %+v", report.Issues)
	}
}

func TestA05VendorFreeDomainsAndLegacyAdapterCovered(t *testing.T) {
	commerce := workflow("place-order", "order-policy", "prevented", []string{"business_outcome"}, []string{"commerce-control"})
	scheduling := workflow("reserve-slot", "slot-policy", "prevented", []string{"business_outcome"}, []string{"schedule-control"})
	observations := []Observation{
		{ID: "commerce-control", Execution: "completed", Observed: "response", Status: 200, WorkflowID: "place-order", PolicyID: "order-policy", BusinessOutcome: "prevented", BusinessOutcomeReason: "Synthetic ledger unchanged.", DetectorEvidence: "unavailable", DetectorReason: "No adapter installed.", EvidenceRefs: []string{"evidence-commerce"}, IndependentGroup: "commerce"},
		{ID: "schedule-control", Execution: "completed", Observed: "response", Status: 409, WorkflowID: "reserve-slot", PolicyID: "slot-policy", BusinessOutcome: "prevented", BusinessOutcomeReason: "Synthetic slot remained free.", DetectorEvidence: "unavailable", DetectorReason: "No adapter installed.", EvidenceRefs: []string{"evidence-schedule"}, IndependentGroup: "schedule"},
	}
	report := buildFixture(t, observations, []Workflow{commerce, scheduling}, nil, nil)
	if len(report.Workflows) != 2 || report.Coverage.Workflows.Observed != 2 || len(report.Controls) != 2 {
		t.Fatalf("vendor-free assessment unusable: %+v", report)
	}
	data, _ := json.Marshal(report)
	for _, vendor := range []string{"fcaptcha", "provider", "login"} {
		if strings.Contains(strings.ToLower(string(data)), vendor) {
			t.Fatalf("vendor-free report contains %q", vendor)
		}
	}
}

func TestA06KnownAndUnknownWorkflowDenominators(t *testing.T) {
	observation := Observation{ID: "one-result", Execution: "completed", Observed: "response", Status: 200, WorkflowID: "one", PolicyID: "one-policy", BusinessOutcome: "completed", BusinessOutcomeReason: "Declared state observed.", DetectorEvidence: "unavailable", DetectorReason: "No detector evidence.", EvidenceRefs: []string{"evidence-one"}, IndependentGroup: "one"}
	report := buildFixture(t, []Observation{observation}, []Workflow{workflow("one", "one-policy", "completed", []string{"business_outcome"}, []string{"one-result"}), workflow("two", "two-policy", "prevented", []string{"business_outcome"}, nil)}, nil, nil)
	if report.Coverage.Workflows.Total == nil || *report.Coverage.Workflows.Total != 2 || report.Coverage.Workflows.Percent == nil || *report.Coverage.Workflows.Percent != 50 {
		t.Fatalf("coverage=%+v", report.Coverage.Workflows)
	}
	report = buildFixture(t, []Observation{observation}, nil, nil, nil)
	if report.Coverage.Workflows.TotalKnown || report.Coverage.Workflows.Total != nil || report.Coverage.Workflows.Percent != nil {
		t.Fatalf("unknown denominator rendered as percentage: %+v", report.Coverage.Workflows)
	}
}

func TestA07ConflictKeepsIndependentFacts(t *testing.T) {
	observations := []Observation{
		{ID: "vendor-signal", Execution: "completed", Observed: "explicit_challenge", Status: 200, WorkflowID: "operation", PolicyID: "operation-policy", BusinessOutcome: "prevented", BusinessOutcomeReason: "Optional adapter reported refusal.", DetectorEvidence: "observed_action", DetectorReason: "Explicit adapter action.", EvidenceRefs: []string{"evidence-vendor"}, IndependentGroup: "vendor"},
		{ID: "application-state", Execution: "completed", Observed: "response", Status: 200, WorkflowID: "operation", PolicyID: "operation-policy", BusinessOutcome: "completed", BusinessOutcomeReason: "Independent application state changed.", DetectorEvidence: "conflicting", DetectorReason: "Application and adapter evidence conflict.", EvidenceRefs: []string{"evidence-app"}, IndependentGroup: "application"},
	}
	report := buildFixture(t, observations, []Workflow{workflow("operation", "operation-policy", "prevented", []string{"business_outcome"}, []string{"vendor-signal", "application-state"})}, nil, nil)
	if report.Workflows[0].State != "inconclusive" || report.Workflows[0].ObservedOutcome != "unknown" || len(report.Issues) != 0 || len(report.Observations) != 2 {
		t.Fatalf("conflict was hidden or attributed: %+v", report)
	}
}

func TestA08IntegrityContainmentEscapingAndSecrets(t *testing.T) {
	root := t.TempDir()
	evidenceDir := filepath.Join(root, "evidence")
	if err := os.MkdirAll(evidenceDir, 0o750); err != nil {
		t.Fatal(err)
	}
	evidencePath := filepath.Join(evidenceDir, "safe.json")
	if err := os.WriteFile(evidencePath, []byte(`{"status":"safe","authorization":"Bearer secret-canary-123456"}`), 0o640); err != nil {
		t.Fatal(err)
	}
	wrong := strings.Repeat("0", 64)
	observation := Observation{ID: "tampered-observation", Execution: "completed", Observed: "response", Status: 200, BusinessOutcome: "completed", BusinessOutcomeReason: `<img src=x onerror=alert(1)> password=secret-canary-123456`, DetectorEvidence: "unavailable", DetectorReason: "No detector evidence.", EvidenceRefs: []string{"evidence-tampered"}, IndependentGroup: "one"}
	file := ObservationFile{Schema: ObservationSchema, Source: Source{ID: "tampered-source", Role: "evidence", Integrity: "unsigned_evidence", Origin: "https://safe.example.test/path?secret=canary"}, Observations: []Observation{observation}, Failures: []ToolingFailure{}, Evidence: []EvidenceInput{{ID: "evidence-tampered", Kind: "structured_response", Path: "evidence/safe.json", SHA256: wrong, Integrity: "unsigned_evidence"}}}
	input := writeObservationFile(t, root, "input.json", file)
	report, err := Build(BuildOptions{InvestigationPath: input, InputRoot: root, ToolVersion: "test", Now: time.Unix(1, 0)})
	var integrity *IntegrityError
	if !errors.As(err, &integrity) || len(report.IntegrityErrors) != 1 || len(report.Observations) != 0 {
		t.Fatalf("tampering did not withhold claims: err=%v report=%+v", err, report)
	}
	file.Evidence[0].SHA256 = digestFile(t, evidencePath)
	input = writeObservationFile(t, root, "clean.json", file)
	report, err = Build(BuildOptions{InvestigationPath: input, InputRoot: root, ToolVersion: "test", Now: time.Unix(1, 0)})
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(root, "output")
	_, htmlPath, err := WriteBundle(output, report)
	if err != nil {
		t.Fatal(err)
	}
	html, _ := os.ReadFile(htmlPath)
	jsonReport, _ := os.ReadFile(filepath.Join(output, "assessment.json"))
	combined := string(html) + string(jsonReport)
	if strings.Contains(combined, "secret-canary") || strings.Contains(combined, "onerror=") {
		t.Fatalf("secret or active markup reached report")
	}
	outside := filepath.Join(filepath.Dir(root), "outside.json")
	if err := os.WriteFile(outside, []byte("{}"), 0o640); err != nil {
		t.Fatal(err)
	}
	file.Evidence[0].Path = "../outside.json"
	file.Evidence[0].SHA256 = digestFile(t, outside)
	escape := writeObservationFile(t, root, "escape.json", file)
	if _, err := Build(BuildOptions{InvestigationPath: escape, InputRoot: root, ToolVersion: "test"}); err == nil || !strings.Contains(err.Error(), "outside the input root") {
		t.Fatalf("path escape accepted: %v", err)
	}
}

func workflow(id, policy, outcome string, requirements, observationIDs []string) Workflow {
	return Workflow{ID: id, Objective: "Assess " + id, Owner: "synthetic product owner", PolicyID: policy, Policy: "The declared outcome must be observed.", ExpectationSource: "owner", ExpectedOutcome: outcome, EvidenceRequirements: requirements, ActionIDs: []string{id}, ObservationIDs: observationIDs, Prerequisites: []string{"synthetic fixture"}, BoundedImpact: "Synthetic operation impact only.", RecommendedFix: "Enforce the declared policy.", RetestCondition: "Observe the expected outcome in a controlled retest."}
}

func buildFixture(t *testing.T, observations []Observation, workflows []Workflow, duplicate []string, mutate func(*ObservationFile)) Report {
	t.Helper()
	root := t.TempDir()
	evidence := []EvidenceInput{}
	seen := map[string]bool{}
	for _, obs := range observations {
		for _, ref := range obs.EvidenceRefs {
			if !seen[ref] {
				seen[ref] = true
				evidence = append(evidence, EvidenceInput{ID: ref, Kind: "structured_result", Integrity: "unsigned_evidence"})
			}
		}
	}
	file := ObservationFile{Schema: ObservationSchema, Source: Source{ID: "synthetic-source", Role: "investigation", Integrity: "unsigned_evidence", Target: TargetProvenance{Revision: "r1", Environment: "local", SessionState: "synthetic", ObservationWindow: "window-1"}}, Observations: observations, Failures: []ToolingFailure{}, Evidence: evidence}
	if mutate != nil {
		mutate(&file)
	}
	input := writeObservationFile(t, root, "input.json", file)
	wf := WorkflowFile{Schema: WorkflowSchema, Target: file.Source.Target, Workflows: workflows}
	workflowData, err := yaml.Marshal(wf)
	if err != nil {
		t.Fatal(err)
	}
	workflowPath := filepath.Join(root, "workflows.yaml")
	if err := os.WriteFile(workflowPath, workflowData, 0o640); err != nil {
		t.Fatal(err)
	}
	evidencePaths := []string{}
	if len(duplicate) > 0 {
		evidencePaths = append(evidencePaths, input)
	}
	report, err := Build(BuildOptions{InvestigationPath: input, EvidencePaths: evidencePaths, WorkflowPath: workflowPath, InputRoot: root, ToolVersion: "test", Now: time.Unix(1, 0)})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func writeObservationFile(t *testing.T, root, name string, file ObservationFile) string {
	t.Helper()
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, name)
	if err := os.WriteFile(path, append(data, '\n'), 0o640); err != nil {
		t.Fatal(err)
	}
	return path
}
func digestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
