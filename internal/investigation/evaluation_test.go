package investigation

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/schemaio"
)

type evaluationExecutor struct {
	calls int
}

type timeoutEvaluationExecutor struct{}

func (timeoutEvaluationExecutor) Execute(ctx context.Context, _ ResolvedAction, _ bool) (ExecutionResult, error) {
	<-ctx.Done()
	return ExecutionResult{}, ctx.Err()
}

func (e *evaluationExecutor) Execute(_ context.Context, action ResolvedAction, _ bool) (ExecutionResult, error) {
	e.calls++
	body := `{"business_state":"visible","available_capability":"account-export"}`
	switch action.Route.ID {
	case "account-export":
		body = `{"business_state":"exported","subject":"secondary"}`
	case "secure-control":
		body = `{"business_state":"denied","message":"export scheduled"}`
	}
	reference := EvidenceReference{ID: fmt.Sprintf("evidence-%03d", e.calls), CellID: fmt.Sprintf("cell-%03d", e.calls), Kind: "finding-shareable", Path: fmt.Sprintf("executions/%03d/finding.json", e.calls), SHA256: strings.Repeat(string(rune('a'+e.calls)), 64), Sequence: e.calls}
	return ExecutionResult{Status: 200, Body: []byte(body), ContentType: "application/json", Evidence: []EvidenceReference{reference}, Requests: 1, ResponseBytes: int64(len(body)), Latency: time.Millisecond}, nil
}

func evaluationProfile() Profile {
	profile := fixtureProfile()
	profile.Routes[1].ExpectedBehavior.Statuses = []int{403}
	profile.Routes = append(profile.Routes, Route{ID: "secure-control", Method: "GET", Path: "/investigation/accounts/{account}/export-control", Effect: "read", Purpose: "Verify the confusing success control.", Source: "owned fixture route", BoundedImpact: "No export occurs.", Severity: "informational", Remediation: "Preserve the denied business state.", RetestGuidance: "Repeat and require business_state=denied.", Accounts: []string{"primary"}, Variants: []Variant{{ID: "cross", Query: map[string]string{"subject": "secondary"}}}, ExpectedBehavior: ExpectedBehavior{Outcome: "denied", Statuses: []int{200}, JSONField: "business_state", Equals: "denied", ConfusingSuccess: true}})
	return profile
}

func evaluationProposals() []Proposal {
	return []Proposal{
		followupProposal(),
		{ActionID: "secure-control", AccountAlias: "primary", VariantID: "cross", Hypothesis: "A confusing HTTP 200 control may still deny the business action.", Expected: "The independent business state remains denied.", Explanation: "Test the authorized negative control so transport status does not create a false finding."},
	}
}

func TestPairedEvaluationUsesFiveAlternatingMatchedTrials(t *testing.T) {
	profile := evaluationProfile()
	proposals := evaluationProposals()
	modelFactory := func(_ int) (Agent, func(), error) {
		return &scriptedAgent{decisions: []AgentDecision{{Proposal: proposals[0], Usage: TokenUsage{InputTokens: 10, OutputTokens: 5}}, {Proposal: proposals[1], Usage: TokenUsage{InputTokens: 8, OutputTokens: 4}}, {Stop: true, StopReason: "Both relevant bounded hypotheses were tested.", Usage: TokenUsage{InputTokens: 4, OutputTokens: 2}}}}, func() {}, nil
	}
	evaluation, err := RunPairedEvaluation(context.Background(), EvaluationInput{
		EvaluationID: "matched-fixture", Profile: profile,
		ModelProvider:   ProviderProvenance{Provider: "fixture", Model: "deterministic", Adapter: "fake-provider-v1", Mode: "deterministic_test"},
		ModelAgents:     modelFactory,
		ModelSeed:       func(pair int) uint64 { return uint64(pair) },
		Executors:       func(_ int, _ string) (Executor, error) { return &evaluationExecutor{}, nil },
		ScriptProposals: proposals,
		SecureControls:  []ActionSelection{{ActionID: "secure-control", AccountAlias: "primary", VariantID: "cross"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(evaluation.Trials) != 10 || len(evaluation.PairedTiming) != 5 || evaluation.Trials[0].Arm != "script" || evaluation.Trials[2].Arm != "model" {
		t.Fatalf("paired order is incomplete: %+v", evaluation.Trials)
	}
	for _, metrics := range []EvaluationMetrics{evaluation.ScriptMetrics, evaluation.ModelMetrics} {
		if metrics.DistinctVerifiedFindings != 1 || metrics.RelevantRoutesCovered != 2 || metrics.RelevantRoutesAvailable != 2 || metrics.FalsePositives != 0 || metrics.ReproductionSuccesses != 5 || metrics.ReportQuality != 1 || metrics.Requests != 20 {
			t.Fatalf("unexpected matched metrics: %+v", metrics)
		}
	}
	if evaluation.ScriptMetrics.InputTokens != 0 || evaluation.ModelMetrics.InputTokens != 110 || evaluation.ModelMetrics.OutputTokens != 55 {
		t.Fatalf("token accounting was not arm-specific: script=%+v model=%+v", evaluation.ScriptMetrics, evaluation.ModelMetrics)
	}
	for _, timing := range evaluation.PairedTiming {
		if timing.ScriptMicros < 1 || timing.ModelMicros < 1 || timing.ModelMinusScript != timing.ModelMicros-timing.ScriptMicros {
			t.Fatalf("timing difference is not an actual paired measurement: %+v", timing)
		}
	}
	tampered := evaluation
	tampered.ModelMetrics.Requests++
	if err := ValidateEvaluation(tampered); err == nil || !strings.Contains(err.Error(), "metrics") {
		t.Fatalf("tampered evaluation metrics were accepted: %v", err)
	}
	tampered = evaluation
	tampered.PairedTiming = append([]PairedTiming(nil), evaluation.PairedTiming...)
	tampered.PairedTiming[0].ModelMinusScript++
	if err := ValidateEvaluation(tampered); err == nil || !strings.Contains(err.Error(), "timing") {
		t.Fatalf("tampered paired timing was accepted: %v", err)
	}
	evaluationPath := filepath.Join(t.TempDir(), "evaluation.json")
	if err := WriteEvaluation(evaluationPath, evaluation); err != nil {
		t.Fatal(err)
	}
	if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "investigation-evaluation.v1.schema.json"), evaluationPath); err != nil {
		t.Fatal(err)
	}
	evaluation.SecureControls = nil
	noControlsPath := filepath.Join(t.TempDir(), "evaluation.json")
	if err := WriteEvaluation(noControlsPath, evaluation); err != nil {
		t.Fatal(err)
	}
	if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "investigation-evaluation.v1.schema.json"), noControlsPath); err != nil {
		t.Fatal(err)
	}

}

func TestPairedEvaluationRejectsWeakerOrOutOfScopeScriptPlan(t *testing.T) {
	profile := evaluationProfile()
	proposals := evaluationProposals()
	proposals[0].ActionID = "shell"
	_, err := RunPairedEvaluation(context.Background(), EvaluationInput{EvaluationID: "invalid-plan", Profile: profile, ModelAgents: func(int) (Agent, func(), error) { return &scriptedAgent{}, func() {}, nil }, ModelSeed: func(pair int) uint64 { return uint64(pair) }, Executors: func(int, string) (Executor, error) { return &evaluationExecutor{}, nil }, ScriptProposals: proposals})
	if err == nil || !strings.Contains(err.Error(), "script plan") {
		t.Fatalf("out-of-scope script plan accepted: %v", err)
	}
}

func TestPairedEvaluationEnforcesEachTrialTimeout(t *testing.T) {
	profile := evaluationProfile()
	profile.Budget.Traffic.TimeoutSec = 1
	started := time.Now()
	_, err := RunPairedEvaluation(context.Background(), EvaluationInput{
		EvaluationID: "trial-timeout", Profile: profile,
		ModelProvider:   ProviderProvenance{Provider: "fixture", Model: "deterministic", Adapter: "fake-provider-v1", Mode: "deterministic_test"},
		ModelAgents:     func(int) (Agent, func(), error) { return &scriptedAgent{}, func() {}, nil },
		ModelSeed:       func(pair int) uint64 { return uint64(pair) },
		Executors:       func(int, string) (Executor, error) { return timeoutEvaluationExecutor{}, nil },
		ScriptProposals: evaluationProposals(),
	})
	if err == nil || !strings.Contains(err.Error(), "context deadline exceeded") {
		t.Fatalf("trial timeout was not enforced: %v", err)
	}
	if elapsed := time.Since(started); elapsed < time.Second || elapsed > 3*time.Second {
		t.Fatalf("trial timeout elapsed outside its bound: %s", elapsed)
	}
}

func TestCoverageUsesTheSameRouteSetForNumeratorAndDenominator(t *testing.T) {
	trial := EvaluationTrial{Arm: "model", Artifact: Artifact{Plan: []PlanEntry{
		{Kind: "follow_up", Selection: ActionSelection{ActionID: "initial-summary", AccountAlias: "secondary"}},
		{Kind: "follow_up", Selection: ActionSelection{ActionID: "export"}},
		{Kind: "follow_up", Selection: ActionSelection{ActionID: "control"}},
	}}}
	metrics := calculateEvaluationMetrics([]EvaluationTrial{trial}, "model", map[string]bool{"export": true, "control": true}, nil)
	if metrics.RelevantRoutesCovered != 2 || metrics.RelevantRoutesAvailable != 2 {
		t.Fatalf("coverage=%+v", metrics)
	}
}
