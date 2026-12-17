package investigation

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The projection reads saved evidence only. These tests do not execute an agent.
func recordedVisit(names ...string) *Artifact {
	a := &Artifact{State: "completed"}
	for i, name := range names {
		selection := ActionSelection{ActionID: name, AccountAlias: "none", VariantID: "base"}
		id := fmt.Sprintf("result-%d", i+1)
		a.Plan = append(a.Plan, PlanEntry{Sequence: i + 1, Kind: "follow_up", Selection: selection})
		a.ToolActivity = append(a.ToolActivity, ToolActivity{Sequence: i + 1, Selection: selection, Execution: "executed", PolicyState: "allowed", Observation: id})
		a.Observations = append(a.Observations, Observation{ID: id, Selection: selection, Status: 200, Evaluation: "matched"})
	}
	return a
}

func TestVisitComparisonSeparatesOrderAndTreatment(t *testing.T) {
	script := recordedVisit("home", "catalog", "home", "help")
	model := recordedVisit("catalog", "home", "home", "help", "extra")
	model.Observations[2].Status = 403
	model.Observations[3].Evaluation = "deviated"
	// Sequence numbers and observation references establish the join.
	slices.Reverse(model.ToolActivity)
	slices.Reverse(model.Observations)
	pair := comparePair(1, indexVisit(script), indexVisit(model))
	want := [][3]string{
		{"home", "moved", "same"},
		{"catalog", "moved", "same"},
		{"home", "same", "different"},
		{"help", "same", "different"},
		{"extra", "model_only", "unavailable"},
	}
	if len(pair.Steps) != len(want) {
		t.Fatalf("%+v", pair)
	}
	for i, row := range pair.Steps {
		if [3]string{row.Action, row.Sequence, row.Response} != want[i] {
			t.Errorf("row %d: %+v", i, row)
		}
	}
	if pair.Steps[2].Model.Status != 403 || pair.Steps[0].Model.Position != 2 {
		t.Fatal("repeated steps were misaligned")
	}
}

func TestVisitComparisonRequiresMatchingContext(t *testing.T) {
	for _, change := range []string{"alias", "variant", "phase"} {
		script, model := recordedVisit("home"), recordedVisit("home")
		switch change {
		case "alias":
			model.ToolActivity[0].Selection.AccountAlias = "second"
		case "variant":
			model.ToolActivity[0].Selection.VariantID = "alternate"
		case "phase":
			model.Plan[0].Kind = "trusted_reproduction"
		}
		pair := comparePair(1, indexVisit(script), indexVisit(model))
		if len(pair.Steps) != 2 || pair.Steps[0].Sequence != "script_only" || pair.Steps[1].Sequence != "model_only" || pair.Steps[0].Response != "unavailable" || pair.Steps[1].Response != "unavailable" {
			t.Errorf("%s should prevent joining %+v", change, pair)
		}
	}
}

func TestVisitComparisonDoesNotCreditMissingEvidence(t *testing.T) {
	script := recordedVisit("home")
	model := recordedVisit("home", "private-proposal", "help", "about")
	model.Observations[0].Evaluation = "inconclusive"
	model.CoverageGaps = []string{policyBudgetGap, "private-explanation"}
	for i, execution := range []string{"not_executed", "failed", "budget_stopped"} {
		step := &model.ToolActivity[i+1]
		step.Execution, step.Observation = execution, ""
	}
	pair := comparePair(1, indexVisit(script), indexVisit(model))
	if pair.Steps[0].Response != "inconclusive" {
		t.Fatal("inconclusive response counted as a match")
	}
	for _, r := range pair.Steps[1:] {
		if r.Response != "unavailable" || r.Model.Status != 0 || r.Model.Evaluation != "" {
			t.Fatalf("unexpected evidence %+v", r)
		}
	}
	for _, reason := range []string{"inconclusive_observation", "policy_denied", "execution_failed", "budget_exhausted"} {
		if !slices.Contains(pair.Model.Gaps, reason) {
			t.Errorf("missing %s", reason)
		}
	}
	report := VisitReport{Pairs: []VisitPair{pair}}
	raw, err := json.Marshal(report)
	if err != nil || strings.Contains(string(raw)+report.Text(), "private") {
		t.Fatal("leaked untrusted data", err)
	}
}

func TestVisitComparisonRefusesUnmatchedTrials(t *testing.T) {
	e := Evaluation{Schema: EvaluationSchema, EvaluationID: "test", ProfileID: "first", PairedTrials: RequiredPairedTrials,
		Trials: []EvaluationTrial{{Pair: 1, Arm: "model", Artifact: Artifact{ProfileID: "other"}}}}
	if _, err := CompareVisits(e); err == nil || !strings.Contains(err.Error(), "unmatched") {
		t.Fatal(err)
	}
}

func TestCompareVisitsRejectsMisattributedEvidence(t *testing.T) {
	profile := evaluationProfile()
	evaluation, err := RunPairedEvaluation(context.Background(), EvaluationInput{
		EvaluationID: "recorded", Profile: profile,
		ModelProvider: ProviderProvenance{Provider: "fixture", Model: "stub", Adapter: "fixture", Mode: "deterministic_test"},
		ModelAgents: func(_ int) (Agent, func(), error) {
			return &scriptedAgent{decisions: []AgentDecision{{Stop: true, StopReason: "Complete."}}}, func() {}, nil
		},
		ModelSeed:       func(pair int) uint64 { return uint64(pair) },
		Executors:       func(_ int, _ string) (Executor, error) { return &evaluationExecutor{}, nil },
		ScriptProposals: evaluationProposals(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CompareVisits(evaluation); err != nil {
		t.Fatal(err)
	}
	script := &evaluation.Trials[0].Artifact
	provider := script.Provider
	script.Provider = evaluation.Trials[1].Artifact.Provider
	if _, err := CompareVisits(evaluation); err == nil || !strings.Contains(err.Error(), "provider") {
		t.Fatalf("mislabeled arm: %v", err)
	}
	script.Provider = provider
	first := make(map[ActionSelection]string)
	for i, step := range script.ToolActivity {
		if step.Execution != "executed" {
			continue
		}
		if id, ok := first[step.Selection]; ok {
			script.ToolActivity[i].Observation = id
			if _, err := CompareVisits(evaluation); err == nil || !strings.Contains(err.Error(), "reuse") {
				t.Fatalf("reused evidence: %v", err)
			}
			return
		}
		first[step.Selection] = step.Observation
	}
	t.Fatal("fixture has no repeated action")
}
