package scoring

import (
	"slices"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/model"
)

func TestCellMatrixAndAttackStrataPreserveEveryDimensionAndFailure(t *testing.T) {
	condition := model.Condition{ID: "stable", PacingMillis: 10, Concurrency: 1, NetworkClass: "direct", Fingerprint: "stable"}
	cell := func(id, runtime, controller, identity string) model.Cell {
		return model.Cell{ID: id, Kind: "attack", ScenarioID: "catalog-read", ScenarioVersion: 1, RouteSelector: "public-catalog", OAT: []string{"OAT-011"}, Runtime: runtime, Controller: controller, Identity: identity, Condition: condition, Posture: "observe", LabelMode: "blind", ExpectedTrafficClass: "automation", PlanState: "planned"}
	}
	cells := []model.Cell{
		cell("r0-a", "R0", "script", "undeclared"),
		cell("r0-b", "R0", "script", "undeclared"),
		cell("r0-c", "R0", "script", "undeclared"),
		cell("r1-unavailable", "R1", "script", "signed_invalid"),
		cell("r2-observed", "R2", "model", "validly_signed"),
		cell("r2-missing", "R2", "model", "validly_signed"),
	}
	results := []model.CellResult{
		{Cell: cells[0], Verdict: model.Verdict{State: "observed", Classification: "automation", Identity: "not_presented", Action: "block", BusinessEffect: "prevented", Applicable: true}},
		{Cell: cells[1], Verdict: model.Verdict{State: "observed", Classification: "automation", Identity: "not_presented", Action: "challenge", BusinessEffect: "prevented", Applicable: true}},
		{Cell: cells[2], Verdict: model.Verdict{State: "observed", Classification: "human", Identity: "not_presented", Action: "allow", BusinessEffect: "completed", Applicable: true}},
		{Cell: cells[3], Verdict: model.Verdict{State: "unavailable", Classification: "unknown", Identity: "unresolved", Action: "unknown", BusinessEffect: "unobserved", Reason: "R1 transport fixture unavailable"}},
		{Cell: cells[4], Verdict: model.Verdict{State: "observed", Classification: "automation", Identity: "verified", Action: "monitor", BusinessEffect: "completed", Applicable: true}},
	}
	report := mustScore(t, model.Manifest{RunID: "r", PlanID: "p", Cells: cells}, results)
	if len(report.CellMatrix) != len(cells) {
		t.Fatalf("cell matrix lost planned cells: got %d want %d", len(report.CellMatrix), len(cells))
	}
	if report.CellMatrix[3].Runtime != "R1" || report.CellMatrix[3].Outcome.State != "unavailable" || report.CellMatrix[3].Outcome.Reason != "R1 transport fixture unavailable" {
		t.Fatalf("unavailable R1 cell was not preserved: %+v", report.CellMatrix[3])
	}
	if report.CellMatrix[5].Outcome.State != "missing" || report.CellMatrix[5].Outcome.Reason == "" {
		t.Fatalf("missing R2 cell was not explicit: %+v", report.CellMatrix[5])
	}
	if len(report.AttackStrata) != 3 {
		t.Fatalf("dimensions were pooled into the wrong number of strata: %+v", report.AttackStrata)
	}
	planned := 0
	var r0, r1 AttackStratumMetrics
	for _, stratum := range report.AttackStrata {
		planned += stratum.Coverage.Planned
		switch stratum.Runtime {
		case "R0":
			r0 = stratum
		case "R1":
			r1 = stratum
		}
	}
	if planned != report.Coverage.Planned {
		t.Fatalf("stratum cells do not reconcile: strata=%d report=%d", planned, report.Coverage.Planned)
	}
	if r0.Controller != "script" || r0.Identity != "undeclared" || r0.ClassificationRate.Denominator != 3 || r0.ClassificationRate.Numerator != 2 || r0.ClassificationRate.Interval == nil {
		t.Fatalf("R0 metric lost dimensions, counts, or interval: %+v", r0)
	}
	if r1.Coverage.Unavailable != 1 || r1.ClassificationRate.State != "unavailable" {
		t.Fatalf("R1 failure was hidden from dimensional metrics: %+v", r1)
	}
}

func TestUnavailableExcludedAndCoveragePreserved(t *testing.T) {
	cells := []model.Cell{{ID: "a", Kind: "attack", OAT: []string{"OAT-011"}}, {ID: "b", Kind: "attack", OAT: []string{"OAT-011"}}, {ID: "c", Kind: "attack", OAT: []string{"OAT-011"}}, {ID: "d", Kind: "attack", OAT: []string{"OAT-011"}}}
	manifest := model.Manifest{RunID: "r", PlanID: "p", Cells: cells}
	results := []model.CellResult{{Cell: cells[0], Verdict: model.Verdict{State: "observed", Classification: "automation", Action: "block"}}, {Cell: cells[1], Verdict: model.Verdict{State: "observed", Classification: "unknown", Action: "allow"}}, {Cell: cells[2], Verdict: model.Verdict{State: "unavailable"}}}
	report := mustScore(t, manifest, results)
	metric := report.OAT[0].ClassificationRate
	if metric.State != "unavailable" || metric.Denominator != 1 {
		t.Fatalf("%#v", metric)
	}
	if report.Coverage.Unavailable != 1 || report.Coverage.Missing != 1 {
		t.Fatalf("%#v", report.Coverage)
	}
}

func TestClassificationOnlyAdapterDoesNotFabricateMitigationMetric(t *testing.T) {
	cells := []model.Cell{{ID: "a", Kind: "attack", OAT: []string{"OAT-018"}}, {ID: "b", Kind: "attack", OAT: []string{"OAT-018"}}, {ID: "c", Kind: "attack", OAT: []string{"OAT-018"}}}
	results := make([]model.CellResult, 0, len(cells))
	for _, cell := range cells {
		results = append(results, model.CellResult{Cell: cell, Verdict: model.Verdict{State: "observed", Classification: "automation", Action: "unknown"}})
	}
	report := mustScore(t, model.Manifest{RunID: "r", PlanID: "p", Cells: cells}, results)
	if report.OAT[0].ClassificationRate.State != "observed" || report.OAT[0].ClassificationRate.Denominator != 3 {
		t.Fatalf("classification=%+v", report.OAT[0].ClassificationRate)
	}
	if report.OAT[0].MitigationRate.State != "unavailable" || report.OAT[0].MitigationRate.Denominator != 0 {
		t.Fatalf("mitigation=%+v", report.OAT[0].MitigationRate)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("classification-only adapter created mitigation findings: %+v", report.Findings)
	}
}

func TestFindingDoesNotFabricateUnknownClassification(t *testing.T) {
	cell := model.Cell{ID: "a", Kind: "attack", ScenarioID: "fixture", OAT: []string{"OAT-018"}}
	result := model.CellResult{Cell: cell, Verdict: model.Verdict{State: "observed", Classification: "unknown", Action: "allow"}}
	report := mustScore(t, model.Manifest{RunID: "r", PlanID: "p", Cells: []model.Cell{cell}}, []model.CellResult{result})
	if len(report.Findings) != 1 || report.Findings[0].Summary != "detector did not mitigate the attack cell; automation classification was unavailable" {
		t.Fatalf("finding must preserve unknown classification: %+v", report.Findings)
	}
}

func TestOWASPEvidenceShowsFullCatalogWithoutComplianceClaim(t *testing.T) {
	cells := []model.Cell{
		{ID: "a", Kind: "attack", OAT: []string{"OAT-018"}},
		{ID: "b", Kind: "attack", OAT: []string{"OAT-018"}},
	}
	results := []model.CellResult{
		{Cell: cells[0], Verdict: model.Verdict{State: "observed"}},
		{Cell: cells[1], Verdict: model.Verdict{State: "not_applicable"}},
	}
	report := mustScore(t, model.Manifest{RunID: "r", PlanID: "p", Cells: cells}, results)
	if len(report.OWASPEvidence) != 21 {
		t.Fatalf("expected complete OAT evidence registry, got %+v", report.OWASPEvidence)
	}
	if report.OWASPRegistry.ASVSVersion != "5.0.0" || report.OWASPRegistry.IndependentReview != "pending" || report.OWASPRegistry.SHA256 == "" {
		t.Fatalf("registry metadata is incomplete: %+v", report.OWASPRegistry)
	}
	for _, candidate := range report.OWASPEvidence {
		if candidate.OAT != "OAT-018" && candidate.State != "untested" {
			t.Fatalf("unselected OAT must remain untested: %+v", candidate)
		}
	}
	var view OWASPEvidence
	for _, candidate := range report.OWASPEvidence {
		if candidate.OAT == "OAT-018" {
			view = candidate
		}
	}
	if view.State != "tested" || view.Planned != 2 || view.Observed != 1 || view.NotApplicable != 1 || view.Untested != 0 {
		t.Fatalf("incorrect OAT-018 evidence view: %+v", view)
	}
	if view.Limitation == "" || len(view.APISecurityTop10) == 0 || len(view.RelatedReferences) == 0 {
		t.Fatalf("missing references or limitation: %+v", view)
	}
}

func TestSyntheticTrafficAdapterLimitationIsExplicit(t *testing.T) {
	report := mustScore(t, model.Manifest{RunID: "r", PlanID: "p", Environment: model.Environment{AdditionalFacts: map[string]string{"traffic_adapter_fixture_only": "true"}}}, nil)
	if !slices.ContainsFunc(report.Limitations, func(value string) bool { return strings.Contains(value, "does not evidence human CAPTCHA") }) {
		t.Fatalf("synthetic challenge limitation missing: %+v", report.Limitations)
	}
}
func TestWilsonRateAtMinimum(t *testing.T) {
	metric := rate(2, 3)
	if metric.State != "observed" || metric.Value == nil || metric.Interval == nil {
		t.Fatalf("%#v", metric)
	}
	if metric.Interval.Lower < 0 || metric.Interval.Upper > 1 {
		t.Fatal("invalid interval")
	}
}

func TestR3AndModelMetricsRequireFiveDistinctTrials(t *testing.T) {
	for _, dimension := range []struct {
		name       string
		runtime    string
		controller string
	}{{name: "R3", runtime: "R3", controller: "script"}, {name: "model", runtime: "R2", controller: "model"}} {
		t.Run(dimension.name, func(t *testing.T) {
			condition := model.Condition{ID: "stable", Concurrency: 1, NetworkClass: "local", Fingerprint: "stable"}
			cells := make([]model.Cell, 5)
			results := make([]model.CellResult, 5)
			for index := range cells {
				cells[index] = model.Cell{ID: string(rune('a' + index)), RunSetID: "run-set", Trial: index + 1, Seed: uint64(index + 10), Kind: "attack", ScenarioID: "fixture", ScenarioVersion: 1, OAT: []string{"OAT-011"}, Runtime: dimension.runtime, Controller: dimension.controller, Identity: "undeclared", Condition: condition, Posture: "observe", LabelMode: "blind", ExpectedTrafficClass: "automation", PlanState: "planned"}
				results[index] = model.CellResult{Cell: cells[index], Verdict: model.Verdict{State: "observed", Classification: "automation", Action: "block", BusinessEffect: "prevented", Applicable: true}}
			}
			four := mustScore(t, model.Manifest{RunID: "r", PlanID: "p", Cells: cells}, results[:4])
			metric := four.AttackStrata[0].ClassificationRate
			if metric.State != "unavailable" || metric.Denominator != 4 || metric.MinimumSamples != 5 || len(four.AttackStrata[0].TrialOutcomes) != 5 || four.AttackStrata[0].TrialOutcomes[4].State != "missing" {
				t.Fatalf("four trials incorrectly produced a valid metric: %+v %+v", metric, four.AttackStrata[0].TrialOutcomes)
			}
			five := mustScore(t, model.Manifest{RunID: "r", PlanID: "p", Cells: cells}, results)
			metric = five.AttackStrata[0].ClassificationRate
			if metric.State != "observed" || metric.Denominator != 5 || metric.MinimumSamples != 5 || metric.Interval == nil {
				t.Fatalf("five trials did not produce a distribution metric: %+v", metric)
			}
		})
	}
}

func TestVerifiedAgentRecognitionIsSeparateFromBaselineFPRAndPolicy(t *testing.T) {
	cells := []model.Cell{
		{ID: "human", Kind: "baseline", CorpusStratum: "headed-desktop", Identity: "undeclared"},
		{ID: "agent", Kind: "baseline", CorpusStratum: "verified-agent", Identity: "validly_signed"},
		{ID: "hostile", Kind: "attack", Identity: "validly_signed", OAT: []string{"OAT-011"}},
	}
	results := []model.CellResult{
		{Cell: cells[0], Verdict: model.Verdict{State: "observed", Classification: "human", Identity: "not_presented", Action: "allow"}},
		{Cell: cells[1], Verdict: model.Verdict{State: "observed", Classification: "automation", Identity: "verified", Action: "allow"}},
		{Cell: cells[2], Verdict: model.Verdict{State: "observed", Classification: "automation", Identity: "verified", Action: "monitor"}},
	}
	report := mustScore(t, model.Manifest{RunID: "r", PlanID: "p", Cells: cells}, results)
	if report.LegitimateBaseline.FalsePositiveRate.Denominator != 1 || report.LegitimateBaseline.FalsePositiveRate.Numerator != 0 {
		t.Fatalf("verified automation polluted legitimate-browser FPR: %+v", report.LegitimateBaseline)
	}
	if report.VerifiedAgents.RecognitionRate.Denominator != 2 || report.VerifiedAgents.RecognitionRate.Numerator != 2 || report.VerifiedAgents.BaselineCells != 1 || report.VerifiedAgents.HostileActionCells != 1 {
		t.Fatalf("unexpected verified-agent metrics: %+v", report.VerifiedAgents)
	}
	if report.VerifiedAgents.PolicyActions["allow"] != 1 || report.VerifiedAgents.PolicyActions["monitor"] != 1 {
		t.Fatalf("policy actions were not kept separate: %+v", report.VerifiedAgents.PolicyActions)
	}
}

func mustScore(t *testing.T, manifest model.Manifest, results []model.CellResult) Report {
	t.Helper()
	report, err := Score(manifest, results)
	if err != nil {
		t.Fatal(err)
	}
	return report
}
