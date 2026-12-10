package scoring

import (
	"slices"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/model"
)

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
