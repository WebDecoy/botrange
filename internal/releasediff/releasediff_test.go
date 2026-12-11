package releasediff

import (
	"testing"

	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/scoring"
)

func TestBuildLabelsComparableFindings(t *testing.T) {
	cell := model.Cell{ID: "cell", RouteSelector: "public-catalog"}
	manifest := model.Manifest{RunID: "base", ScoringVersion: "v", Cells: []model.Cell{cell}, ScenarioHashes: []model.NamedHash{}, Target: model.TargetState{}, Detector: model.DetectorEnv{}, Environment: model.Environment{}}
	baseReport := scoring.Report{RunID: "base", PlanID: "p", ScoringVersion: "v", Findings: []scoring.Finding{{Fingerprint: "same", ScenarioID: "s"}, {Fingerprint: "fixed", ScenarioID: "s"}}}
	currentManifest := manifest
	currentManifest.RunID = "current"
	currentReport := scoring.Report{RunID: "current", PlanID: "p", ScoringVersion: "v", Findings: []scoring.Finding{{Fingerprint: "same", ScenarioID: "s"}, {Fingerprint: "new", ScenarioID: "s"}}}
	manifest.PlanID, currentManifest.PlanID = "p", "p"
	diff := Build(manifest, baseReport, currentManifest, currentReport)
	if !diff.Comparable || diff.New != 1 || diff.Fixed != 1 || diff.Unchanged != 1 {
		t.Fatalf("unexpected diff: %+v", diff)
	}
}

func TestBuildNeverCallsIncompatibleFindingNewOrFixed(t *testing.T) {
	base := model.Manifest{RunID: "base", PlanID: "p1", ScoringVersion: "v1"}
	current := model.Manifest{RunID: "current", PlanID: "p2", ScoringVersion: "v2"}
	diff := Build(base, scoring.Report{RunID: "base", PlanID: "p1", ScoringVersion: "v1", Findings: []scoring.Finding{{Fingerprint: "old"}}}, current, scoring.Report{RunID: "current", PlanID: "p2", ScoringVersion: "v2", Findings: []scoring.Finding{{Fingerprint: "new"}}})
	if diff.Comparable || diff.New != 0 || diff.Fixed != 0 || diff.Unavailable != 2 {
		t.Fatalf("incompatible diff mislabeled findings: %+v", diff)
	}
}

func TestBuildAcceptsOnlyTheDeclaredTargetBuildAxis(t *testing.T) {
	base := model.Manifest{RunID: "base", PlanID: "base-plan", ScoringVersion: "v", Target: model.TargetState{Mode: model.TargetLocal, BaseURL: "http://fixture", Build: "release-a"}, Detector: model.DetectorEnv{Adapter: "fixture", Version: "1", ConfigDigest: "policy"}, Cells: []model.Cell{{ID: "base-cell", Seed: 1, ScenarioID: "s", Runtime: "R0"}}}
	current := base
	current.RunID, current.PlanID, current.Target.Build = "current", "current-plan", "release-b"
	current.Cells = []model.Cell{{ID: "current-cell", Seed: 2, ScenarioID: "s", Runtime: "R0"}}
	baseReport := scoring.Report{RunID: "base", PlanID: "base-plan", ScoringVersion: "v", Findings: []scoring.Finding{{Fingerprint: "old", Severity: "high"}}}
	currentReport := scoring.Report{RunID: "current", PlanID: "current-plan", ScoringVersion: "v", Findings: []scoring.Finding{{Fingerprint: "new", Severity: "high"}}}
	declaration := model.ComparisonDeclaration{Axis: "target-build", BaselineValue: "release-a", CurrentValue: "release-b"}
	diff := BuildDeclared(base, baseReport, current, currentReport, declaration)
	if !diff.Comparable || diff.New != 1 || diff.Fixed != 1 || diff.Comparison != declaration {
		t.Fatalf("declared target change was not evaluated: %+v", diff)
	}
	current.Detector.ConfigDigest = "other-policy"
	diff = BuildDeclared(base, baseReport, current, currentReport, declaration)
	if diff.Comparable || diff.New != 0 || diff.Fixed != 0 || diff.Unavailable != 2 {
		t.Fatalf("target declaration hid a policy change: %+v", diff)
	}
}
