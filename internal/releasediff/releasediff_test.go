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
