package regression

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/scoring"
)

func TestDetectionDropRequiresPracticalAndStatisticalSupport(t *testing.T) {
	baseValue, currentValue := 0.9, 0.5
	base := scoring.Metric{State: "observed", Value: &baseValue, Interval: &scoring.Interval{Lower: 0.8, Upper: 0.95}}
	current := scoring.Metric{State: "observed", Value: &currentValue, Interval: &scoring.Interval{Lower: 0.4, Upper: 0.7}}
	change := detectionDrop("classification_rate", "OAT-011", base, current, 0.2)
	if change.State != "observed" || !change.StatisticallySupported || !change.Regression {
		t.Fatalf("supported practical drop was not a regression: %+v", change)
	}
	current.Interval.Upper = 0.85
	if change := detectionDrop("classification_rate", "OAT-011", base, current, 0.2); change.Regression {
		t.Fatalf("overlapping intervals were called regression: %+v", change)
	}
	current.Interval.Upper = 0.7
	if change := detectionDrop("classification_rate", "OAT-011", base, current, 0.5); change.Regression {
		t.Fatalf("sub-threshold drop was called regression: %+v", change)
	}
}

func TestFalsePositiveRiseDirectionAndUnavailable(t *testing.T) {
	baseValue, currentValue := 0.1, 0.5
	base := scoring.Metric{State: "observed", Value: &baseValue, Interval: &scoring.Interval{Lower: 0.02, Upper: 0.2}}
	current := scoring.Metric{State: "observed", Value: &currentValue, Interval: &scoring.Interval{Lower: 0.3, Upper: 0.7}}
	if change := falsePositiveRise(base, current, 0.2); !change.Regression {
		t.Fatalf("supported FPR rise was not a regression: %+v", change)
	}
	if change := falsePositiveRise(scoring.Metric{State: "unavailable"}, current, 0); change.Regression {
		t.Fatalf("unavailable metric was called regression: %+v", change)
	} else if change.State != "unavailable" || change.Reason == "" {
		t.Fatalf("unavailable metric was rendered as a measured zero: %+v", change)
	}
}

func TestBaselinePinIsMandatory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Compare(path, "missing", path, "missing", "", Thresholds{}, model.ComparisonDeclaration{Axis: "none"}); err == nil {
		t.Fatal("missing baseline pin was accepted")
	}
}

func TestControlledTargetBuildChangePreservesOtherComparabilityChecks(t *testing.T) {
	base := comparableManifest("base", "release-a", "policy-a", "cell-a", 1)
	current := comparableManifest("current", "release-b", "policy-a", "cell-b", 2)
	baseReport := scoring.Report{RunID: "base", PlanID: base.PlanID, ScoringVersion: "v", OAT: []scoring.OATMetrics{{OAT: "OAT-011"}}}
	currentReport := scoring.Report{RunID: "current", PlanID: current.PlanID, ScoringVersion: "v", OAT: []scoring.OATMetrics{{OAT: "OAT-011"}}}

	undeclared := ComparabilityReasons(base, baseReport, current, currentReport)
	if !containsReason(undeclared, "target build differs") {
		t.Fatalf("undeclared target build change was accepted: %v", undeclared)
	}
	declared := model.ComparisonDeclaration{Axis: "target-build", BaselineValue: "release-a", CurrentValue: "release-b"}
	if reasons := ComparabilityReasonsDeclared(base, baseReport, current, currentReport, declared); len(reasons) != 0 {
		t.Fatalf("exact target-only declaration was rejected: %v", reasons)
	}
	current.Detector.ConfigDigest = "policy-b"
	if reasons := ComparabilityReasonsDeclared(base, baseReport, current, currentReport, declared); !containsReason(reasons, "detector policy differs") {
		t.Fatalf("target declaration hid a detector-policy mismatch: %v", reasons)
	}
}

func TestControlledDetectorPolicyChangeRequiresExactValues(t *testing.T) {
	base := comparableManifest("base", "release-a", "policy-a", "cell-a", 1)
	current := comparableManifest("current", "release-a", "policy-b", "cell-b", 2)
	baseReport := scoring.Report{RunID: "base", PlanID: base.PlanID, ScoringVersion: "v"}
	currentReport := scoring.Report{RunID: "current", PlanID: current.PlanID, ScoringVersion: "v"}
	declaration := model.ComparisonDeclaration{Axis: "detector-policy", BaselineValue: "policy-a", CurrentValue: "policy-b"}
	if reasons := ComparabilityReasonsDeclared(base, baseReport, current, currentReport, declaration); len(reasons) != 0 {
		t.Fatalf("exact detector-policy declaration was rejected: %v", reasons)
	}
	declaration.CurrentValue = "wrong"
	if reasons := ComparabilityReasonsDeclared(base, baseReport, current, currentReport, declaration); !containsReason(reasons, "declared detector-policy values") {
		t.Fatalf("incorrect policy declaration was accepted: %v", reasons)
	}
}

func TestNewFindingSeverityGateOnlyFailsNewAtOrAboveThreshold(t *testing.T) {
	baseline := []scoring.Finding{
		{Fingerprint: "unchanged", Severity: "high", Summary: "still present"},
		{Fingerprint: "fixed", Severity: "high", Summary: "removed"},
	}
	current := []scoring.Finding{
		{Fingerprint: "unchanged", Severity: "high", Summary: "still present"},
		{Fingerprint: "new-low", Severity: "low", Summary: "below threshold"},
		{Fingerprint: "new-high", Severity: "high", Summary: "meets threshold"},
	}
	changes, err := findingChanges(baseline, current, true, "medium")
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]FindingChange{}
	for _, change := range changes {
		states[change.Fingerprint] = change
	}
	if states["new-high"].State != "new" || !states["new-high"].Regression {
		t.Fatalf("high new finding did not fail: %+v", states["new-high"])
	}
	if states["new-low"].Regression || states["unchanged"].Regression || states["fixed"].Regression {
		t.Fatalf("lower, unchanged, or fixed finding failed: %+v", states)
	}
}

func comparableManifest(runID, build, policy, cellID string, seed uint64) model.Manifest {
	return model.Manifest{
		RunID: runID, PlanID: "plan-" + runID, ScoringVersion: "v", ScenarioHashes: []model.NamedHash{},
		Cells:       []model.Cell{{ID: cellID, RunSetID: "set-" + runID, Seed: seed, Kind: "attack", ScenarioID: "scenario", ScenarioVersion: 1, RouteSelector: "route", OAT: []string{"OAT-011"}, Runtime: "R0", Controller: "script", Identity: "undeclared", Condition: model.Condition{ID: "stable"}, Posture: "observe", LabelMode: "blind", ExpectedTrafficClass: "automation", Trial: 1}},
		Target:      model.TargetState{Mode: model.TargetLocal, BaseURL: "http://fixture", Build: build},
		Detector:    model.DetectorEnv{Adapter: "fixture", Version: "1", ConfigDigest: policy},
		Environment: model.Environment{},
	}
}

func containsReason(reasons []string, fragment string) bool {
	for _, reason := range reasons {
		if strings.Contains(reason, fragment) {
			return true
		}
	}
	return false
}
