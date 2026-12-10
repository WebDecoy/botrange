package regression

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/webdecoy/botrange/internal/scoring"
)

func TestDetectionDropRequiresPracticalAndStatisticalSupport(t *testing.T) {
	baseValue, currentValue := 0.9, 0.5
	base := scoring.Metric{State: "observed", Value: &baseValue, Interval: &scoring.Interval{Lower: 0.8, Upper: 0.95}}
	current := scoring.Metric{State: "observed", Value: &currentValue, Interval: &scoring.Interval{Lower: 0.4, Upper: 0.7}}
	change := detectionDrop("classification_rate", "OAT-011", base, current, 0.2)
	if !change.StatisticallySupported || !change.Regression {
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
	}
}

func TestBaselinePinIsMandatory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Compare(path, "missing", path, "missing", "", Thresholds{}); err == nil {
		t.Fatal("missing baseline pin was accepted")
	}
}
