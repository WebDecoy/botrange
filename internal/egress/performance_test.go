package egress

import "testing"

func TestMeasureLocalPerformanceIsBoundedAndSeparated(t *testing.T) {
	result, err := MeasureLocalPerformance(20)
	if err != nil {
		t.Fatal(err)
	}
	if result.Schema != PerformanceSchema || result.Samples != 20 || result.TargetRequests != 60 || result.CaptureEnabled || result.DetectorAdapterEnabled || result.IdentityLeakageObserved {
		t.Fatalf("unexpected result: %+v", result)
	}
	if result.MedianOverheadMillis < -100 || result.P95OverheadMillis > 1000 {
		t.Fatalf("nonsensical timing result: %+v", result)
	}
	if _, err := MeasureLocalPerformance(19); err == nil {
		t.Fatal("undersized sample count was accepted")
	}
}
