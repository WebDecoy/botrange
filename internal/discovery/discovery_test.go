package discovery

import "testing"

func TestSelectorCoverageKeepsUnboundDenominatorVisible(t *testing.T) {
	views := selectorCoverage([]Route{{Path: "/catalog"}, {Path: "/products/1"}})
	if views[0].State != "unbound" || views[1].State != "bound" || views[2].State != "unbound" {
		t.Fatalf("unexpected coverage: %+v", views)
	}
	if views[0].Reason == "" || views[2].Reason == "" {
		t.Fatal("unbound selectors need an explicit fixed-denominator reason")
	}
}
