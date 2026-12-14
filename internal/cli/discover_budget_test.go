package cli

import (
	"testing"

	"github.com/webdecoy/botrange/internal/model"
)

func TestDiscoveryBudgetReplacesRunBudgetWithinBounds(t *testing.T) {
	cfg := model.Config{Budgets: model.Budget{Requests: 300, Bytes: 8 << 20, Mutations: 0, Concurrency: 4, RatePerSec: 5, TimeoutSec: 120}}
	if err := applyDiscoveryBudget(&cfg, defaultDiscoveryRequests, defaultDiscoveryBytes); err != nil {
		t.Fatal(err)
	}
	if cfg.Budgets.Requests != 1000 || cfg.Budgets.Bytes != 50<<20 {
		t.Fatalf("default discovery budget not applied: %+v", cfg.Budgets)
	}
	if cfg.Budgets.Mutations != 0 || cfg.Budgets.Concurrency != 4 || cfg.Budgets.RatePerSec != 5 || cfg.Budgets.TimeoutSec != 120 {
		t.Fatalf("discovery budget changed an unrelated limit: %+v", cfg.Budgets)
	}
	for _, tc := range []struct {
		requests int
		bytes    int64
	}{{0, 1}, {maxDiscoveryRequests + 1, 1}, {1, 0}, {1, maxDiscoveryBytes + 1}} {
		if err := applyDiscoveryBudget(&cfg, tc.requests, tc.bytes); err == nil {
			t.Fatalf("out-of-range budget accepted: %+v", tc)
		}
	}
}
