package egress

import (
	"errors"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/model"
)

func TestTrackerChargesRetriesRedirectsAndMutations(t *testing.T) {
	budget := model.Budget{Requests: 2, Bytes: 10, Mutations: 1, Concurrency: 1, RatePerSec: 10, TimeoutSec: 10}
	tracker := NewTracker(budget, []model.Cell{{ID: "cell", Budget: budget}})
	now := time.Unix(0, 0)
	first, err := tracker.Reserve("cell", "POST", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.SpendBytes(5); err != nil {
		t.Fatal(err)
	}
	if _, err := tracker.Reserve("cell", "GET", now); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("concurrency not enforced: %v", err)
	}
	first.Finish()
	second, err := tracker.Reserve("cell", "GET", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.SpendBytes(5); err != nil {
		t.Fatal(err)
	}
	second.Finish()
	if _, err := tracker.Reserve("cell", "GET", now); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("request cap not enforced: %v", err)
	}
	requests, bytes, mutations, active, _ := tracker.Snapshot("cell")
	if requests != 2 || bytes != 10 || mutations != 1 || active != 0 {
		t.Fatalf("unexpected usage %d %d %d %d", requests, bytes, mutations, active)
	}
}

func TestTrackerKillSwitch(t *testing.T) {
	budget := model.Budget{Requests: 1, Bytes: 1, Mutations: 0, Concurrency: 1, RatePerSec: 1, TimeoutSec: 1}
	tracker := NewTracker(budget, []model.Cell{{ID: "c", Budget: budget}})
	tracker.Kill()
	if _, err := tracker.Reserve("c", "GET", time.Now()); !errors.Is(err, ErrKilled) {
		t.Fatalf("got %v", err)
	}
}

func TestTrackerEnforcesAggregateCapAcrossCells(t *testing.T) {
	aggregate := model.Budget{Requests: 2, Bytes: 100, Mutations: 2, Concurrency: 2, RatePerSec: 10, TimeoutSec: 10}
	cellBudget := model.Budget{Requests: 2, Bytes: 100, Mutations: 2, Concurrency: 1, RatePerSec: 10, TimeoutSec: 10}
	tracker := NewTracker(aggregate, []model.Cell{{ID: "a", Budget: cellBudget}, {ID: "b", Budget: cellBudget}})
	for _, cellID := range []string{"a", "b"} {
		reservation, err := tracker.Reserve(cellID, "GET", time.Unix(0, 0))
		if err != nil {
			t.Fatal(err)
		}
		reservation.Finish()
	}
	if _, err := tracker.Reserve("a", "GET", time.Unix(0, 0)); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("aggregate cap not enforced: %v", err)
	}
}
