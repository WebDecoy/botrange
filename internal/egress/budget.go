package egress

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/webdecoy/botrange/internal/model"
)

var (
	ErrBudgetExceeded         = errors.New("egress budget exceeded")
	ErrKilled                 = errors.New("operator kill switch active")
	ErrUnsupportedFraming     = errors.New("unsupported request framing")
	ErrTLSBoundaryUnavailable = errors.New("HTTPS inspection boundary unavailable")
)

type usage struct {
	requests  int
	bytes     int64
	mutations int
	active    int
	times     []time.Time
}

type Tracker struct {
	mu        sync.Mutex
	aggregate model.Budget
	cells     map[string]model.Budget
	total     usage
	perCell   map[string]*usage
	killed    bool
}

type Reservation struct {
	tracker *Tracker
	cellID  string
	done    bool
}

func NewTracker(aggregate model.Budget, cells []model.Cell) *Tracker {
	budgets := make(map[string]model.Budget, len(cells))
	perCell := make(map[string]*usage, len(cells))
	for _, cell := range cells {
		budgets[cell.ID] = cell.Budget
		perCell[cell.ID] = &usage{}
	}
	return &Tracker{aggregate: aggregate, cells: budgets, perCell: perCell}
}

func (t *Tracker) Reserve(cellID, method string, now time.Time) (*Reservation, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.killed {
		return nil, ErrKilled
	}
	cellBudget, ok := t.cells[cellID]
	if !ok {
		return nil, fmt.Errorf("unknown cell %q", cellID)
	}
	cell := t.perCell[cellID]
	mutation := isMutation(method)
	if err := checkUsage("aggregate", &t.total, t.aggregate, mutation, now); err != nil {
		return nil, err
	}
	if err := checkUsage("cell "+cellID, cell, cellBudget, mutation, now); err != nil {
		return nil, err
	}
	spend := func(u *usage) {
		u.requests++
		u.active++
		u.times = append(u.times, now)
		if mutation {
			u.mutations++
		}
	}
	spend(&t.total)
	spend(cell)
	return &Reservation{tracker: t, cellID: cellID}, nil
}

func checkUsage(label string, current *usage, budget model.Budget, mutation bool, now time.Time) error {
	if current.requests >= budget.Requests {
		return fmt.Errorf("%w: %s request cap", ErrBudgetExceeded, label)
	}
	if current.active >= budget.Concurrency {
		return fmt.Errorf("%w: %s concurrency cap", ErrBudgetExceeded, label)
	}
	if mutation && current.mutations >= budget.Mutations {
		return fmt.Errorf("%w: %s mutation cap", ErrBudgetExceeded, label)
	}
	cut := now.Add(-time.Second)
	count := 0
	for _, at := range current.times {
		if at.After(cut) {
			count++
		}
	}
	if count >= budget.RatePerSec {
		return fmt.Errorf("%w: %s rate cap", ErrBudgetExceeded, label)
	}
	return nil
}

func (r *Reservation) SpendBytes(count int64) error {
	if count <= 0 {
		return nil
	}
	t := r.tracker
	t.mu.Lock()
	defer t.mu.Unlock()
	cell := t.perCell[r.cellID]
	if t.total.bytes+count > t.aggregate.Bytes {
		return fmt.Errorf("%w: aggregate byte cap", ErrBudgetExceeded)
	}
	if cell.bytes+count > t.cells[r.cellID].Bytes {
		return fmt.Errorf("%w: cell %s byte cap", ErrBudgetExceeded, r.cellID)
	}
	t.total.bytes += count
	cell.bytes += count
	return nil
}

// SpendDetectorBytes charges a detector poll response to the aggregate byte
// budget only. A cell's byte budget bounds what the cell draws from the
// target, and on a real site the pages alone can use all of it; charging the
// detector's answer to the same budget would cut that answer off. The poll is
// still bounded by the aggregate budget, the cell's request budget, and the
// adapter's own response size and poll count limits.
func (r *Reservation) SpendDetectorBytes(count int64) error {
	if count <= 0 {
		return nil
	}
	t := r.tracker
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.total.bytes+count > t.aggregate.Bytes {
		return fmt.Errorf("%w: aggregate byte cap", ErrBudgetExceeded)
	}
	t.total.bytes += count
	return nil
}

func (r *Reservation) Finish() {
	if r == nil || r.done {
		return
	}
	t := r.tracker
	t.mu.Lock()
	defer t.mu.Unlock()
	t.total.active--
	t.perCell[r.cellID].active--
	r.done = true
}

func (t *Tracker) Kill() { t.mu.Lock(); t.killed = true; t.mu.Unlock() }

func (t *Tracker) Snapshot(cellID string) (requests int, bytes int64, mutations int, active int, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	value, ok := t.perCell[cellID]
	if !ok {
		return 0, 0, 0, 0, false
	}
	return value.requests, value.bytes, value.mutations, value.active, true
}

func isMutation(method string) bool {
	return method != "GET" && method != "HEAD" && method != "OPTIONS"
}
