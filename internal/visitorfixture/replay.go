package visitorfixture

import (
	"context"
	"errors"
	"slices"

	"github.com/webdecoy/botrange/internal/coverage"
)

// ReplayReport compares the recorded and fresh measurements by visitor ID.
// Positions count observed visits, not skipped browser slots.
type ReplayReport struct {
	Schema  string         `json:"schema"`
	Suite   string         `json:"suite"`
	Source  string         `json:"source"`
	Results []ReplayResult `json:"results"`
}

type ReplayResult struct {
	ID               string          `json:"id"`
	RecordedPosition int             `json:"recorded_position,omitempty"`
	FreshPosition    int             `json:"fresh_position,omitempty"`
	Recorded         coverage.Result `json:"recorded"`
	Fresh            coverage.Result `json:"fresh"`
	Sequence         string          `json:"sequence"`
	Response         string          `json:"response"`
}

// Replay accepts only redacted records from the fixed visitors fixture.
// Nothing in the file supplies URLs, headers, browser options or code.
func Replay(ctx context.Context, path string, opts Options) (ReplayReport, error) {
	before, saved, err := coverage.EvaluateRecording(policy, path)
	if err != nil {
		return ReplayReport{}, err
	}
	if saved.Source != "synthetic" || len(saved.Observations)+len(saved.Unavailable) != 3 {
		return ReplayReport{}, errors.New("expected a complete synthetic visitors-v1 recording, including any unavailable browser")
	}
	var order []string
	for _, o := range saved.Observations {
		if o.Identity != "declared" {
			return ReplayReport{}, errors.New("expected declared synthetic visitors")
		}
		order = append(order, o.ID)
	}
	if opts.Order == nil {
		opts.Order = order
		if len(saved.Unavailable) != 0 {
			// The position of a missing visit was never observed.
			opts.Order = append(opts.Order, "qa")
			opts.NoBrowser = true
		}
	}
	fresh, err := collect(ctx, opts)
	if err != nil {
		return ReplayReport{}, err
	}
	after, _, err := evaluate(fresh)
	if err != nil {
		return ReplayReport{}, err
	}
	report := ReplayReport{Schema: "visitor-replay.v1", Suite: before.Suite, Source: before.Source}
	// A skipped browser can shift later positions without reordering the
	// visits that actually ran. Compare those visits on their own as well.
	sharedOrder := func(e coverage.Evidence) []string {
		var ids []string
		for _, o := range e.Observations {
			if saved.Unavailable[o.ID] == "" && fresh.Unavailable[o.ID] == "" {
				ids = append(ids, o.ID)
			}
		}
		return ids
	}
	priorIDs, freshIDs := sharedOrder(saved), sharedOrder(fresh)
	// Both reports are in the same embedded policy order.
	for i, a := range before.Results {
		b := after.Results[i]
		matches := func(o coverage.Observation) bool { return o.ID == a.ID }
		r := ReplayResult{ID: a.ID, Recorded: a, Fresh: b,
			RecordedPosition: slices.IndexFunc(saved.Observations, matches) + 1,
			FreshPosition:    slices.IndexFunc(fresh.Observations, matches) + 1}
		switch {
		case r.RecordedPosition == 0 || r.FreshPosition == 0:
			r.Sequence = "unavailable"
		case slices.Index(priorIDs, r.ID) != slices.Index(freshIDs, r.ID):
			r.Sequence = "moved"
		case r.RecordedPosition != r.FreshPosition:
			r.Sequence = "shifted"
		default:
			r.Sequence = "same"
		}
		switch {
		case a.HTTPStatus == 0 || b.HTTPStatus == 0:
			r.Response = "unavailable"
		case a.HTTPStatus != b.HTTPStatus:
			r.Response = "different"
		case a.Status == "inconclusive" || b.Status == "inconclusive" || a.DetectorAction == "" || b.DetectorAction == "":
			r.Response = "inconclusive"
		case a.DetectorAction != b.DetectorAction || a.Status != b.Status || a.Outcome != b.Outcome || !slices.Equal(a.Reasons, b.Reasons):
			r.Response = "different"
		default:
			r.Response = "same"
		}
		report.Results = append(report.Results, r)
	}
	return report, nil
}
