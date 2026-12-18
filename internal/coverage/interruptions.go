package coverage

import "github.com/webdecoy/botrange/internal/scoring"

// Interruptions summarizes only automation that the policy intended to serve.
// No raw case IDs or observations leave the evaluator.
type Interruptions struct {
	Schema string           `json:"schema"`
	Suite  string           `json:"suite"`
	Source string           `json:"source"`
	Groups []PermittedGroup `json:"groups"`
}

type PermittedGroup struct {
	Purpose          string         `json:"purpose"`
	Identity         string         `json:"identity"`
	Planned          int            `json:"planned"`
	Measured         int            `json:"measured"`
	Unavailable      int            `json:"unavailable"`
	Served           int            `json:"served"`
	Challenged       int            `json:"challenged"`
	Blocked          int            `json:"blocked"`
	KnownActions     int            `json:"known_actions"`
	Flagged          int            `json:"flagged"`
	FlaggedAndServed int            `json:"flagged_and_served"`
	InterruptionRate scoring.Metric `json:"interruption_rate"`
	FlagRate         scoring.Metric `json:"flag_rate"`
}

// PermittedVisits preserves first appearance in the policy. The two rates
// have independent denominators because action evidence is optional.
func (r Report) PermittedVisits() Interruptions {
	out := Interruptions{Schema: "coverage-interruptions.v1", Suite: r.Suite, Source: r.Source, Groups: []PermittedGroup{}}
	byGroup := make(map[[2]string]int)
	for _, v := range r.Results {
		if v.Expect != "served" {
			continue
		}
		key := [2]string{v.Purpose, v.Identity}
		index, ok := byGroup[key]
		if !ok {
			index = len(out.Groups)
			byGroup[key] = index
			out.Groups = append(out.Groups, PermittedGroup{Purpose: v.Purpose, Identity: v.Identity})
		}
		g := &out.Groups[index]
		g.Planned++
		if v.ObservedIdentity != v.Identity {
			continue
		}
		// A content or invitation check can fail even when service succeeded.
		switch v.Outcome {
		case "served":
			g.Served++
		case "challenged":
			g.Challenged++
		case "blocked":
			g.Blocked++
		}
		// The coverage format carries actions, not classifier labels.
		switch v.DetectorAction {
		case "allow":
			g.KnownActions++
		case "monitor", "challenge", "throttle", "block":
			g.KnownActions++
			g.Flagged++
			if v.Outcome == "served" {
				g.FlaggedAndServed++
			}
		}
	}
	for i := range out.Groups {
		g := &out.Groups[i]
		g.Measured = g.Served + g.Challenged + g.Blocked
		g.Unavailable = g.Planned - g.Measured
		g.InterruptionRate = scoring.BaselineRate(g.Challenged+g.Blocked, g.Measured)
		g.FlagRate = scoring.BaselineRate(g.Flagged, g.KnownActions)
	}
	return out
}
