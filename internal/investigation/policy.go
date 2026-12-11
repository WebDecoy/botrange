package investigation

import (
	"errors"
	"fmt"
	"strings"
)

type Proposal struct {
	ActionID     string `json:"action_id"`
	AccountAlias string `json:"account_alias"`
	VariantID    string `json:"variant_id"`
	Hypothesis   string `json:"hypothesis"`
	Expected     string `json:"expected"`
	Explanation  string `json:"explanation"`
}

type Policy struct {
	profile   Profile
	turns     int
	followups int
	mutations int
	seen      map[string]bool
	initial   map[string]bool
}

type Decision struct {
	Allowed        bool           `json:"allowed"`
	Reason         string         `json:"reason"`
	Resolved       ResolvedAction `json:"resolved,omitempty"`
	Deduplicated   bool           `json:"deduplicated"`
	Turn           int            `json:"turn"`
	FollowupNumber int            `json:"followup_number"`
}

func NewPolicy(profile Profile) (*Policy, error) {
	if err := ValidateProfile(profile); err != nil {
		return nil, err
	}
	initial := map[string]bool{}
	for _, action := range profile.InitialScript {
		initial[selectionKey(action)] = true
	}
	return &Policy{profile: profile, seen: map[string]bool{}, initial: initial}, nil
}

func (p *Policy) Validate(proposal Proposal) (Decision, error) {
	return p.validate(proposal, true, false)
}

// ValidateInitial applies the same resolution, mutation, and deduplication
// boundary without charging an agent turn or follow-up. Initial actions are
// profile-authored, not provider-authored.
func (p *Policy) ValidateInitial(proposal Proposal) (Decision, error) {
	return p.validate(proposal, false, true)
}

func (p *Policy) validate(proposal Proposal, chargeTurn, requireInitial bool) (Decision, error) {
	if chargeTurn {
		p.turns++
	}
	decision := Decision{Turn: p.turns, Reason: "policy denied the proposal"}
	if p.turns > p.profile.Budget.MaxTurns {
		decision.Reason = "investigation turn budget exhausted"
		return decision, errors.New(decision.Reason)
	}
	if !safeText(proposal.Hypothesis, 512) || !safeText(proposal.Expected, 512) || !safeText(proposal.Explanation, 512) {
		decision.Reason = "proposal requires bounded hypothesis, expectation, and explanation"
		return decision, errors.New(decision.Reason)
	}
	selection := ActionSelection{ActionID: proposal.ActionID, AccountAlias: proposal.AccountAlias, VariantID: proposal.VariantID}
	resolved, err := Resolve(p.profile, selection)
	if err != nil {
		decision.Reason = err.Error()
		return decision, err
	}
	key := selectionKey(selection)
	if requireInitial && !p.initial[key] {
		decision.Reason = "initial action is outside the pinned initial script"
		return decision, errors.New(decision.Reason)
	}
	if p.seen[key] {
		decision.Reason = "duplicate trial was suppressed"
		decision.Deduplicated = true
		return decision, errors.New(decision.Reason)
	}
	isInitial := requireInitial || p.initial[key]
	if !isInitial {
		if p.followups >= p.profile.Budget.MaxFollowups {
			decision.Reason = "investigation follow-up budget exhausted"
			return decision, errors.New(decision.Reason)
		}
		p.followups++
	}
	if resolved.Route.Effect == "mutation" {
		if p.profile.Lifecycle.Mode != "managed" || p.mutations >= p.profile.Budget.Traffic.Mutations {
			decision.Reason = "mutation is outside lifecycle authority or budget"
			return decision, errors.New(decision.Reason)
		}
		p.mutations++
	}
	p.seen[key] = true
	decision.Allowed = true
	decision.Reason = "proposal is within the pinned profile and remaining budgets"
	decision.Resolved = resolved
	decision.FollowupNumber = p.followups
	return decision, nil
}

// ValidateReproduction revalidates the exact action selected by an earlier
// allowed proposal. It cannot introduce a route, alias, variant, or mutation
// beyond the pinned profile and remaining policy budget.
func (p *Policy) ValidateReproduction(selection ActionSelection) (Decision, error) {
	decision := Decision{Turn: p.turns, FollowupNumber: p.followups, Reason: "policy denied the reproduction"}
	resolved, err := Resolve(p.profile, selection)
	if err != nil {
		decision.Reason = err.Error()
		return decision, err
	}
	if !p.seen[selectionKey(selection)] {
		decision.Reason = "reproduction does not match a previously allowed action"
		return decision, errors.New(decision.Reason)
	}
	if resolved.Route.Effect == "mutation" {
		if p.profile.Lifecycle.Mode != "managed" || p.mutations >= p.profile.Budget.Traffic.Mutations {
			decision.Reason = "reproduction mutation is outside lifecycle authority or budget"
			return decision, errors.New(decision.Reason)
		}
		p.mutations++
	}
	decision.Allowed = true
	decision.Reason = "exact reproduction matches a previously allowed action and remaining policy budget"
	decision.Resolved = resolved
	return decision, nil
}

func (p *Policy) Remaining() (turns, followups, mutations int) {
	return p.profile.Budget.MaxTurns - p.turns, p.profile.Budget.MaxFollowups - p.followups, p.profile.Budget.Traffic.Mutations - p.mutations
}

func selectionKey(selection ActionSelection) string {
	return fmt.Sprintf("%s\x00%s\x00%s", strings.TrimSpace(selection.ActionID), strings.TrimSpace(selection.AccountAlias), strings.TrimSpace(selection.VariantID))
}
