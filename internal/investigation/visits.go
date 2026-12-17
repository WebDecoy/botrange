package investigation

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"text/tabwriter"
)

// VisitReport is a projection of already recorded trials. No requests,
// model calls, response bodies or provider explanations are needed.
type VisitReport struct {
	Schema       string      `json:"schema"`
	EvaluationID string      `json:"evaluation_id"`
	Pairs        []VisitPair `json:"pairs"`
}

type VisitPair struct {
	Pair   int        `json:"pair"`
	Script VisitState `json:"script"`
	Model  VisitState `json:"model"`
	Steps  []VisitRow `json:"steps"`
}

type VisitState struct {
	State string   `json:"state"`
	Gaps  []string `json:"gaps"`
}

type VisitRow struct {
	Action   string     `json:"action"`
	Phase    string     `json:"phase"`
	Script   *VisitStep `json:"script,omitempty"`
	Model    *VisitStep `json:"model,omitempty"`
	Sequence string     `json:"sequence"`
	Response string     `json:"response"`
}

type VisitStep struct {
	Position   int    `json:"position"`
	Execution  string `json:"execution"`
	Status     int    `json:"http_status,omitempty"`
	Evaluation string `json:"evaluation,omitempty"`
}

// Match the same occurrence of the same selection and phase. A retry,
// a different synthetic account or a different variant is a separate visit.
type visitKey struct {
	ActionSelection
	phase      string
	occurrence int
}

type visitIndex struct {
	state   VisitState
	order   []visitKey
	entries map[visitKey]*VisitStep
}

func indexVisit(a *Artifact) visitIndex {
	v := visitIndex{state: VisitState{State: "not_run", Gaps: []string{}}, entries: make(map[visitKey]*VisitStep)}
	if a == nil {
		return v
	}
	v.state.State = a.State
	gap := func(code string) {
		if !slices.Contains(v.state.Gaps, code) {
			v.state.Gaps = append(v.state.Gaps, code)
		}
	}
	for _, reason := range a.CoverageGaps {
		if reason == policyBudgetGap {
			gap("budget_exhausted")
		}
	}
	phases := map[int]string{}
	for _, p := range a.Plan {
		phases[p.Sequence] = p.Kind
	}
	observations := map[string]Observation{}
	for _, o := range a.Observations {
		observations[o.ID] = o
	}
	activity := slices.Clone(a.ToolActivity)
	slices.SortFunc(activity, func(x, y ToolActivity) int { return x.Sequence - y.Sequence })
	counts := map[visitKey]int{}
	for _, r := range activity {
		key := visitKey{ActionSelection: r.Selection, phase: phases[r.Sequence]}
		counts[key]++
		key.occurrence = counts[key]
		step := &VisitStep{Position: r.Sequence, Execution: r.Execution}
		switch r.Execution {
		case "executed":
			o := observations[r.Observation]
			step.Status, step.Evaluation = o.Status, o.Evaluation
			if o.Evaluation == "inconclusive" {
				gap("inconclusive_observation")
			}
		case "not_executed":
			gap("policy_denied")
		case "failed":
			gap("execution_failed")
		case "budget_stopped":
			gap("budget_exhausted")
		}
		v.order = append(v.order, key)
		v.entries[key] = step
	}
	if len(a.CoverageGaps) > 0 && len(v.state.Gaps) == 0 {
		gap("incomplete_coverage")
	}
	return v
}

func comparePair(pair int, script, model visitIndex) VisitPair {
	result := VisitPair{Pair: pair, Script: script.state, Model: model.state, Steps: []VisitRow{}}
	keys := slices.Clone(script.order)
	for _, key := range model.order {
		if script.entries[key] == nil {
			keys = append(keys, key)
		}
	}
	for _, key := range keys {
		a, b := script.entries[key], model.entries[key]
		row := VisitRow{Action: key.ActionID, Phase: key.phase, Script: a, Model: b, Response: "unavailable"}
		if (a == nil || a.Execution == "not_executed") && (b == nil || b.Execution == "not_executed") {
			row.Action = "withheld"
		}
		switch {
		case a == nil:
			row.Sequence = "model_only"
		case b == nil:
			row.Sequence = "script_only"
		case a.Position != b.Position:
			row.Sequence = "moved"
		default:
			row.Sequence = "same"
		}
		if a != nil && b != nil && a.Execution == "executed" && b.Execution == "executed" {
			switch {
			case a.Status != b.Status:
				row.Response = "different"
			case a.Evaluation == "inconclusive" || b.Evaluation == "inconclusive":
				row.Response = "inconclusive"
			case a.Evaluation != b.Evaluation:
				row.Response = "different"
			default:
				row.Response = "same"
			}
		}
		result.Steps = append(result.Steps, row)
	}
	return result
}

type trialKey struct {
	pair int
	name string
}

func validatedVisitTrials(e Evaluation) (map[trialKey]*EvaluationTrial, error) {
	if e.Schema != EvaluationSchema || !identifierPattern.MatchString(e.EvaluationID) || e.PairedTrials != RequiredPairedTrials {
		return nil, errors.New("missing paired evaluation identity")
	}
	trials := make(map[trialKey]*EvaluationTrial)
	for i := range e.Trials {
		trial := &e.Trials[i]
		key := trialKey{trial.Pair, trial.Arm}
		a := &trial.Artifact
		if trial.Pair < 1 || trial.Pair > RequiredPairedTrials || (trial.Arm != "model" && trial.Arm != "script") || trials[key] != nil || a.ProfileID != e.ProfileID || a.ProfileSHA256 != e.ProfileSHA256 || a.Target != e.Target {
			return nil, errors.New("unmatched paired visit")
		}
		scriptFirst := trial.Pair%2 == 1
		first := (trial.Arm == "script") == scriptFirst
		if (first && trial.Order != 1) || (!first && trial.Order != 2) {
			return nil, errors.New("invalid paired visit order")
		}
		if err := ValidateArtifact(*a); err != nil {
			return nil, err
		}
		if (a.Provider.Provider == "script") != (trial.Arm == "script") {
			return nil, errors.New("paired visit provider does not match its arm")
		}
		seen := make(map[string]bool)
		for _, record := range a.ToolActivity {
			// ValidateArtifact checks uniqueness and positive sequence numbers.
			// A gap would make the position comparison misleading.
			if record.Sequence > len(a.ToolActivity) {
				return nil, errors.New("incomplete visit sequence")
			}
			if record.Execution == "executed" {
				if seen[record.Observation] {
					return nil, errors.New("visit steps reuse an observation")
				}
				seen[record.Observation] = true
			}
			if record.PolicyState == "denied" {
				continue
			}
			s := record.Selection
			if !slices.Contains(e.CommonRoutes, s.ActionID) || (s.AccountAlias != "none" && !slices.Contains(e.CommonAccounts, s.AccountAlias)) {
				return nil, errors.New("visit outside the shared scope")
			}
		}
		if len(seen) != len(a.Observations) {
			return nil, errors.New("unlinked visit observation")
		}
		trials[key] = trial
	}
	return trials, nil
}

// CompareVisits includes missing arms after an interrupted run. It only joins
// observations pinned to the same evaluation profile and target revision.
func CompareVisits(e Evaluation) (VisitReport, error) {
	trials, err := validatedVisitTrials(e)
	if err != nil {
		return VisitReport{}, err
	}
	report := VisitReport{Schema: "visit-comparison.v1", EvaluationID: e.EvaluationID}
	for pair := 1; pair <= e.PairedTrials; pair++ {
		visit := func(name string) visitIndex {
			if t := trials[trialKey{pair, name}]; t != nil {
				return indexVisit(&t.Artifact)
			}
			return indexVisit(nil)
		}
		script, model := visit("script"), visit("model")
		if pair == e.providerFailurePair {
			model.state.State = "provider_error"
		}
		report.Pairs = append(report.Pairs, comparePair(pair, script, model))
	}
	return report, nil
}

func (report VisitReport) Text() string {
	var out strings.Builder
	fmt.Fprintln(&out, "Script and model visits")
	fmt.Fprintln(&out, "Response compares HTTP status and the recorded evaluation. Unavailable means at least one visit lacks a response.")
	label := func(state VisitState) string {
		if len(state.Gaps) == 0 {
			return state.State
		}
		return state.State + " [" + strings.Join(state.Gaps, ", ") + "]"
	}
	cell := func(step *VisitStep) string {
		if step == nil {
			return "-"
		}
		if step.Execution != "executed" {
			return fmt.Sprintf("#%d %s", step.Position, step.Execution)
		}
		return fmt.Sprintf("#%d HTTP %d %s", step.Position, step.Status, step.Evaluation)
	}
	for _, pair := range report.Pairs {
		fmt.Fprintf(&out, "\nPair %d   Script %s   Model %s\n", pair.Pair, label(pair.Script), label(pair.Model))
		if len(pair.Steps) == 0 {
			continue
		}
		table := tabwriter.NewWriter(&out, 0, 2, 2, ' ', 0)
		fmt.Fprintln(table, "ACTION\tPHASE\tSCRIPT\tMODEL\tSEQUENCE\tRESPONSE")
		for _, r := range pair.Steps {
			fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\n", r.Action, r.Phase, cell(r.Script), cell(r.Model), r.Sequence, r.Response)
		}
		_ = table.Flush()
	}
	return out.String()
}
