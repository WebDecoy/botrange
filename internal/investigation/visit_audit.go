package investigation

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"text/tabwriter"
)

// VisitAudit contains only totals. It carries no actions, identifiers,
// model text, response content or links back to private evidence.
type VisitAudit struct {
	Schema string   `json:"schema"`
	Pairs  int      `json:"pairs"`
	Script ArmAudit `json:"script"`
	Model  ArmAudit `json:"model"`
}

type ArmAudit struct {
	Before            EvidenceCounts `json:"before"`
	After             EvidenceCounts `json:"after"`
	SequencesCompared int            `json:"sequences_compared"`
	SequencesChanged  int            `json:"sequences_changed"`
	ResponsesCompared int            `json:"responses_compared"`
	ResponsesChanged  int            `json:"responses_changed"`
}

type EvidenceCounts struct {
	Matched        int `json:"matched"`
	Deviated       int `json:"deviated"`
	Inconclusive   int `json:"inconclusive"`
	Unmeasured     int `json:"unmeasured"`
	TrialsWithGaps int `json:"trials_with_gaps"`
}

func (c *EvidenceCounts) count(v visitIndex) bool {
	complete := v.state.State == "completed" && len(v.state.Gaps) == 0 && len(v.order) > 0
	for _, step := range v.entries {
		switch step.Evaluation {
		case "matched":
			c.Matched++
		case "deviated":
			c.Deviated++
		case "inconclusive":
			c.Inconclusive++
			complete = false
		default:
			c.Unmeasured++
			complete = false
		}
	}
	if !complete {
		c.TrialsWithGaps++
	}
	return complete
}

func (a *ArmAudit) add(before, after visitIndex) {
	left := a.Before.count(before)
	right := a.After.count(after)
	if !left || !right {
		return
	}
	a.SequencesCompared++
	if !slices.Equal(before.order, after.order) {
		a.SequencesChanged++
		return
	}
	// Different preceding steps may change state. Only compare responses
	// for complete trials with the same ordered selections.
	for _, k := range before.order {
		x, y := before.entries[k], after.entries[k]
		a.ResponsesCompared++
		if x.Status != y.Status || x.Evaluation != y.Evaluation {
			a.ResponsesChanged++
		}
	}
}

// CompareVisitRuns summarizes two independently recorded evaluations.
// Matching metadata is a comparability check, not proof of provenance.
func CompareVisitRuns(before, after Evaluation) (VisitAudit, error) {
	if before.EvaluationID == after.EvaluationID {
		return VisitAudit{}, errors.New("expected two distinct evaluation IDs")
	}
	if before.ProfileID != after.ProfileID || before.ProfileSHA256 != after.ProfileSHA256 || before.Target != after.Target || before.Runtime != after.Runtime ||
		before.CommonPolicy != after.CommonPolicy || !slices.Equal(before.CommonRoutes, after.CommonRoutes) || !slices.Equal(before.CommonAccounts, after.CommonAccounts) ||
		!slices.Equal(before.ScriptPlan, after.ScriptPlan) || !slices.Equal(before.SecureControls, after.SecureControls) {
		return VisitAudit{}, errors.New("evaluations have different profiles, target revisions, plans or policies")
	}
	read := func(e Evaluation) (map[trialKey]*EvaluationTrial, error) {
		if err := ValidateEvaluation(e); err != nil {
			return nil, errors.New("expected a complete paired evaluation")
		}
		return validatedVisitTrials(e)
	}
	first, err := read(before)
	if err != nil {
		return VisitAudit{}, err
	}
	second, err := read(after)
	if err != nil {
		return VisitAudit{}, err
	}
	report := VisitAudit{Schema: "visit-audit.v1", Pairs: RequiredPairedTrials}
	for key, x := range first {
		y := second[key]
		if y == nil || x.Seed != y.Seed || x.Artifact.Provider != y.Artifact.Provider {
			return VisitAudit{}, errors.New("evaluations have different trial seeds or provider settings")
		}
		arm := &report.Script
		if key.name == "model" {
			arm = &report.Model
		}
		arm.add(indexVisit(&x.Artifact), indexVisit(&y.Artifact))
	}
	return report, nil
}

func (r VisitAudit) Text() string {
	var out strings.Builder
	fmt.Fprintf(&out, "Recorded evidence across two runs (%d pairs per run)\n", r.Pairs)
	w := tabwriter.NewWriter(&out, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "VISITS\tRUN\tMATCHED\tDEVIATED\tINCONCLUSIVE\tUNMEASURED\tTRIALS WITH GAPS")
	row := func(name, run string, c EvidenceCounts) {
		fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%d\t%d\n", name, run, c.Matched, c.Deviated, c.Inconclusive, c.Unmeasured, c.TrialsWithGaps)
	}
	row("Script", "Before", r.Script.Before)
	row("Script", "After", r.Script.After)
	row("Model", "Before", r.Model.Before)
	row("Model", "After", r.Model.After)
	_ = w.Flush()
	fmt.Fprintln(&out, "\nChanges among comparable trials")
	ratio := func(n, total int) string {
		if total == 0 {
			return "no comparable evidence"
		}
		return fmt.Sprintf("%d of %d changed", n, total)
	}
	for _, item := range []struct {
		name string
		arm  ArmAudit
	}{{"Script", r.Script}, {"Model", r.Model}} {
		a := item.arm
		fmt.Fprintf(&out, "%s    sequences %s    responses %s\n", item.name, ratio(a.SequencesChanged, a.SequencesCompared), ratio(a.ResponsesChanged, a.ResponsesCompared))
	}
	fmt.Fprintln(&out, "Response comparisons require complete, identical visit sequences. Deviations are differences from recorded expectations.")
	return out.String()
}
