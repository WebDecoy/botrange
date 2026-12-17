package investigation

import (
	"strings"
	"testing"
)

func TestVisitAuditKeepsIncompleteTrialsOutOfComparisons(t *testing.T) {
	before := recordedVisit("home", "news", "home")
	for _, kind := range []string{"denied", "inconclusive", "budget", "empty", "stopped"} {
		t.Run(kind, func(t *testing.T) {
			after := recordedVisit("home", "news", "home")
			switch kind {
			case "denied":
				after.ToolActivity[1].Execution = "not_executed"
			case "inconclusive":
				after.Observations[1].Evaluation = "inconclusive"
			case "budget":
				after.CoverageGaps = []string{policyBudgetGap}
			case "empty":
				after = recordedVisit()
			case "stopped":
				after.State = "provider_error"
			}
			var a ArmAudit
			a.add(indexVisit(before), indexVisit(after))
			if a.Before.Matched != 3 || a.After.TrialsWithGaps != 1 || a.SequencesCompared != 0 || a.ResponsesCompared != 0 || a.After.Deviated != 0 {
				t.Fatalf("incomplete trial received a verdict: %+v", a)
			}
			if kind == "denied" && a.After.Unmeasured != 1 || kind == "inconclusive" && a.After.Inconclusive != 1 {
				t.Fatal(a)
			}
			if !strings.Contains((VisitAudit{Script: a, Model: a}).Text(), "no comparable evidence") {
				t.Fatal("missing denominator warning")
			}
		})
	}
}

func TestVisitAuditComparisonDenominators(t *testing.T) {
	before := recordedVisit("home", "news", "home")
	after := recordedVisit("home", "news", "home")
	after.Observations[0].Status = 204
	after.Observations[2].Evaluation = "deviated"
	var a ArmAudit
	a.add(indexVisit(before), indexVisit(after))
	a.add(indexVisit(before), indexVisit(recordedVisit("news", "home", "home")))
	after.ToolActivity[0].Selection.VariantID = "other"
	a.add(indexVisit(before), indexVisit(after))
	if a.SequencesCompared != 3 || a.SequencesChanged != 2 || a.ResponsesCompared != 3 || a.ResponsesChanged != 2 || a.After.Deviated != 2 || a.Before.Matched != 9 {
		t.Fatalf("wrong comparison counts: %+v", a)
	}
}
