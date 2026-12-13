package exporter

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/assessment"
)

func TestAssessmentSARIFStableDedupAndNoInventedSourceLocation(t *testing.T) {
	issue := assessment.Issue{ID: "issue-acf097a2181499c5", WorkflowID: "place-order", PolicyID: "automated-order-policy", Observed: "completed", Impact: "A synthetic order completed.", Severity: "medium", EvidenceRefs: []string{"evidence-one"}, ReproductionRefs: []string{"evidence-two"}, RecommendedFix: "Enforce the policy before commit."}
	a := BuildAssessmentSARIF(assessment.Report{Issues: []assessment.Issue{issue}}, "test")
	b := BuildAssessmentSARIF(assessment.Report{Issues: []assessment.Issue{issue}}, "test")
	first, second := a.Runs[0].Results[0], b.Runs[0].Results[0]
	if first.PartialFingerprints["botrange/v1"] != second.PartialFingerprints["botrange/v1"] {
		t.Fatal("same issue did not deduplicate across runs")
	}
	if first.LogicalLocations[0].Kind != "workflow" || first.Properties.LocationStatus != "not_provided" {
		t.Fatalf("source location was not truthful: %+v", first)
	}
	data, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, invented := range []string{"physicalLocation", "artifactLocation", "startLine", "file://"} {
		if strings.Contains(string(data), invented) {
			t.Fatalf("invented location %q", invented)
		}
	}
}
