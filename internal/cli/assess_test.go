package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/assessment"
)

func TestAssessEndToEndReferenceAndCIResultCodes(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "assessment", "reference")
	output := filepath.Join(t.TempDir(), "assessment")
	command := newRoot()
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&stdout)
	command.SetArgs([]string{"assess", "--investigation", filepath.Join(root, "investigation.json"), "--output-dir", output})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "Partial coverage · 0 confirmed weaknesses") {
		t.Fatalf("first screen missing: %s", stdout.String())
	}
	for _, name := range []string{"assessment.json", "index.html", "evidence/evidence-auth.json"} {
		if _, err := os.Stat(filepath.Join(output, name)); err != nil {
			t.Fatal(err)
		}
	}

	one := 1
	cases := []struct {
		name   string
		report assessment.Report
		code   int
	}{
		{name: "regression", report: assessment.Report{Coverage: assessment.Coverage{Execution: "completed", Workflows: assessment.DimensionCoverage{Observed: 1, Total: &one, TotalKnown: true}}, Issues: []assessment.Issue{{ID: "issue-one"}}}, code: 2},
		{name: "insufficient", report: assessment.Report{Coverage: assessment.Coverage{Execution: "completed", Workflows: assessment.DimensionCoverage{TotalKnown: false}}}, code: 3},
		{name: "incomparable baseline", report: assessment.Report{Coverage: assessment.Coverage{Execution: "completed", Workflows: assessment.DimensionCoverage{Observed: 1, Total: &one, TotalKnown: true}}, Comparison: &assessment.Comparison{Incomparable: 1}}, code: 3},
		{name: "lost baseline coverage", report: assessment.Report{Coverage: assessment.Coverage{Execution: "completed", Workflows: assessment.DimensionCoverage{Observed: 1, Total: &one, TotalKnown: true}}, Comparison: &assessment.Comparison{Comparable: true, CoverageLost: 1}}, code: 3},
		{name: "execution", report: assessment.Report{Coverage: assessment.Coverage{Execution: "failed", Workflows: assessment.DimensionCoverage{Observed: 1, Total: &one, TotalKnown: true}}}, code: 4},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			err := assessmentCIError(test.report)
			var coded *ExitError
			if !errors.As(err, &coded) || coded.ExitCode() != test.code {
				t.Fatalf("got %v, want code %d", err, test.code)
			}
		})
	}
}
