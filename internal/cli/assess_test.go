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
			err := (assessmentGate{severity: "low", minimum: 100}).check(test.report)
			var coded *ExitError
			if !errors.As(err, &coded) || coded.ExitCode() != test.code {
				t.Fatalf("got %v, want code %d", err, test.code)
			}
		})
	}
}

func TestAssessmentGatePartialCoverage(t *testing.T) {
	total := 3
	report := assessment.Report{
		Coverage:     assessment.Coverage{Execution: "completed", Workflows: assessment.DimensionCoverage{Observed: 2, Total: &total, TotalKnown: true}},
		Workflows:    []assessment.WorkflowResult{{ID: "missing", State: "untested"}, {ID: "measured", State: "completed"}},
		Inconclusive: []assessment.Inconclusive{{WorkflowID: "missing"}},
		Issues:       []assessment.Issue{{Severity: "medium"}},
	}
	gate := assessmentGate{severity: "high", minimum: 66}
	check := func(want int) {
		t.Helper()
		err := gate.check(report)
		var exit *ExitError
		if want == 0 && err == nil {
			return
		}
		if !errors.As(err, &exit) || exit.ExitCode() != want {
			t.Fatalf("got %v, want code %d", err, want)
		}
	}
	check(0)
	gate.minimum = 67
	check(3)
	gate.minimum = 1
	report.Inconclusive[0].ObservationID = "ambiguous"
	check(3)
	report.Inconclusive[0] = assessment.Inconclusive{WorkflowID: "measured"}
	check(3)
	report.Inconclusive = nil
	gate.severity = "none"
	report.Comparison = &assessment.Comparison{Comparable: true, CoverageLost: 1}
	check(3)
	report.Comparison = nil
	report.Issues[0].Severity = "unknown"
	check(2)
	report.Coverage.Execution = "failed"
	check(4)
}

func TestAssessRejectInvalidThresholds(t *testing.T) {
	for _, args := range [][]string{
		{"--ci-min-coverage", "50"}, {"--ci-fail-severity", "none"},
		{"--ci", "--ci-min-coverage", "0"}, {"--ci", "--ci-min-coverage", "101"},
		{"--ci", "--ci-fail-severity", "other"},
	} {
		cmd := newAssess()
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		cmd.SetArgs(args)
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "ci") {
			t.Fatalf("expected threshold validation for %v, got %v", args, err)
		}
	}
}

func TestAssessmentGateRequiredWorkflowPolicy(t *testing.T) {
	total := 2
	report := assessment.Report{Coverage: assessment.Coverage{Execution: "completed", Workflows: assessment.DimensionCoverage{Observed: 2, Total: &total, TotalKnown: true}}, CIPolicy: &assessment.PolicyEvaluation{Blocked: true}}
	err := (assessmentGate{severity: "none", minimum: 100}).check(report)
	var coded *ExitError
	if !errors.As(err, &coded) || coded.Code != 3 {
		t.Fatalf("policy did not block aggregate pass: %v", err)
	}
}

func TestAssessCLIReportsWorkflowPolicyDecision(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "assessment", "domains")
	temporary := t.TempDir()
	policy := filepath.Join(temporary, "policy.json")
	if err := os.WriteFile(policy, []byte(`{"schema":"assessment-ci-policy.v1","id":"required-commerce","required_workflows":["place-order","view-catalog"],"exceptions":[{"workflow_id":"view-catalog","allowed_state":"untested","owner":"fixture owner","justification":"Preserve the explicit unknown in this synthetic test.","expires_at":"2099-01-01T00:00:00Z"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	command := newRoot()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetErr(&output)
	command.SetArgs([]string{"assess", "--ci", "--ci-fail-severity", "none", "--ci-min-coverage", "50", "--investigation", filepath.Join(root, "commerce-regression-observations.json"), "--workflows", filepath.Join(root, "commerce-workflows.yaml"), "--ci-policy", policy, "--output-dir", filepath.Join(temporary, "assessment")})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "ci_policy=required-commerce status=satisfied sha256=") {
		t.Fatalf("CLI omitted workflow policy decision: %s", output.String())
	}
}

func TestInterpretationRequiresExplicitConsent(t *testing.T) {
	cmd := newAssess()
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetArgs([]string{"--interpretation-model", "local"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "consent") {
		t.Fatalf("missing consent accepted: %v", err)
	}
}

func TestInterpretationPreviewWritesBoundedContextWithoutProvider(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "assessment", "reference")
	temporary := t.TempDir()
	preview := filepath.Join(temporary, "preview.json")
	cmd := newRoot()
	cmd.SetArgs([]string{"assess", "--investigation", filepath.Join(root, "investigation.json"), "--interpretation-preview", preview, "--output-dir", filepath.Join(temporary, "assessment")})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(preview)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "evidence-auth") || !strings.Contains(string(data), `"telemetry": false`) || !strings.Contains(string(data), `"tool_execution": false`) {
		t.Fatalf("unsafe interpretation preview: %s", data)
	}
	cmd = newRoot()
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetArgs([]string{"assess", "--investigation", filepath.Join(root, "investigation.json"), "--interpretation-preview", preview, "--output-dir", filepath.Join(temporary, "second")})
	if err := cmd.Execute(); err == nil {
		t.Fatal("existing preview was overwritten")
	}
}
