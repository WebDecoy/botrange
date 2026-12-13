package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/assessment"
)

func newAssess() *cobra.Command {
	var investigationPath, discoveryPath, workflowPath, outputDir, baselinePath, baselineSHA256, interpretationPath, inputRoot, ciPolicyPath string
	var controlPath, controlPin, localModel, interpretationPreview string
	var localPort int
	var modelTimeout time.Duration
	var evidencePaths []string
	var ci, allowRevisionChange, interpretationConsent bool
	var gate assessmentGate
	cmd := &cobra.Command{Use: "assess", Short: "Build a deterministic offline business-outcome assessment from existing artifacts", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if !ci && (cmd.Flags().Changed("ci-min-coverage") || cmd.Flags().Changed("ci-fail-severity")) {
			return errors.New("assessment thresholds require --ci")
		}
		if !ci && ciPolicyPath != "" {
			return errors.New("ci-policy requires --ci")
		}
		if gate.minimum < 1 || gate.minimum > 100 || (gate.severity != "none" && assessment.SeverityRank(gate.severity) == 1) {
			return errors.New("ci-min-coverage must be 1 to 100 and ci-fail-severity must be low, medium, high, critical or none")
		}
		if baselinePath == "" && (allowRevisionChange || baselineSHA256 != "") {
			return errors.New("baseline options require --baseline")
		}
		var interpreter assessment.Interpreter
		if localModel != "" {
			if !interpretationConsent {
				return errors.New("local interpretation requires --interpretation-consent after reviewing the documented provider boundary")
			}
			if interpretationPath != "" {
				return errors.New("choose a local model or a replay, not both")
			}
			local, err := assessment.NewLocalInterpreter(localModel, localPort)
			if err != nil {
				return err
			}
			interpreter = local
		} else if interpretationConsent {
			return errors.New("interpretation consent requires --interpretation-model")
		}
		var preview func(assessment.InterpretationFacts) error
		if interpretationPreview != "" {
			preview = func(facts assessment.InterpretationFacts) error {
				value, err := assessment.PreviewInterpretationContext(facts)
				if err != nil {
					return err
				}
				data, err := json.MarshalIndent(value, "", "  ")
				if err != nil {
					return err
				}
				return writeExclusive(interpretationPreview, append(data, '\n'), 0o640)
			}
		}
		if modelTimeout <= 0 || modelTimeout > time.Minute {
			return errors.New("interpretation timeout must be positive and at most one minute")
		}
		paths := []string{controlPath, investigationPath, discoveryPath, workflowPath, baselinePath, interpretationPath}
		paths = append(paths, evidencePaths...)
		if inputRoot == "" {
			inputRoot = commonInputRoot(paths)
		}
		report, buildErr := assessment.Build(assessment.BuildOptions{Interpreter: interpreter, InterpretationTimeout: modelTimeout, InterpretationPreview: preview, ControlPath: controlPath, ControlSHA256: controlPin, AllowRevisionChange: allowRevisionChange, InvestigationPath: investigationPath, DiscoveryPath: discoveryPath, EvidencePaths: evidencePaths, WorkflowPath: workflowPath, BaselinePath: baselinePath, BaselineSHA256: baselineSHA256, InterpretationPath: interpretationPath, InputRoot: inputRoot, ToolVersion: Version, Now: time.Now().UTC()})
		var integrityErr *assessment.IntegrityError
		if buildErr != nil && !errors.As(buildErr, &integrityErr) {
			return buildErr
		}
		if ciPolicyPath != "" {
			policy, err := assessment.LoadCIPolicy(ciPolicyPath)
			if err != nil {
				return fmt.Errorf("invalid CI policy: %w", err)
			}
			evaluation := assessment.EvaluateCIPolicy(report, policy, time.Now().UTC())
			report.CIPolicy = &evaluation
		}
		jsonPath, htmlPath, err := assessment.WriteBundle(outputDir, report)
		if err != nil {
			return err
		}
		coverage := "0 protected workflows observed · total unknown"
		if report.Coverage.Workflows.TotalKnown {
			coverage = fmt.Sprintf("%d/%d protected workflows assessed · %d%%", report.Coverage.Workflows.Observed, *report.Coverage.Workflows.Total, *report.Coverage.Workflows.Percent)
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\n%s\n%s\nNext action · %s\nassessment_json=%s\nassessment_html=%s\n", report.Headline.Title, coverage, report.Headline.Summary, report.Headline.NextAction, jsonPath, htmlPath)
		if report.CIPolicy != nil {
			status := "satisfied"
			if report.CIPolicy.Blocked {
				status = "blocked"
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "ci_policy=%s status=%s sha256=%s\n", report.CIPolicy.PolicyID, status, report.CIPolicy.SHA256)
		}
		for _, pair := range report.MatchedControls {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "synthetic_control=%s state=%s %s\n", pair.WorkflowID, pair.State, pair.Reason)
		}
		if report.Interpretation.Enabled {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "interpretation=%s calls=%d suggestions=%d %s\n", report.Interpretation.State, report.Costs.ModelCalls, len(report.Interpretation.Suggestions), report.Interpretation.FallbackReason)
		}
		if integrityErr != nil {
			if ci {
				return &ExitError{Code: 5, Err: integrityErr}
			}
			return integrityErr
		}
		if ci {
			return gate.check(report)
		}
		return nil
	}}
	cmd.Flags().StringVar(&controlPath, "control", "", "approved synthetic reference in assessment-observations.v1 format")
	cmd.Flags().StringVar(&controlPin, "control-sha256", "", "required digest of the approved reference")
	cmd.Flags().StringVar(&localModel, "interpretation-model", "", "opt in to one categorical interpretation using a local model ID")
	cmd.Flags().BoolVar(&interpretationConsent, "interpretation-consent", false, "consent to send the previewed categorical context to the loopback provider")
	cmd.Flags().StringVar(&interpretationPreview, "interpretation-preview", "", "write the redacted provider context and compiled limits without requiring a model")
	cmd.Flags().IntVar(&localPort, "interpretation-port", 1234, "local inference port on 127.0.0.1")
	cmd.Flags().DurationVar(&modelTimeout, "interpretation-timeout", 30*time.Second, "local inference deadline (maximum 60s)")
	cmd.Flags().StringVar(&investigationPath, "investigation", "", "investigation.v1 or normalized assessment-observations.v1 input")
	cmd.Flags().StringVar(&discoveryPath, "discovery", "", "optional discovery.v1 input; may be used alone after an incomplete run")
	cmd.Flags().StringArrayVar(&evidencePaths, "evidence", nil, "optional normalized assessment-observations.v1 input; repeatable")
	cmd.Flags().StringVar(&workflowPath, "workflows", "", "optional assessment-workflows.v1 YAML expectations")
	cmd.Flags().StringVar(&baselinePath, "baseline", "", "optional pinned prior assessment.v1 report")
	cmd.Flags().StringVar(&baselineSHA256, "baseline-sha256", "", "required SHA-256 pin when --baseline is used")
	cmd.Flags().StringVar(&interpretationPath, "interpretation-response", "", "optional local constrained interpretation response (no provider is contacted)")
	cmd.Flags().StringVar(&inputRoot, "input-root", "", "directory containing all inputs and referenced evidence (defaults to their common directory)")
	cmd.Flags().StringVar(&ciPolicyPath, "ci-policy", "", "versioned assessment-ci-policy.v1 JSON rules for named required workflows")
	cmd.Flags().StringVar(&outputDir, "output-dir", "assessment", "self-contained output directory")
	cmd.Flags().BoolVar(&allowRevisionChange, "allow-revision-change", false, "compare two known revisions while retaining the other baseline checks")
	cmd.Flags().IntVar(&gate.minimum, "ci-min-coverage", 100, "minimum percent of declared workflows assessed, from 1 to 100")
	cmd.Flags().StringVar(&gate.severity, "ci-fail-severity", "low", "fail on confirmed issues at or above low, medium, high, critical, or none")
	cmd.Flags().BoolVar(&ci, "ci", false, "return documented assessment result codes (2 regression, 3 insufficient evidence, 4 execution failure, 5 integrity failure)")
	cmd.AddCommand(newAssessBrowserCheck())
	return cmd
}

type assessmentGate struct {
	severity string
	minimum  int
}

func (g assessmentGate) check(report assessment.Report) error {
	if report.Coverage.Execution == "failed" || len(report.ToolingFailures) > 0 {
		return &ExitError{Code: 4, Err: errors.New("assessment execution failure")}
	}
	if report.CIPolicy != nil && report.CIPolicy.Blocked {
		return &ExitError{Code: 3, Err: errors.New("required workflow CI policy blocked the assessment")}
	}
	// New and persistent contradictions are also current issues. Use the
	// current severity for both so a baseline cannot bypass the configured gate.
	for _, issue := range report.Issues {
		rank := assessment.SeverityRank(issue.Severity)
		if rank == 1 || (g.severity != "none" && rank >= assessment.SeverityRank(g.severity)) {
			return &ExitError{Code: 2, Err: errors.New("confirmed assessment regression")}
		}
	}
	if c := report.Comparison; c != nil && (!c.Comparable || c.Incomparable > 0 || c.Inconclusive > 0 || c.CoverageLost > 0) {
		return &ExitError{Code: 3, Err: errors.New("insufficient comparable baseline evidence")}
	}
	coverage := report.Coverage.Workflows
	if report.Coverage.Execution != "completed" || !coverage.TotalKnown || coverage.Total == nil || *coverage.Total == 0 || coverage.Observed*100 < g.minimum*(*coverage.Total) {
		return &ExitError{Code: 3, Err: errors.New("insufficient assessment coverage")}
	}
	// A lower coverage target can excuse untested workflows only. Never
	// suppress a contradiction, ambiguous observation or missing reproduction.
	untested := make(map[string]bool)
	for _, w := range report.Workflows {
		if w.State == "untested" {
			untested[w.ID] = true
		}
	}
	for _, gap := range report.Inconclusive {
		if gap.ObservationID != "" || !untested[gap.WorkflowID] {
			return &ExitError{Code: 3, Err: errors.New("insufficient assessment evidence")}
		}
	}
	return nil
}

// ExitError lets the executable preserve machine-readable CI result classes.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string { return e.Err.Error() }
func (e *ExitError) Unwrap() error { return e.Err }
func (e *ExitError) ExitCode() int { return e.Code }

func newAssessBrowserCheck() *cobra.Command {
	var output string
	var controlledFailure bool
	cmd := &cobra.Command{Use: "browser-check", Short: "Run a bounded local synthetic browser lifecycle diagnostic", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		result := assessment.RunLocalBrowserCheck(cmd.Context(), controlledFailure)
		if err := assessment.WriteBrowserCheck(output, result); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "browser_check=%s\nstate=%s\nstage=%s\nloaded=%t\nprofile_cleanup=%s\n", output, result.State, result.Stage, result.Loaded, result.ProfileCleanup)
		if result.ProfileCleanup != "complete" {
			return fmt.Errorf("browser profile cleanup incomplete, see %s", output)
		}
		if result.State != "completed" && !controlledFailure {
			return fmt.Errorf("local browser check failed at %s; see %s", result.Stage, output)
		}
		if controlledFailure && (result.Failure == nil || result.Failure.Stage != "navigation" || result.Failure.Category != "blocked_port" || result.Loaded || result.State != "failed") {
			return fmt.Errorf("controlled navigation failure was not observed; browser stopped at %s", result.Stage)
		}
		return nil
	}}
	cmd.Flags().StringVar(&output, "output", ".botrange/browser-check.json", "diagnostic output path")
	cmd.Flags().BoolVar(&controlledFailure, "controlled-failure", false, "exercise a browser-blocked loopback navigation")
	return cmd
}

func commonInputRoot(paths []string) string {
	absolute := []string{}
	for _, path := range paths {
		if path == "" {
			continue
		}
		value, err := filepath.Abs(path)
		if err == nil {
			absolute = append(absolute, value)
		}
	}
	if len(absolute) == 0 {
		value, _ := os.Getwd()
		return value
	}
	root := filepath.Dir(absolute[0])
	for _, path := range absolute[1:] {
		directory := filepath.Dir(path)
		for {
			relative, err := filepath.Rel(root, directory)
			if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				break
			}
			parent := filepath.Dir(root)
			if parent == root {
				break
			}
			root = parent
		}
	}
	return root
}
