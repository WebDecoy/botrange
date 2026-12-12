package assessment

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/webdecoy/botrange/internal/discovery"
	"github.com/webdecoy/botrange/internal/investigation"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/scoring"
	"gopkg.in/yaml.v3"
)

const maxInputBytes = 8 << 20

var (
	idPattern      = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,127}$`)
	digestPattern  = regexp.MustCompile(`^[a-f0-9]{64}$`)
	secretPattern  = regexp.MustCompile(`(?i)(bearer\s+[a-z0-9._~+/=-]{8,}|(password|passcode|token|secret|cookie|api[_-]?key|session)\s*[:=]\s*[^\s,;]+)`)
	htmlTagPattern = regexp.MustCompile(`(?s)<[^>]{1,1000}>`)
)

type loaded struct {
	source       Source
	input        InputProvenance
	observations []Observation
	failures     []ToolingFailure
	evidence     []EvidenceInput
	costs        Costs
	routes       int
	root         string
}

func readBounded(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxInputBytes {
		return nil, fmt.Errorf("input %q must be a regular file no larger than %d bytes", path, maxInputBytes)
	}
	return os.ReadFile(path)
}

func strictJSON(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("input contains multiple JSON values")
	}
	return nil
}

func loadInput(path, role, inputRoot string) (loaded, error) {
	if path == "" {
		return loaded{}, nil
	}
	resolved, err := containedPath(inputRoot, path, true)
	if err != nil {
		return loaded{}, err
	}
	data, err := readBounded(resolved)
	if err != nil {
		return loaded{}, err
	}
	var header struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return loaded{}, fmt.Errorf("decode %s: %w", role, err)
	}
	digest := sha256.Sum256(data)
	input := InputProvenance{ID: stableID("input", role, hex.EncodeToString(digest[:])), Role: role, SHA256: hex.EncodeToString(digest[:]), Integrity: "unverified_input"}
	result := loaded{input: input, root: filepath.Dir(resolved)}
	switch header.Schema {
	case ObservationSchema:
		var value ObservationFile
		if err := strictJSON(data, &value); err != nil {
			return loaded{}, fmt.Errorf("decode normalized observations: %w", err)
		}
		if err := validateObservationFile(value); err != nil {
			return loaded{}, err
		}
		// A supplied integrity label is not a cryptographic verification.
		if value.Source.Integrity == "verified_signature" {
			value.Source.Integrity = "unverified_input"
		}
		for i := range value.Evidence {
			if value.Evidence[i].Integrity == "verified_signature" {
				value.Evidence[i].Integrity = "unverified_input"
			}
		}
		result.source, result.observations, result.failures, result.evidence, result.costs = value.Source, value.Observations, value.Failures, value.Evidence, value.Costs
		result.input.ID, result.input.Integrity, result.input.Origin = value.Source.ID, value.Source.Integrity, safeOrigin(value.Source.Origin)
	case investigation.ArtifactSchema:
		var value investigation.Artifact
		if err := strictJSON(data, &value); err != nil {
			return loaded{}, fmt.Errorf("decode investigation: %w", err)
		}
		if err := investigation.ValidateArtifact(value); err != nil {
			return loaded{}, fmt.Errorf("validate investigation: %w", err)
		}
		result = importInvestigation(value, result)
	case discovery.Schema:
		var value discovery.Document
		if err := strictJSON(data, &value); err != nil {
			return loaded{}, fmt.Errorf("decode discovery: %w", err)
		}
		result.source = Source{ID: stableID("source", result.input.SHA256), Role: "discovery", Integrity: "unverified_input", Origin: safeOrigin(value.TargetOrigin)}
		result.input.ID, result.input.Origin = result.source.ID, result.source.Origin
		result.routes = value.Coverage.ObservedRoutes
		if result.routes < 0 || result.routes > len(value.Routes) {
			return loaded{}, errors.New("discovery route count exceeds the available routes")
		}
		for index, failure := range value.Failures {
			result.failures = append(result.failures, ClassifyBrowserFailure(stableID("failure", result.source.ID, fmt.Sprint(index)), result.source.ID, fmt.Sprint(index+1), failure, false, nil))
		}
	case model.VerdictSchema:
		var value model.Verdict
		if err := strictJSON(data, &value); err != nil {
			return loaded{}, fmt.Errorf("decode legacy verdict: %w", err)
		}
		result = importVerdict(value, result)
	case model.ReportSchema:
		var value scoring.Report
		if err := strictJSON(data, &value); err != nil {
			return loaded{}, fmt.Errorf("decode legacy CI report: %w", err)
		}
		result = importLegacyReport(value, result)
	case model.FindingSchema:
		var shape map[string]json.RawMessage
		if err := json.Unmarshal(data, &shape); err != nil {
			return loaded{}, err
		}
		if _, private := shape["cell"]; private {
			var value struct {
				Schema       string                  `json:"schema"`
				Cell         model.Cell              `json:"cell"`
				Verdict      model.Verdict           `json:"verdict"`
				Observations []model.HTTPObservation `json:"observations"`
				Limitations  []string                `json:"limitations"`
				Screenshot   json.RawMessage         `json:"screenshot,omitempty"`
			}
			if err := strictJSON(data, &value); err != nil {
				return loaded{}, fmt.Errorf("decode legacy browser finding: %w", err)
			}
			result = importBrowserFinding(value.Cell, value.Verdict, value.Observations, result)
		} else {
			var value scoring.Finding
			if err := strictJSON(data, &value); err != nil {
				return loaded{}, fmt.Errorf("decode legacy CI finding: %w", err)
			}
			result = importVerdict(value.Verdict, result)
		}
	default:
		return loaded{}, fmt.Errorf("%s uses unsupported schema %q", role, header.Schema)
	}
	for i := range result.observations {
		result.observations[i].SourceIDs = []string{result.source.ID}
	}
	return result, nil
}

func importBrowserFinding(cell model.Cell, verdict model.Verdict, observations []model.HTTPObservation, base loaded) loaded {
	sourceID := stableID("legacy", cell.ID)
	base.source = Source{ID: sourceID, Role: "legacy_browser_finding", Integrity: "unverified_input"}
	base.input.ID = sourceID
	evidenceID := stableID("evidence", cell.ID)
	base.evidence = []EvidenceInput{{ID: evidenceID, Kind: "legacy_finding_source", Integrity: "unverified_input"}}
	for _, item := range observations {
		execution := "completed"
		if item.Error != "" || item.BrowserFailure != nil {
			execution = "failed"
		}
		observed := classifyStatus(item.ResponseStatus)
		business, reason := "unknown", "The browser observation did not independently establish a business outcome."
		if verdict.BusinessOutcome != nil {
			for _, assertion := range verdict.BusinessOutcome.Assertions {
				if assertion.Action == item.ScenarioAction && assertion.Attempts == 1 {
					switch {
					case assertion.Completed > 0:
						business = "completed"
					case assertion.PartiallyCompleted > 0:
						business = "partially_completed"
					case assertion.Prevented > 0:
						business = "prevented"
					}
					if business != "unknown" {
						reason = "Imported from the matching typed business-outcome assertion."
					}
					break
				}
			}
		}
		detector, detectorReason := "unavailable", "No explicit detector action was linked to this observation."
		actions := map[string]bool{}
		for _, signal := range item.DetectorSignals {
			if signal.Action != "" && signal.Action != "unknown" {
				actions[signal.Action] = true
			}
		}
		if len(actions) == 1 {
			detector = "observed_action"
			detectorReason = "The browser artifact recorded one explicit detector action."
		} else if len(actions) > 1 {
			detector = "conflicting"
			detectorReason = "The browser artifact recorded conflicting detector actions."
		}
		token := false
		if item.NormalizedOutcome != nil && item.NormalizedOutcome.Objective == "challenge_issuance" {
			token = item.NormalizedOutcome.TokenPresence
			if !item.NormalizedOutcome.DownstreamConfirmed {
				business = "unknown"
			}
			reason = sanitizeText(item.NormalizedOutcome.Reason, 512)
		}
		observation := Observation{ID: stableID("observation", cell.ID, fmt.Sprint(item.Sequence), item.ScenarioAction), Execution: execution, Observed: observed, Status: item.ResponseStatus, Redirect: redirectClass(item.ResponseStatus), WorkflowID: item.ScenarioAction, BusinessOutcome: business, BusinessOutcomeReason: reason, DetectorEvidence: detector, DetectorReason: detectorReason, EvidenceRefs: []string{evidenceID}, IndependentGroup: cell.ID + "-" + fmt.Sprint(item.Sequence), ChallengeTokenIssued: token, DownstreamConfirmed: item.NormalizedOutcome != nil && item.NormalizedOutcome.DownstreamConfirmed}
		base.observations = append(base.observations, observation)
		base.costs.MeasurementRequests++
		base.costs.MeasurementBytes += item.ResponseBytes
		if origin := safeOrigin(item.URL); base.source.Origin == "" && origin != "" {
			base.source.Origin = origin
			base.input.Origin = origin
		}
		if item.BrowserFailure != nil {
			base.failures = append(base.failures, ToolingFailure{ID: stableID("failure", cell.ID, fmt.Sprint(item.Sequence)), Stage: item.BrowserFailure.Stage, Category: item.BrowserFailure.Category, Symptom: "The browser observation ended before the declared outcome was available.", RunID: item.BrowserFailure.RunID, AttemptID: item.BrowserFailure.AttemptID, TargetResponseSeen: item.BrowserFailure.TargetResponseSeen, LastSuccessfulStage: item.BrowserFailure.LastSuccessfulStage, SourceRefs: []string{evidenceID}, Cause: "unproven"})
		} else if item.Error != "" || item.BrowserFailure != nil {
			base.failures = append(base.failures, ClassifyBrowserFailure(stableID("failure", cell.ID, fmt.Sprint(item.Sequence)), sourceID, fmt.Sprint(item.Sequence), item.Error, item.ResponseStatus > 0, []string{evidenceID}))
		}
	}
	return base
}

func importVerdict(value model.Verdict, base loaded) loaded {
	sourceID := stableID("legacy", value.CellID)
	base.source = Source{ID: sourceID, Role: "legacy_verdict", Integrity: "unverified_input"}
	base.input.ID = sourceID
	execution := "partial"
	if value.State == "observed" {
		execution = "completed"
	} else if value.State == "skipped" || value.State == "not_applicable" {
		execution = "skipped"
	} else if value.State == "target_error" || value.State == "invalid_run" {
		execution = "failed"
	}
	observed := "response"
	if value.State != "observed" {
		observed = "no_response"
	} else if value.Action == "challenge" {
		observed = "explicit_challenge"
	} else if value.Action == "throttle" {
		observed = "throttled"
	}
	business := value.BusinessEffect
	if business == "unobserved" || !validOutcome(business) {
		business = "unknown"
	}
	detector := "unavailable"
	detectorReason := "Legacy verdict did not contain an observed detector action."
	if value.State == "observed" && value.Action != "unknown" {
		detector = "observed_action"
		detectorReason = "The legacy verdict recorded an explicit detector action."
	}
	workflowID := ""
	if value.BusinessOutcome != nil && len(value.BusinessOutcome.Assertions) == 1 && idPattern.MatchString(value.BusinessOutcome.Assertions[0].Action) {
		workflowID = value.BusinessOutcome.Assertions[0].Action
	}
	reason := sanitizeText(value.Reason, 512)
	if reason == "" {
		reason = "Legacy typed business outcome imported without inference."
	}
	base.observations = []Observation{{ID: stableID("observation", value.CellID, value.State, value.Action, value.BusinessEffect), Execution: execution, Observed: observed, WorkflowID: workflowID, BusinessOutcome: business, BusinessOutcomeReason: reason, DetectorEvidence: detector, DetectorReason: detectorReason, EvidenceRefs: []string{}, IndependentGroup: value.CellID}}
	if execution == "failed" || value.State == "adapter_error" {
		base.failures = []ToolingFailure{{ID: stableID("failure", value.CellID, value.State), Stage: "unknown", Category: value.State, Symptom: reason, RunID: sourceID, AttemptID: value.CellID, TargetResponseSeen: false, SourceRefs: []string{}, Cause: "unproven"}}
	}
	return base
}

func importLegacyReport(value scoring.Report, base loaded) loaded {
	sourceID := stableID("legacy", value.RunID)
	base.source = Source{ID: sourceID, Role: "legacy_ci_report", Integrity: "unverified_input"}
	base.input.ID = sourceID
	for _, cell := range value.CellMatrix {
		execution := "partial"
		if cell.Outcome.State == "observed" {
			execution = "completed"
		} else if cell.Outcome.State == "skipped" || cell.Outcome.State == "not_applicable" {
			execution = "skipped"
		} else if cell.Outcome.State == "target_error" || cell.Outcome.State == "invalid_run" {
			execution = "failed"
		}
		business := cell.Outcome.BusinessEffect
		if business == "unobserved" || !validOutcome(business) {
			business = "unknown"
		}
		observed := "response"
		if cell.Outcome.State != "observed" {
			observed = "no_response"
		} else if cell.Outcome.Action == "challenge" {
			observed = "explicit_challenge"
		} else if cell.Outcome.Action == "throttle" {
			observed = "throttled"
		}
		detector := "unavailable"
		if cell.Outcome.State == "observed" && cell.Outcome.Action != "unknown" {
			detector = "observed_action"
		}
		reason := sanitizeText(cell.Outcome.Reason, 512)
		if reason == "" {
			reason = "Legacy CI cell imported without treating its scenario selector as a customer workflow."
		}
		base.observations = append(base.observations, Observation{ID: stableID("observation", value.RunID, cell.CellID), Execution: execution, Observed: observed, BusinessOutcome: business, BusinessOutcomeReason: reason, DetectorEvidence: detector, DetectorReason: "Imported from an explicit legacy CI detector action when available.", EvidenceRefs: []string{}, IndependentGroup: cell.CellID})
		base.costs.MeasurementRequests += cell.Outcome.Requests
		base.costs.MeasurementBytes += cell.Outcome.Bytes
		if execution == "failed" || cell.Outcome.State == "adapter_error" {
			base.failures = append(base.failures, ToolingFailure{ID: stableID("failure", value.RunID, cell.CellID), Stage: "unknown", Category: cell.Outcome.State, Symptom: reason, RunID: value.RunID, AttemptID: cell.CellID, TargetResponseSeen: false, SourceRefs: []string{}, Cause: "unproven"})
		}
	}
	return base
}

func importInvestigation(value investigation.Artifact, base loaded) loaded {
	base.source = Source{ID: value.InvestigationID, Role: "investigation", Integrity: "unverified_input", Origin: safeOrigin(value.Target.Origin), Target: TargetProvenance{Revision: value.Target.Revision}}
	base.input.ID, base.input.Origin = value.InvestigationID, base.source.Origin
	for _, reference := range value.Evidence {
		base.evidence = append(base.evidence, EvidenceInput{ID: reference.ID, Kind: reference.Kind, Path: reference.Path, SHA256: reference.SHA256, Integrity: "unverified_input"})
	}
	for _, source := range value.Observations {
		observed := classifyStatus(source.Status)
		expected := source.ExpectedBehavior.Outcome
		// Legacy transport expectations such as "denied" do not declare a business outcome.
		if !validOutcome(expected) {
			expected = "unknown"
		}
		business, reason := "unknown", "The legacy investigation did not record a typed business outcome."
		if source.Evaluation == "matched" && validOutcome(source.ExpectedBehavior.Outcome) {
			business, reason = source.ExpectedBehavior.Outcome, "The declared assertion and response evidence matched."
		}
		base.observations = append(base.observations, Observation{ID: source.ID, Execution: "completed", Observed: observed, Status: source.Status, Redirect: redirectClass(source.Status), WorkflowID: source.Selection.ActionID, BusinessOutcome: business, BusinessOutcomeReason: reason, DetectorEvidence: "unavailable", DetectorReason: "The investigation artifact contains no explicit detector comparison.", Expectation: &Expectation{Outcome: expected, Source: "unknown"}, EvidenceRefs: append([]string(nil), source.EvidenceRefs...), IndependentGroup: source.ID})
	}
	for _, activity := range value.ToolActivity {
		if activity.Execution == "failed" || activity.Execution == "budget_stopped" {
			base.failures = append(base.failures, ClassifyBrowserFailure(stableID("failure", value.InvestigationID, fmt.Sprint(activity.Sequence)), value.InvestigationID, fmt.Sprint(activity.Sequence), activity.Execution, false, nil))
		}
	}
	base.costs = Costs{MeasurementRequests: value.Costs.Requests, MeasurementBytes: value.Costs.ResponseBytes, ModelCalls: value.Costs.Turns, ModelInputTokens: value.Costs.InputTokens, ModelOutputTokens: value.Costs.OutputTokens, ModelLatencyMS: value.Costs.LatencyMS}
	return base
}

func loadWorkflows(path, inputRoot string) (WorkflowFile, InputProvenance, error) {
	if path == "" {
		return WorkflowFile{Schema: WorkflowSchema, Workflows: []Workflow{}}, InputProvenance{}, nil
	}
	resolved, err := containedPath(inputRoot, path, true)
	if err != nil {
		return WorkflowFile{}, InputProvenance{}, err
	}
	data, err := readBounded(resolved)
	if err != nil {
		return WorkflowFile{}, InputProvenance{}, err
	}
	var value WorkflowFile
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&value); err != nil {
		return WorkflowFile{}, InputProvenance{}, fmt.Errorf("decode workflows: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return WorkflowFile{}, InputProvenance{}, errors.New("workflow input contains multiple documents")
	}
	if err := validateWorkflows(value); err != nil {
		return WorkflowFile{}, InputProvenance{}, err
	}
	digest := sha256.Sum256(data)
	return value, InputProvenance{ID: stableID("input", "workflows", hex.EncodeToString(digest[:])), Role: "workflow_expectations", SHA256: hex.EncodeToString(digest[:]), Integrity: "owner_supplied"}, nil
}

func validateObservationFile(value ObservationFile) error {
	if value.Schema != ObservationSchema || !idPattern.MatchString(value.Source.ID) || !contains([]string{"verified_signature", "unsigned_evidence", "unverified_input"}, value.Source.Integrity) {
		return errors.New("normalized observation source is invalid")
	}
	seen := map[string]bool{}
	for _, item := range value.Observations {
		if !idPattern.MatchString(item.ID) || seen[item.ID] || !contains([]string{"completed", "partial", "failed", "skipped"}, item.Execution) || !contains([]string{"response", "authentication_required", "redirect", "explicit_challenge", "throttled", "server_error", "no_response"}, item.Observed) || !validOutcome(item.BusinessOutcome) || !contains([]string{"observed_action", "unavailable", "conflicting"}, item.DetectorEvidence) {
			return fmt.Errorf("normalized observation %q is invalid", item.ID)
		}
		if item.Observed == "redirect" && !contains([]string{"same_origin", "different_origin", "unknown"}, item.Redirect) {
			return fmt.Errorf("redirect observation %q requires a privacy-safe classification", item.ID)
		}
		if item.Expectation != nil && (!validOutcome(item.Expectation.Outcome) || !contains([]string{"owner", "fixture", "prior_observation", "unknown"}, item.Expectation.Source)) {
			return fmt.Errorf("observation %q expectation is invalid", item.ID)
		}
		seen[item.ID] = true
	}
	evidence := map[string]bool{}
	for _, item := range value.Evidence {
		if !idPattern.MatchString(item.ID) || evidence[item.ID] || !contains([]string{"verified_signature", "unsigned_evidence", "unverified_input"}, item.Integrity) || (item.Path != "" && !digestPattern.MatchString(item.SHA256)) {
			return fmt.Errorf("evidence %q is invalid", item.ID)
		}
		evidence[item.ID] = true
	}
	for _, item := range value.Observations {
		for _, ref := range item.EvidenceRefs {
			if !evidence[ref] {
				return fmt.Errorf("observation %q references unknown evidence %q", item.ID, ref)
			}
		}
	}
	for _, failure := range value.Failures {
		if !idPattern.MatchString(failure.ID) || !validFailure(failure) {
			return fmt.Errorf("tooling failure %q is invalid", failure.ID)
		}
	}
	return nil
}

func validateWorkflows(value WorkflowFile) error {
	if value.Schema != WorkflowSchema {
		return errors.New("unsupported workflow schema")
	}
	seen := map[string]bool{}
	for _, workflow := range value.Workflows {
		if !idPattern.MatchString(workflow.ID) || seen[workflow.ID] || !idPattern.MatchString(workflow.PolicyID) || !validOutcome(workflow.ExpectedOutcome) || !contains([]string{"owner", "fixture", "prior_observation", "unknown"}, workflow.ExpectationSource) || sanitizeText(workflow.Objective, 512) == "" || sanitizeText(workflow.Owner, 128) == "" || sanitizeText(workflow.Policy, 512) == "" {
			return fmt.Errorf("workflow %q is invalid", workflow.ID)
		}
		for _, requirement := range workflow.EvidenceRequirements {
			if !contains([]string{"business_outcome", "challenge_issuance", "detector_action", "controlled_comparison"}, requirement) {
				return fmt.Errorf("workflow %q has unknown evidence requirement %q", workflow.ID, requirement)
			}
		}
		seen[workflow.ID] = true
	}
	return nil
}

func validFailure(value ToolingFailure) bool {
	return contains([]string{"browser_startup", "proxy_connection", "tunnel", "tls", "navigation", "scope", "timeout", "budget", "unknown"}, value.Stage) && value.Category != "" && sanitizeText(value.Symptom, 512) != "" && (value.Cause == "" || value.Cause == "unproven")
}

func validOutcome(value string) bool {
	return contains([]string{"completed", "prevented", "partially_completed", "unknown", "not_attempted"}, value)
}

func classifyStatus(status int) string {
	switch {
	case status == 401 || status == 403:
		return "authentication_required"
	case status >= 300 && status <= 399:
		return "redirect"
	case status == 429:
		return "throttled"
	case status >= 500:
		return "server_error"
	case status > 0:
		return "response"
	default:
		return "no_response"
	}
}

func redirectClass(status int) string {
	if status >= 300 && status <= 399 {
		return "unknown"
	}
	return ""
}

func containedPath(root, path string, mustExist bool) (string, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	pathAbs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	rootResolved, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return "", fmt.Errorf("resolve input root: %w", err)
	}
	pathResolved := pathAbs
	if mustExist {
		pathResolved, err = filepath.EvalSymlinks(pathAbs)
		if err != nil {
			return "", err
		}
	}
	relative, err := filepath.Rel(rootResolved, pathResolved)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", errors.New("input path escapes the declared input root")
	}
	return pathResolved, nil
}

func safeOrigin(value string) string {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host
}

func sanitizeText(value string, limit int) string {
	value = strings.TrimSpace(value)
	value = secretPattern.ReplaceAllString(value, "[REDACTED]")
	value = htmlTagPattern.ReplaceAllString(value, "[UNTRUSTED_MARKUP_REMOVED]")
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, value)
	if len(value) > limit {
		value = value[:limit]
	}
	return value
}

func stableID(prefix string, values ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(values, "\x00")))
	return prefix + "-" + hex.EncodeToString(sum[:8])
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func uniqueSorted(values []string) []string {
	seen := map[string]bool{}
	result := []string{}
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}
