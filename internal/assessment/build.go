package assessment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type IntegrityError struct{ Problems []string }

func (e *IntegrityError) Error() string {
	return "assessment integrity failure: " + strings.Join(e.Problems, "; ")
}

func Build(options BuildOptions) (Report, error) {
	if options.InvestigationPath == "" && options.DiscoveryPath == "" && len(options.EvidencePaths) == 0 {
		return Report{}, errors.New("assessment requires an investigation, discovery, or normalized evidence input")
	}
	if options.InputRoot == "" {
		return Report{}, errors.New("assessment requires a bounded input root")
	}
	if options.Now.IsZero() {
		options.Now = time.Now().UTC()
	}
	report := Report{Schema: ReportSchema, GeneratedAt: options.Now.UTC(), ToolVersion: options.ToolVersion, Observations: []Observation{}, Workflows: []WorkflowResult{}, Issues: []Issue{}, Controls: []Control{}, Inconclusive: []Inconclusive{}, ToolingFailures: []ToolingFailure{}, Evidence: []EvidenceRecord{}, Actions: ActionQueues{ProductRemediation: []Action{}, AssessmentGaps: []Action{}, ToolingDefects: []Action{}}, Interpretation: Interpretation{State: "disabled", Suggestions: []Suggestion{}}, Limitations: []string{}, IntegrityErrors: []string{}}
	paths := []struct{ path, role string }{{options.InvestigationPath, "investigation"}, {options.DiscoveryPath, "discovery"}}
	for _, path := range options.EvidencePaths {
		paths = append(paths, struct{ path, role string }{path, "evidence"})
	}
	var loadedInputs []loaded
	seenInputs := map[string]bool{}
	for _, item := range paths {
		if item.path == "" {
			continue
		}
		value, err := loadInput(item.path, item.role, options.InputRoot)
		if err != nil {
			return report, err
		}
		if options.controlOnly {
			if value.source.Role != "synthetic_control" {
				return report, errors.New("control requires a synthetic_control source, human data belongs in corpus review")
			}
			value.input.Role = "synthetic_control"
		} else if value.source.Role == "synthetic_control" {
			return report, errors.New("synthetic controls must be supplied separately with --control and --control-sha256")
		}
		if seenInputs[value.input.SHA256] {
			continue
		}
		seenInputs[value.input.SHA256] = true
		loadedInputs = append(loadedInputs, value)
	}
	workflowFile, workflowInput, err := loadWorkflows(options.WorkflowPath, options.InputRoot)
	if err != nil {
		return report, err
	}
	if workflowInput.ID != "" {
		report.Inputs = append(report.Inputs, workflowInput)
	}
	if len(workflowFile.Workflows) > 0 {
		report.Target = workflowFile.Target
	}

	invalidEvidence := map[string]bool{}
	conflicts := map[string]bool{}
	observationKeys := map[string]string{}
	evidenceInputs := map[string]struct {
		value          EvidenceInput
		sourceID, root string
	}{}
	failureKeys := map[string]bool{}
	routeObserved := 0
	hasDiscovery := false
	executions := []string{}
	for _, input := range loadedInputs {
		if len(workflowFile.Workflows) > 0 {
			for _, dimension := range []struct{ name, expected, observed string }{{"revision", workflowFile.Target.Revision, input.source.Target.Revision}, {"environment", workflowFile.Target.Environment, input.source.Target.Environment}, {"session state", workflowFile.Target.SessionState, input.source.Target.SessionState}, {"observation window", workflowFile.Target.ObservationWindow, input.source.Target.ObservationWindow}} {
				if dimension.expected != "" && dimension.observed != "" && dimension.expected != dimension.observed {
					return report, fmt.Errorf("workflow target %s does not match observation provenance", dimension.name)
				}
			}
		}
		report.Inputs = append(report.Inputs, input.input)
		if report.Target.Revision == "" {
			report.Target = input.source.Target
		}
		if input.source.Role == "discovery" {
			hasDiscovery = true
			if input.routes > 0 {
				executions = append(executions, "completed")
			}
		}
		routeObserved += input.routes
		report.Costs.MeasurementRequests += input.costs.MeasurementRequests
		report.Costs.MeasurementBytes += input.costs.MeasurementBytes
		report.SourceModelCosts.ModelCalls += input.costs.ModelCalls
		report.SourceModelCosts.ModelFailures += input.costs.ModelFailures
		report.SourceModelCosts.ModelInputTokens += input.costs.ModelInputTokens
		report.SourceModelCosts.ModelOutputTokens += input.costs.ModelOutputTokens
		report.SourceModelCosts.ModelLatencyMS += input.costs.ModelLatencyMS
		for _, evidence := range input.evidence {
			if previous, exists := evidenceInputs[evidence.ID]; exists {
				if previous.value != evidence || (evidence.Path != "" && previous.root != input.root) {
					invalidEvidence[evidence.ID] = true
					report.IntegrityErrors = append(report.IntegrityErrors, "conflicting evidence id "+evidence.ID)
				}
				continue
			}
			evidenceInputs[evidence.ID] = struct {
				value          EvidenceInput
				sourceID, root string
			}{evidence, input.source.ID, input.root}
		}
		for _, observation := range input.observations {
			observation = sanitizeObservation(observation)
			encoded, _ := json.Marshal(observation)
			key := observation.ID
			if prior, exists := observationKeys[key]; exists {
				if prior != string(encoded) && !conflicts[key] {
					conflicts[key] = true
					report.Inconclusive = append(report.Inconclusive, Inconclusive{ObservationID: key, WorkflowID: observation.WorkflowID, Reason: "Conflicting duplicate imports were withheld."})
				}
				continue
			}
			observationKeys[key] = string(encoded)
			report.Observations = append(report.Observations, observation)
			executions = append(executions, observation.Execution)
		}
		for _, failure := range input.failures {
			failure = sanitizeFailure(failure)
			if !failureKeys[failure.ID] {
				failureKeys[failure.ID] = true
				report.ToolingFailures = append(report.ToolingFailures, failure)
			}
		}
	}

	for id, entry := range evidenceInputs {
		if invalidEvidence[id] {
			continue
		}
		integrity := entry.value.Integrity
		if entry.value.Path != "" {
			candidate := filepath.Join(entry.root, filepath.FromSlash(entry.value.Path))
			resolved, pathErr := containedPath(options.InputRoot, candidate, true)
			if pathErr != nil {
				report.IntegrityErrors = append(report.IntegrityErrors, fmt.Sprintf("evidence %s is missing or outside the input root", id))
				invalidEvidence[id] = true
				continue
			}
			data, readErr := readBounded(resolved)
			if readErr != nil {
				report.IntegrityErrors = append(report.IntegrityErrors, fmt.Sprintf("evidence %s cannot be read within bounds", id))
				invalidEvidence[id] = true
				continue
			}
			digest := sha256.Sum256(data)
			actual := hex.EncodeToString(digest[:])
			if actual != entry.value.SHA256 {
				report.IntegrityErrors = append(report.IntegrityErrors, fmt.Sprintf("evidence %s SHA-256 mismatch", id))
				invalidEvidence[id] = true
				continue
			}
		}
		report.Evidence = append(report.Evidence, EvidenceRecord{ID: id, Kind: sanitizeText(entry.value.Kind, 128), SourceID: entry.sourceID, SourceSHA256: entry.value.SHA256, Integrity: integrity, BundlePath: "evidence/" + id + ".json"})
	}
	if len(invalidEvidence) > 0 || len(conflicts) > 0 {
		kept := report.Observations[:0]
		for _, observation := range report.Observations {
			if conflicts[observation.ID] {
				continue
			}
			invalid := false
			for _, ref := range observation.EvidenceRefs {
				invalid = invalid || invalidEvidence[ref]
			}
			if invalid {
				report.Inconclusive = append(report.Inconclusive, Inconclusive{ObservationID: observation.ID, WorkflowID: observation.WorkflowID, Reason: "Dependent claims were withheld because evidence integrity failed."})
			} else {
				kept = append(kept, observation)
			}
		}
		report.Observations = kept
	}

	reference, err := loadReference(options, &report, loadedInputs)
	if err != nil {
		return report, err
	}
	evaluate(&report, workflowFile.Workflows, reference)
	report.Coverage.Execution = executionState(executions, report.ToolingFailures)
	routeReason := "Only routes marked observed by discovery count toward this total. The full route count is unknown."
	if !hasDiscovery {
		routeReason = "No discovery inventory was supplied. Individual responses cannot establish a distinct route count."
	} else if routeObserved == 0 && len(report.ToolingFailures) > 0 {
		routeReason = "Discovery reported a failure and supplied no observed routes."
	} else if routeObserved == 0 {
		routeReason = "Discovery recorded no observed routes. The artifact does not establish whether a page loaded."
	} else if len(report.Observations) == 0 {
		routeReason = "Discovery observed routes but supplied no workflow outcomes."
	}
	report.Coverage.Routes = DimensionCoverage{Observed: routeObserved, TotalKnown: false, Explanation: routeReason}
	finalizeHeadline(&report, len(workflowFile.Workflows) > 0)
	if options.BaselinePath != "" {
		if err := addComparison(&report, options.BaselinePath, options.BaselineSHA256, options.InputRoot, options.AllowRevisionChange); err != nil {
			return report, err
		}
	}
	if err := addInterpretation(&report, options.InterpretationPath, options.InputRoot, options.Interpreter, options.InterpretationTimeout, options.InterpretationPreview); err != nil {
		return report, err
	}
	normalizeReport(&report)
	report.AssessmentID = stableID("assessment", inputFingerprint(report.Inputs), workflowFingerprint(workflowFile.Workflows))
	if err := Validate(report); err != nil {
		return report, err
	}
	if len(report.IntegrityErrors) > 0 {
		return report, &IntegrityError{Problems: report.IntegrityErrors}
	}
	return report, nil
}

// An issuance-only workflow may conclude on a token. A downstream operation
// still needs its declared business result, even when a detector took action.
func supportedOutcome(w Workflow, o *Observation, matched bool) string {
	if o.Execution != "completed" || len(o.EvidenceRefs) == 0 || (o.PolicyID != "" && o.PolicyID != w.PolicyID) {
		return ""
	}
	if contains(w.EvidenceRequirements, "controlled_comparison") && !matched {
		return ""
	}
	if contains(w.EvidenceRequirements, "detector_action") && o.DetectorEvidence != "observed_action" {
		return ""
	}
	if contains(w.EvidenceRequirements, "challenge_issuance") {
		if !o.ChallengeTokenIssued {
			return ""
		}
		if !contains(w.EvidenceRequirements, "business_outcome") {
			return "completed"
		}
	}
	if o.ChallengeTokenIssued && !o.DownstreamConfirmed && o.BusinessOutcome == "completed" {
		return ""
	}
	switch o.BusinessOutcome {
	case "completed", "prevented", "partially_completed":
		return o.BusinessOutcome
	}
	return ""
}

// Two labels for the same file or trial cannot establish reproduction.
func independentPair(items []*Observation, digests map[string]string) (*Observation, *Observation) {
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	for i, a := range items {
		if a.IndependentGroup == "" {
			continue
		}
		seen := map[string]bool{}
		for _, ref := range a.EvidenceRefs {
			seen[firstNonEmpty(digests[ref], ref)] = true
		}
		for _, b := range items[i+1:] {
			if b.IndependentGroup == "" || b.IndependentGroup == a.IndependentGroup {
				continue
			}
			overlaps := false
			for _, ref := range b.EvidenceRefs {
				if seen[firstNonEmpty(digests[ref], ref)] {
					overlaps = true
					break
				}
			}
			if !overlaps {
				return a, b
			}
		}
	}
	return nil, nil
}

func evaluate(report *Report, workflows []Workflow, reference *controlReference) {
	digests := map[string]string{}
	for _, e := range report.Evidence {
		digests[e.ID] = e.SourceSHA256
	}
	assessed := 0
	for _, workflow := range workflows {
		var mapped []*Observation
		for index := range report.Observations {
			item := &report.Observations[index]
			if item.WorkflowID == workflow.ID || contains(workflow.ObservationIDs, item.ID) || contains(workflow.ActionIDs, item.WorkflowID) {
				mapped = append(mapped, item)
			}
		}
		matched := false
		if reference != nil || contains(workflow.EvidenceRequirements, "controlled_comparison") {
			pair := reference.compare(workflow, mapped)
			report.MatchedControls = append(report.MatchedControls, pair)
			matched = pair.State == "matched"
		}
		outcomes := []string{}
		evidence := []string{}
		obsRefs := []string{}
		var supported []*Observation
		for _, item := range mapped {
			obsRefs = append(obsRefs, item.ID)
			if outcome := supportedOutcome(workflow, item, matched); outcome != "" {
				outcomes = append(outcomes, outcome)
				supported = append(supported, item)
				evidence = append(evidence, item.EvidenceRefs...)
			}
		}
		outcomes = uniqueSorted(outcomes)
		policyDigest := workflowFingerprint([]Workflow{{PolicyID: workflow.PolicyID, Policy: workflow.Policy, ExpectedOutcome: workflow.ExpectedOutcome, ExpectationSource: workflow.ExpectationSource, EvidenceRequirements: uniqueSorted(workflow.EvidenceRequirements), Prerequisites: uniqueSorted(workflow.Prerequisites)}})
		result := WorkflowResult{ID: workflow.ID, PolicyDigest: policyDigest, Objective: sanitizeText(workflow.Objective, 512), Owner: sanitizeText(workflow.Owner, 128), Importance: sanitizeText(workflow.Importance, 64), PolicyID: workflow.PolicyID, ExpectedOutcome: workflow.ExpectedOutcome, ExpectationSource: workflow.ExpectationSource, ObservedOutcome: "unknown", State: "untested", ObservationRefs: uniqueSorted(obsRefs), EvidenceRefs: uniqueSorted(evidence)}
		switch len(outcomes) {
		case 0:
			result.Reason = "No mapped observation supplied the declared outcome evidence."
			if !matched && contains(workflow.EvidenceRequirements, "controlled_comparison") {
				result.Reason = report.MatchedControls[len(report.MatchedControls)-1].Reason
			}
		case 1:
			result.ObservedOutcome, result.State = outcomes[0], "assessed"
			result.Reason = "The declared outcome evidence was observed."
			assessed++
		default:
			result.State, result.Reason = "inconclusive", "Mapped evidence conflicts: "+strings.Join(outcomes, " and ")+"."
		}
		if len(mapped) > 0 && len(outcomes) == 0 {
			result.State = "inconclusive"
		}
		if result.State == "assessed" {
			switch {
			case !contains([]string{"owner", "fixture"}, workflow.ExpectationSource):
				report.Inconclusive = append(report.Inconclusive, Inconclusive{WorkflowID: workflow.ID, Reason: "An owner or fixture expectation is required to evaluate the observed outcome."})
			case result.ObservedOutcome == workflow.ExpectedOutcome:
				report.Controls = append(report.Controls, Control{WorkflowID: workflow.ID, State: "expected_behavior", EvidenceRefs: result.EvidenceRefs})
				for _, item := range supported {
					if item.Confirmation == "" {
						item.Confirmation, item.ConfirmationReason = "expected_behavior", "The declared expectation was observed."
					}
				}
			default:
				first, second := independentPair(supported, digests)
				if first == nil {
					report.Inconclusive = append(report.Inconclusive, Inconclusive{WorkflowID: workflow.ID, Reason: "The policy was contradicted, but an independent matching reproduction is missing."})
				} else {
					report.Issues = append(report.Issues, buildIssue(workflow, result.ObservedOutcome, first.EvidenceRefs, second.EvidenceRefs))
					for _, item := range []*Observation{first, second} {
						item.Confirmation, item.ConfirmationReason = "confirmed_weakness", "Owner or fixture policy was contradicted by matching independent evidence and reproduction."
					}
				}
			}
		}
		if result.State != "assessed" {
			report.Inconclusive = append(report.Inconclusive, Inconclusive{WorkflowID: workflow.ID, Reason: result.Reason})
		}
		report.Workflows = append(report.Workflows, result)
	}
	for index := range report.Observations {
		item := &report.Observations[index]
		if item.Confirmation == "" {
			if item.WorkflowID == "" {
				item.Confirmation, item.ConfirmationReason = "inconclusive", "No supplied workflow maps this observation to an intended business operation."
			} else {
				item.Confirmation, item.ConfirmationReason = "inconclusive", "Confirmation requirements were not all satisfied."
			}
		}
		if item.BusinessOutcome == "unknown" && item.Confirmation == "inconclusive" {
			report.Inconclusive = append(report.Inconclusive, Inconclusive{ObservationID: item.ID, WorkflowID: item.WorkflowID, Reason: item.BusinessOutcomeReason})
		}
	}
	total := len(workflows)
	if total > 0 {
		percent := assessed * 100 / total
		report.Coverage.Workflows = DimensionCoverage{Observed: assessed, Total: &total, Percent: &percent, TotalKnown: true, Explanation: "A workflow counts once when its declared outcome is conclusive."}
	} else {
		report.Coverage.Workflows = DimensionCoverage{Observed: 0, TotalKnown: false, Explanation: "0 protected workflows observed; total unknown because no intended workflow set was supplied."}
	}
	detectorObserved := 0
	for _, item := range report.Observations {
		if item.Execution == "completed" && item.DetectorEvidence == "observed_action" && len(item.EvidenceRefs) > 0 {
			detectorObserved++
		}
	}
	report.Coverage.Detector = DimensionCoverage{Observed: detectorObserved, TotalKnown: false, Explanation: "Detector evidence requires an explicit action or valid controlled comparison; access restrictions do not count."}
}

func buildIssue(workflow Workflow, observed string, evidence, reproduction []string) Issue {
	severity := "medium"
	if workflow.Importance == "critical" {
		severity = "high"
	}
	if workflow.Importance == "low" {
		severity = "low"
	}
	importance := workflow.Importance
	if importance == "" {
		importance = "not supplied"
	}
	fix := sanitizeText(workflow.RecommendedFix, 1024)
	if fix == "" {
		fix = "The application owner should enforce the declared policy at the business-operation boundary."
	}
	retest := sanitizeText(workflow.RetestCondition, 512)
	if retest == "" {
		retest = "Repeat the same controlled workflow and independently observe the declared expected outcome."
	}
	impact := sanitizeText(workflow.BoundedImpact, 512)
	if impact == "" {
		impact = "Business impact was not supplied; no financial estimate is inferred."
	}
	return Issue{ID: stableID("issue", workflow.ID, workflow.PolicyID, observed), WorkflowID: workflow.ID, Operation: sanitizeText(workflow.Objective, 512), Owner: sanitizeText(workflow.Owner, 128), PolicyID: workflow.PolicyID, Policy: sanitizeText(workflow.Policy, 512), Prerequisites: sanitizeList(workflow.Prerequisites, 256), Expected: workflow.ExpectedOutcome, Observed: observed, Impact: impact, Severity: severity, SeverityRationale: "Severity reflects supported bounded impact and business importance (" + importance + "); it is separate from evidence confidence and coverage.", EvidenceConfidence: "independently_reproduced", Uncertainty: "Only the supplied synthetic conditions and observation window were assessed.", EvidenceRefs: evidence, ReproductionRefs: reproduction, RecommendedFix: fix, RetestCondition: retest}
}

func finalizeHeadline(report *Report, declared bool) {
	auth, auth401, redirects := 0, 0, 0
	for _, item := range report.Observations {
		if item.Observed == "authentication_required" {
			auth++
			if item.Status == 401 {
				auth401++
			}
		}
		if item.Observed == "redirect" && item.Redirect == "unknown" {
			redirects++
		}
	}
	state := "Partial coverage"
	if report.Coverage.Workflows.TotalKnown && report.Coverage.Workflows.Total != nil && report.Coverage.Workflows.Observed == *report.Coverage.Workflows.Total && len(report.ToolingFailures) == 0 {
		state = "Complete coverage"
	}
	if report.Coverage.Execution == "failed" {
		state = "Execution failed"
	}
	parts := []string{}
	if auth401 == 1 && auth == 1 {
		parts = append(parts, "One unauthenticated request was rejected")
	} else if auth > 0 {
		parts = append(parts, plural(auth, "authentication restriction was observed", "authentication restrictions were observed"))
	}
	if redirects > 0 {
		switch redirects {
		case 1:
			parts = append(parts, "One request redirected without outcome evidence")
		case 2:
			parts = append(parts, "Two requests redirected without known destinations")
		default:
			parts = append(parts, fmt.Sprintf("%d requests redirected without outcome evidence", redirects))
		}
	}
	if len(report.ToolingFailures) == 1 {
		failure := report.ToolingFailures[0]
		if failure.Stage == "tunnel" && !failure.TargetResponseSeen {
			parts = append(parts, "The browser could not establish a tunnel")
		} else {
			parts = append(parts, strings.TrimRight(failure.Symptom, ".!? "))
		}
	} else if len(report.ToolingFailures) > 1 {
		parts = append(parts, plural(len(report.ToolingFailures), "tooling failure limited coverage", "tooling failures limited coverage"))
	}
	if !declared && report.Coverage.Routes.Observed > 0 && len(report.Observations) == 0 {
		parts = append(parts, "Discovery observed routes but supplied no workflow outcomes")
	}
	if !declared {
		parts = append(parts, "No protected workflow outcome was observed", "Bot-defense effectiveness remains undetermined")
	}
	if len(parts) == 0 {
		parts = append(parts, "The supplied evidence was evaluated against the declared workflow outcomes")
	}
	title := fmt.Sprintf("%s · %d confirmed weaknesses", state, len(report.Issues))
	if len(report.Issues) == 1 {
		title = state + " · 1 confirmed weakness"
	}
	report.Headline = Headline{State: strings.ToLower(strings.ReplaceAll(state, " ", "_")), ConfirmedWeaknesses: len(report.Issues), Title: title, Summary: strings.Join(parts, ". ") + ".", Effectiveness: "undetermined"}
	if len(report.IntegrityErrors) > 0 {
		report.Headline.NextAction = "Verify the pinned inputs and evidence digests before using this assessment."
	} else if len(report.ToolingFailures) > 0 {
		report.Headline.NextAction = "The tooling owner should check the failed stage and verify a controlled browser load before repeating the assessment."
	} else if len(report.Issues) > 0 {
		report.Headline.NextAction = "The application owner should remediate the confirmed policy contradiction, then run the observable retest condition."
	} else if report.Headline.State == "complete_coverage" && len(report.Inconclusive) == 0 && len(report.IntegrityErrors) == 0 {
		report.Headline.NextAction = "No application defect is confirmed. Preserve this assessment as an approved baseline and repeat the same workflows after the next relevant change."
	} else {
		report.Headline.NextAction = "The assessment owner should supply the missing workflow outcome evidence; no application defect is confirmed by this report."
	}
	for _, issue := range report.Issues {
		report.Actions.ProductRemediation = append(report.Actions.ProductRemediation, Action{Owner: issue.Owner, Action: issue.RecommendedFix, Reason: "Confirmed policy contradiction", Ref: issue.ID})
	}
	for _, gap := range report.Inconclusive {
		action := "Provide the declared outcome evidence or an independent reproduction."
		switch {
		case strings.Contains(gap.Reason, "independent matching reproduction"):
			action = "Record a second independent attempt with separately identified evidence before confirming a weakness."
		case strings.Contains(gap.Reason, "owner or fixture expectation"):
			action = "Obtain an approved owner or fixture expectation before evaluating this observed outcome."
		case strings.Contains(gap.Reason, "conflicts"):
			action = "Reconcile the conflicting saved outcomes without selecting a preferred record."
		}
		for _, observation := range report.Observations {
			if gap.ObservationID == observation.ID && observation.Observed == "redirect" && observation.Redirect == "unknown" {
				action = "Classify the redirect destination and record the final downstream state without retaining a full URL."
			}
		}
		report.Actions.AssessmentGaps = append(report.Actions.AssessmentGaps, Action{Owner: "assessment owner", Action: action, Reason: gap.Reason, Ref: firstNonEmpty(gap.WorkflowID, gap.ObservationID)})
	}
	for _, failure := range report.ToolingFailures {
		report.Actions.ToolingDefects = append(report.Actions.ToolingDefects, Action{Owner: "tooling owner", Action: "Repair and rerun the controlled check at stage " + failure.Stage + ".", Reason: failure.Symptom, Ref: failure.ID})
	}
	report.Limitations = append(report.Limitations, "This deterministic offline assessment interprets only supplied, redacted facts and never treats an HTTP status, redirect, authentication response, or challenge token as downstream business completion by itself.", "Automation effectiveness is unavailable without explicit detector evidence or a valid controlled comparison.", "No production-human false-positive rate or financial impact is inferred.")
}

func executionState(values []string, failures []ToolingFailure) string {
	if len(values) == 0 && len(failures) > 0 {
		return "failed"
	}
	for _, value := range values {
		if value == "failed" {
			return "failed"
		}

	}
	if len(failures) > 0 || contains(values, "partial") || (contains(values, "skipped") && contains(values, "completed")) {
		return "partial"
	}
	if !contains(values, "completed") {
		return "skipped"
	}
	return "completed"
}

func sanitizeObservation(value Observation) Observation {
	value.Confirmation, value.ConfirmationReason = "", ""
	value.BusinessOutcomeReason = sanitizeText(value.BusinessOutcomeReason, 512)
	value.DetectorReason = sanitizeText(value.DetectorReason, 512)
	value.SourceIDs = uniqueSorted(value.SourceIDs)
	value.EvidenceRefs = uniqueSorted(value.EvidenceRefs)
	return value
}

func sanitizeFailure(value ToolingFailure) ToolingFailure {
	value.Symptom = sanitizeText(value.Symptom, 512)
	value.Cause = "unproven"
	value.SourceRefs = uniqueSorted(value.SourceRefs)
	return value
}
func sanitizeList(values []string, limit int) []string {
	out := []string{}
	for _, v := range values {
		if s := sanitizeText(v, limit); s != "" {
			out = append(out, s)
		}
	}
	return out
}
func plural(n int, one, many string) string {
	if n == 1 {
		return "One " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
func inputFingerprint(values []InputProvenance) string {
	items := []string{}
	for _, value := range values {
		items = append(items, value.Role+":"+value.SHA256)
	}
	sort.Strings(items)
	return strings.Join(items, ",")
}
func workflowFingerprint(values []Workflow) string {
	data, _ := json.Marshal(values)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func normalizeReport(report *Report) {
	sort.Slice(report.Inputs, func(i, j int) bool {
		return report.Inputs[i].Role+report.Inputs[i].ID < report.Inputs[j].Role+report.Inputs[j].ID
	})
	uniqueInputs := report.Inputs[:0]
	seenHashes := map[string]bool{}
	for _, input := range report.Inputs {
		if !seenHashes[input.SHA256] {
			seenHashes[input.SHA256] = true
			uniqueInputs = append(uniqueInputs, input)
		}
	}
	report.Inputs = uniqueInputs
	sort.Slice(report.Observations, func(i, j int) bool { return report.Observations[i].ID < report.Observations[j].ID })
	sort.Slice(report.Workflows, func(i, j int) bool { return report.Workflows[i].ID < report.Workflows[j].ID })
	sort.Slice(report.Issues, func(i, j int) bool {
		left, right := SeverityRank(report.Issues[i].Severity), SeverityRank(report.Issues[j].Severity)
		if left == right {
			return report.Issues[i].ID < report.Issues[j].ID
		}
		return left > right
	})
	sort.Slice(report.ToolingFailures, func(i, j int) bool { return report.ToolingFailures[i].ID < report.ToolingFailures[j].ID })
	sort.Slice(report.Evidence, func(i, j int) bool { return report.Evidence[i].ID < report.Evidence[j].ID })
	sort.Slice(report.Inconclusive, func(i, j int) bool {
		return report.Inconclusive[i].WorkflowID+report.Inconclusive[i].ObservationID+report.Inconclusive[i].Reason < report.Inconclusive[j].WorkflowID+report.Inconclusive[j].ObservationID+report.Inconclusive[j].Reason
	})
	report.IntegrityErrors = uniqueSorted(report.IntegrityErrors)
	report.Limitations = uniqueSorted(report.Limitations)
}

// SeverityRank orders supported impact levels for presentation and CI. Unknown levels return 1.
func SeverityRank(value string) int {
	switch value {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 1
	}
}

func addComparison(report *Report, path, pin, root string, allowRevisionChange bool) error {
	resolved, err := containedPath(root, path, true)
	if err != nil {
		return err
	}
	data, err := readBounded(resolved)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(data)
	if !digestPattern.MatchString(pin) || hex.EncodeToString(digest[:]) != pin {
		return errors.New("baseline assessment SHA-256 does not match the required explicit pin")
	}
	var baseline Report
	if err := strictJSON(data, &baseline); err != nil {
		return fmt.Errorf("decode baseline assessment: %w", err)
	}
	if err := Validate(baseline); err != nil {
		return fmt.Errorf("validate baseline assessment: %w", err)
	}
	return CompareReports(report, baseline, allowRevisionChange)
}

// CompareReports applies the same workflow comparison to two validated local
// assessments. The caller pins the baseline bytes and owns the current copy.
func CompareReports(report *Report, baseline Report, allowRevisionChange bool) error {
	comparison := &Comparison{Comparable: true, Reasons: []string{}, BaselineID: baseline.AssessmentID, Entries: []ComparisonEntry{}}
	comparison.BaselineTotalKnown = baseline.Coverage.Workflows.TotalKnown
	if !comparison.BaselineTotalKnown {
		comparison.Reasons = append(comparison.Reasons, "baseline workflow denominator unavailable")
	}
	if len(baseline.IntegrityErrors) > 0 {
		comparison.Reasons = append(comparison.Reasons, "baseline integrity check failed")
	}
	if baseline.Coverage.Workflows.Total != nil {
		total := *baseline.Coverage.Workflows.Total
		comparison.BaselineWorkflowTotal = &total
	}
	for _, dimension := range []struct{ name, a, b string }{{"revision", baseline.Target.Revision, report.Target.Revision}, {"environment", baseline.Target.Environment, report.Target.Environment}, {"session state", baseline.Target.SessionState, report.Target.SessionState}, {"observation window", baseline.Target.ObservationWindow, report.Target.ObservationWindow}} {
		if dimension.a == "" || dimension.b == "" {
			comparison.Reasons = append(comparison.Reasons, dimension.name+" unavailable")
		} else if dimension.a != dimension.b {
			if dimension.name == "revision" && allowRevisionChange {
				comparison.RevisionChange = sanitizeText(dimension.a+" to "+dimension.b, 512)
			} else {
				comparison.Reasons = append(comparison.Reasons, dimension.name+" changed")
			}
		}
	}
	comparison.Comparable = len(comparison.Reasons) == 0
	baseIssues, curIssues := map[string]Issue{}, map[string]Issue{}
	baseFlows, curFlows := map[string]WorkflowResult{}, map[string]WorkflowResult{}
	for _, v := range baseline.Issues {
		baseIssues[v.WorkflowID] = v
	}
	for _, v := range report.Issues {
		curIssues[v.WorkflowID] = v
	}
	for _, v := range baseline.Workflows {
		baseFlows[v.ID] = v
	}
	for _, v := range report.Workflows {
		curFlows[v.ID] = v
	}
	keys := []string{}
	seen := map[string]bool{}
	for k := range baseFlows {
		seen[k] = true
		keys = append(keys, k)
	}
	for k := range curFlows {
		if !seen[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, id := range keys {
		entry := ComparisonEntry{WorkflowID: id}
		prior, hadPrior := baseFlows[id]
		current, hasCurrent := curFlows[id]
		if !comparison.Comparable {
			entry.State, entry.Reason = "incomparable", strings.Join(comparison.Reasons, "; ")
			comparison.Incomparable++
		} else if hadPrior && hasCurrent && (prior.PolicyDigest == "" || prior.PolicyDigest != current.PolicyDigest || prior.PolicyID != current.PolicyID || prior.ExpectedOutcome != current.ExpectedOutcome || prior.ExpectationSource != current.ExpectationSource) {
			entry.State, entry.Reason = "incomparable", "The policy or evidence requirements changed or could not be verified."
			comparison.Incomparable++
		} else if hadPrior && prior.State == "assessed" && (!hasCurrent || current.State != "assessed") {
			entry.State, entry.Reason = "coverage_lost", "A previously assessed workflow has no conclusive retest."
			comparison.CoverageLost++
		} else if _, oldIssue := baseIssues[id]; oldIssue {
			if _, still := curIssues[id]; still {
				entry.State, entry.Reason = "persistent", "The independently reproduced policy contradiction remains."
				comparison.Persistent++
			} else if cur, ok := curFlows[id]; !ok || cur.State != "assessed" {
				entry.State, entry.Reason = "coverage_lost", "The prior issue disappeared only because a comparable conclusive retest is missing."
				comparison.CoverageLost++
			} else if cur.ObservedOutcome == cur.ExpectedOutcome && len(cur.EvidenceRefs) > 0 && len(report.IntegrityErrors) == 0 {
				entry.State, entry.Reason = "resolved", "A comparable passing retest observed the expected outcome."
				comparison.Resolved++
			} else {
				entry.State, entry.Reason = "inconclusive", "The current result is not a comparable passing retest."
				comparison.Inconclusive++
			}
		} else if _, newIssue := curIssues[id]; newIssue {
			entry.State, entry.Reason = "new", "A newly confirmed policy contradiction is present."
			comparison.New++
		} else if hasCurrent && current.State == "assessed" && current.ObservedOutcome == current.ExpectedOutcome && contains([]string{"owner", "fixture"}, current.ExpectationSource) {
			entry.State, entry.Reason = "passing", "The current evidence matches the declared policy."
			comparison.Passing++
		} else {
			entry.State, entry.Reason = "inconclusive", "No confirmed issue transition was established."
			comparison.Inconclusive++
		}
		comparison.Entries = append(comparison.Entries, entry)
	}
	if comparison.Incomparable > 0 {
		comparison.Comparable = false
	}
	if !comparison.Comparable || comparison.CoverageLost > 0 || comparison.Inconclusive > 0 {
		if len(report.ToolingFailures) == 0 && len(report.Issues) == 0 {
			report.Headline.NextAction = "The assessment owner should reconcile the baseline and supply comparable retest evidence before approving this release."
		}
	}
	report.Comparison = comparison
	return nil
}

func addInterpretation(report *Report, path, root string, provider Interpreter, timeout time.Duration, preview func(InterpretationFacts) error) error {
	if path == "" && provider == nil && preview == nil {
		report.Interpretation = Interpretation{Enabled: false, State: "disabled", FallbackReason: "Model interpretation was not requested; deterministic evaluation is complete.", Suggestions: []Suggestion{}}
		return nil
	}
	if _, local := provider.(*LocalInterpreter); local && (len(report.Observations)+len(report.ToolingFailures) > interpretationMaxFacts || len(report.Observations)+len(report.ToolingFailures) == 0) {
		report.Interpretation = Interpretation{Enabled: true, State: "skipped", FallbackReason: "Local interpretation requires between 1 and 24 categorical facts.", Suggestions: []Suggestion{}}
		return nil
	}
	if len(report.IntegrityErrors) > 0 {
		report.Interpretation = Interpretation{Enabled: true, State: "skipped", FallbackReason: "Input integrity failure prevented interpretation.", Suggestions: []Suggestion{}}
		return nil
	}
	if preview != nil {
		if err := preview(interpretationFacts(*report)); err != nil {
			return fmt.Errorf("write interpretation context preview: %w", err)
		}
		if path == "" && provider == nil {
			report.Interpretation = Interpretation{Enabled: false, State: "disabled", FallbackReason: "Redacted context preview written; provider consent was not given.", Suggestions: []Suggestion{}}
			return nil
		}
	}
	if len(report.Inconclusive) == 0 && len(report.ToolingFailures) == 0 {
		report.Interpretation = Interpretation{Enabled: true, State: "skipped", FallbackReason: "Deterministic rules already explain this non-ambiguous case.", Suggestions: []Suggestion{}}
		return nil
	}
	var response InterpretationResponse
	if provider != nil {
		if path != "" {
			return errors.New("choose either an injected interpreter or a local interpretation response")
		}
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		if timeout > 60*time.Second {
			return errors.New("interpretation timeout exceeds the compiled 60 second limit")
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		started := time.Now()
		var err error
		response, err = provider.Interpret(ctx, interpretationFacts(*report))
		elapsed := time.Since(started).Milliseconds()
		if response.Usage.ModelLatencyMS == 0 {
			response.Usage.ModelLatencyMS = elapsed
		}
		if err != nil {
			reason := "Interpretation provider failed; deterministic results are unchanged."
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				reason = "Interpretation provider timed out; deterministic results are unchanged."
			}
			report.Interpretation = Interpretation{Enabled: true, State: "fallback", FallbackReason: reason, Provider: sanitizeText(provider.Name(), 64), Suggestions: []Suggestion{}}
			report.Costs.ModelLatencyMS += elapsed
			report.Costs.ModelCalls++
			report.Costs.ModelInputTokens += response.Usage.ModelInputTokens
			report.Costs.ModelOutputTokens += response.Usage.ModelOutputTokens
			report.Costs.ModelFailures++
			return nil
		}
		if response.Usage.ModelCalls == 0 {
			response.Usage.ModelCalls = 1
		}
		if response.Provider == "" {
			response.Provider = provider.Name()
		}
	} else {
		resolved, err := containedPath(root, path, true)
		if err != nil {
			report.Interpretation = Interpretation{Enabled: true, State: "fallback", FallbackReason: "Interpretation input was unavailable; deterministic results are unchanged.", Suggestions: []Suggestion{}}
			return nil
		}
		data, err := readBounded(resolved)
		if err != nil {
			report.Interpretation = Interpretation{Enabled: true, State: "fallback", FallbackReason: "Interpretation input exceeded local bounds; deterministic results are unchanged.", Suggestions: []Suggestion{}}
			return nil
		}
		if err := strictJSON(data, &response); err != nil {
			report.Interpretation = Interpretation{Enabled: true, State: "fallback", FallbackReason: "Malformed provider response was discarded; deterministic results are unchanged.", Suggestions: []Suggestion{}}
			return nil
		}
	}
	if response.Schema != "assessment-interpretation.v1" || response.Usage.ModelInputTokens < 0 || response.Usage.ModelOutputTokens < 0 || response.Usage.ModelOutputTokens > interpretationMaxOutputTokens || response.Usage.ModelCalls < 0 || response.Usage.ModelCalls > interpretationMaxCalls || response.Usage.ModelFailures != 0 || response.Usage.ModelLatencyMS < 0 {
		report.Interpretation = Interpretation{Enabled: true, State: "fallback", FallbackReason: "Malformed provider response was discarded; deterministic results are unchanged.", Suggestions: []Suggestion{}}
		return nil
	}
	valid := []Suggestion{}
	if len(response.Suggestions) == 1 {
		if suggestion, ok := groundedSuggestion(report, response.Suggestions[0]); ok {
			valid = append(valid, suggestion)
		}
	}
	report.Interpretation = Interpretation{Enabled: true, State: "completed", Provider: sanitizeText(response.Provider, 64), Suggestions: valid}
	report.Costs.ModelCalls += response.Usage.ModelCalls
	report.Costs.ModelFailures += response.Usage.ModelFailures
	report.Costs.ModelInputTokens += response.Usage.ModelInputTokens
	report.Costs.ModelOutputTokens += response.Usage.ModelOutputTokens
	report.Costs.ModelLatencyMS += response.Usage.ModelLatencyMS
	if len(valid) != len(response.Suggestions) {
		report.Interpretation.State = "fallback"
		report.Costs.ModelFailures++
		report.Interpretation.FallbackReason = "Unsupported suggestions or invented evidence IDs were discarded."
	}
	return nil
}

func Validate(report Report) error {
	if report.Schema != ReportSchema || !idPattern.MatchString(report.AssessmentID) || report.GeneratedAt.IsZero() || report.ToolVersion == "" {
		return errors.New("assessment report header is invalid")
	}
	if !contains([]string{"completed", "partial", "failed", "skipped"}, report.Coverage.Execution) || report.Headline.ConfirmedWeaknesses != len(report.Issues) {
		return errors.New("assessment headline or execution state is invalid")
	}
	if report.Coverage.Workflows.TotalKnown {
		if report.Coverage.Workflows.Total == nil || report.Coverage.Workflows.Percent == nil || *report.Coverage.Workflows.Total < report.Coverage.Workflows.Observed {
			return errors.New("assessment workflow coverage is invalid")
		}
	} else if report.Coverage.Workflows.Total != nil || report.Coverage.Workflows.Percent != nil {
		return errors.New("unknown workflow denominator cannot have a total or percentage")
	}
	inputHashes := map[string]bool{}
	for _, input := range report.Inputs {
		if !idPattern.MatchString(input.ID) || !digestPattern.MatchString(input.SHA256) || inputHashes[input.SHA256] || sanitizeText(input.Role, 64) == "" || !contains([]string{"verified_signature", "unsigned_evidence", "unverified_input", "owner_supplied"}, input.Integrity) {
			return errors.New("assessment input provenance is invalid")
		}
		inputHashes[input.SHA256] = true
		if input.Origin != "" && safeOrigin(input.Origin) != input.Origin {
			return errors.New("assessment input origin is not privacy bounded")
		}
	}
	evidence := map[string]bool{}
	for _, item := range report.Evidence {
		if !idPattern.MatchString(item.ID) || evidence[item.ID] || item.BundlePath != "evidence/"+item.ID+".json" {
			return errors.New("assessment evidence index is invalid")
		}
		evidence[item.ID] = true
	}
	observations := map[string]bool{}
	for _, item := range report.Observations {
		if !idPattern.MatchString(item.ID) || observations[item.ID] || !contains([]string{"completed", "partial", "failed", "skipped"}, item.Execution) || !contains([]string{"response", "authentication_required", "redirect", "explicit_challenge", "throttled", "server_error", "no_response"}, item.Observed) || !validOutcome(item.BusinessOutcome) || !contains([]string{"observed_action", "unavailable", "conflicting"}, item.DetectorEvidence) || !contains([]string{"confirmed_weakness", "expected_behavior", "inconclusive", "not_reproduced", "untested"}, item.Confirmation) {
			return errors.New("assessment observation is invalid")
		}
		for _, ref := range item.EvidenceRefs {
			if !evidence[ref] {
				return errors.New("assessment observation references unknown evidence")
			}
		}
		observations[item.ID] = true
	}
	workflows := map[string]bool{}
	for _, item := range report.Workflows {
		if !idPattern.MatchString(item.ID) || workflows[item.ID] || !validOutcome(item.ExpectedOutcome) || !validOutcome(item.ObservedOutcome) || !contains([]string{"assessed", "inconclusive", "untested"}, item.State) {
			return errors.New("assessment workflow result is invalid")
		}
		for _, ref := range item.ObservationRefs {
			if !observations[ref] {
				return errors.New("assessment workflow references unknown observation")
			}
		}
		for _, ref := range item.EvidenceRefs {
			if !evidence[ref] {
				return errors.New("assessment workflow references unknown evidence")
			}
		}
		workflows[item.ID] = true
	}
	issueKeys := map[string]bool{}
	for _, issue := range report.Issues {
		key := issue.WorkflowID + "\x00" + issue.PolicyID + "\x00" + issue.Observed
		if !idPattern.MatchString(issue.ID) || !workflows[issue.WorkflowID] || issueKeys[key] || len(issue.EvidenceRefs) == 0 || len(issue.ReproductionRefs) == 0 {
			return errors.New("confirmed assessment issue lacks independent evidence")
		}
		issueKeys[key] = true
		for _, ref := range issue.EvidenceRefs {
			if contains(issue.ReproductionRefs, ref) {
				return errors.New("assessment issue reproduction is not independent")
			}
		}
		for _, ref := range append(append([]string{}, issue.EvidenceRefs...), issue.ReproductionRefs...) {
			if !evidence[ref] {
				return errors.New("assessment issue references unknown evidence")
			}
		}
	}
	for _, failure := range report.ToolingFailures {
		if !idPattern.MatchString(failure.ID) || !validFailure(failure) {
			return errors.New("assessment tooling failure is invalid")
		}
	}
	for _, control := range report.Controls {
		if !workflows[control.WorkflowID] || control.State != "expected_behavior" {
			return errors.New("assessment control is invalid")
		}
		for _, ref := range control.EvidenceRefs {
			if !evidence[ref] {
				return errors.New("assessment control references unknown evidence")
			}
		}
	}
	if err := validateMatches(report, workflows, observations, evidence); err != nil {
		return err
	}
	allowedInterpretationRefs := map[string]bool{}
	for id := range evidence {
		allowedInterpretationRefs[id] = true
	}
	for id := range observations {
		allowedInterpretationRefs[id] = true
	}
	for _, failure := range report.ToolingFailures {
		allowedInterpretationRefs[failure.ID] = true
	}
	for _, suggestion := range report.Interpretation.Suggestions {
		if !idPattern.MatchString(suggestion.ID) || !suggestion.HumanReview || len(suggestion.EvidenceRefs) == 0 {
			return errors.New("assessment interpretation suggestion is invalid")
		}
		for _, ref := range suggestion.EvidenceRefs {
			if !allowedInterpretationRefs[ref] {
				return errors.New("assessment interpretation invented an evidence reference")
			}
		}
	}
	if report.Comparison != nil {
		counts := map[string]int{"passing": report.Comparison.Passing, "new": report.Comparison.New, "persistent": report.Comparison.Persistent, "resolved": report.Comparison.Resolved, "inconclusive": report.Comparison.Inconclusive, "coverage_lost": report.Comparison.CoverageLost, "incomparable": report.Comparison.Incomparable}
		for _, entry := range report.Comparison.Entries {
			if _, ok := counts[entry.State]; !ok {
				return errors.New("assessment comparison state is invalid")
			}
			counts[entry.State]--
		}
		for _, count := range counts {
			if count != 0 {
				return errors.New("assessment comparison counts do not reconcile")
			}
		}
		if report.Comparison.BaselineTotalKnown != (report.Comparison.BaselineWorkflowTotal != nil) {
			return errors.New("assessment comparison baseline denominator is invalid")
		}
	}
	return nil
}

func ReadReport(path string) (Report, error) {
	data, err := readBounded(path)
	if err != nil {
		return Report{}, err
	}
	var report Report
	if err := strictJSON(data, &report); err != nil {
		return report, err
	}
	return report, Validate(report)
}

// equalDeterministic intentionally excludes generated time for fallback tests.
func equalDeterministic(left, right Report) bool {
	left.GeneratedAt = time.Time{}
	right.GeneratedAt = time.Time{}
	left.Interpretation = Interpretation{}
	right.Interpretation = Interpretation{}
	left.Costs.ModelCalls = 0
	left.Costs.ModelFailures = 0
	left.Costs.ModelInputTokens = 0
	left.Costs.ModelOutputTokens = 0
	left.Costs.ModelLatencyMS = 0
	right.Costs.ModelCalls = 0
	right.Costs.ModelFailures = 0
	right.Costs.ModelInputTokens = 0
	right.Costs.ModelOutputTokens = 0
	right.Costs.ModelLatencyMS = 0
	a, _ := json.Marshal(left)
	b, _ := json.Marshal(right)
	return bytes.Equal(a, b)
}
