package assessment

import (
	"errors"
	"fmt"
	"strings"
)

// MatchedControl describes a single synthetic contrast. It is never a measured
// trial, a reproduction, a causal attribution or a population estimate.
type MatchedControl struct {
	WorkflowID       string           `json:"workflow_id"`
	PolicyID         string           `json:"policy_id"`
	State            string           `json:"state"`
	Reason           string           `json:"reason"`
	SourceID         string           `json:"source_id,omitempty"`
	Target           TargetProvenance `json:"reference_target"`
	ReferenceID      string           `json:"reference_id,omitempty"`
	EvidenceRefs     []string         `json:"evidence_refs,omitempty"`
	ObservationRefs  []string         `json:"observation_refs,omitempty"`
	ReferenceOutcome string           `json:"reference_outcome,omitempty"`
	ObservedOutcome  string           `json:"observed_outcome,omitempty"`
}

type controlReference struct {
	report  Report
	sources map[string]Source
	blocked string
}

// Reuse the ordinary bounded importer and evidence verification, but keep the
// comparator out of the primary trial population, costs and execution state.
func loadReference(opts BuildOptions, r *Report, inputs []loaded) (*controlReference, error) {
	if opts.ControlPath == "" {
		if opts.ControlSHA256 != "" {
			return nil, errors.New("--control-sha256 requires --control")
		}
		return nil, nil
	}
	if !digestPattern.MatchString(opts.ControlSHA256) {
		return nil, errors.New("--control requires an approved --control-sha256")
	}
	if opts.WorkflowPath == "" {
		return nil, errors.New("--control requires --workflows")
	}
	ref, err := Build(BuildOptions{InvestigationPath: opts.ControlPath, InputRoot: opts.InputRoot, ToolVersion: opts.ToolVersion, Now: opts.Now, controlOnly: true})
	c := &controlReference{sources: map[string]Source{}}
	var integrity *IntegrityError
	if err != nil && !errors.As(err, &integrity) {
		return nil, err
	}
	if integrity != nil || len(ref.Inputs) != 1 || ref.Inputs[0].SHA256 != opts.ControlSHA256 {
		c.blocked = "The reference failed its integrity check."
		r.IntegrityErrors = append(r.IntegrityErrors, c.blocked)
		return c, nil
	}
	for _, in := range inputs {
		if _, exists := c.sources[in.source.ID]; exists {
			return nil, errors.New("control matching requires distinct source IDs")
		}
		c.sources[in.source.ID] = in.source
	}
	for _, in := range r.Inputs {
		if in.ID == ref.Inputs[0].ID || in.SHA256 == ref.Inputs[0].SHA256 {
			return nil, errors.New("reference must have an independent source")
		}
	}
	for _, e := range ref.Evidence {
		for _, primary := range r.Evidence {
			if e.ID == primary.ID || (e.SourceSHA256 != "" && e.SourceSHA256 == primary.SourceSHA256) {
				c.blocked = "Primary and control evidence overlap."
			}
		}
	}
	for _, o := range ref.Observations {
		for _, primary := range r.Observations {
			if o.ID == primary.ID || (o.IndependentGroup != "" && o.IndependentGroup == primary.IndependentGroup) {
				c.blocked = "Primary and control trials overlap."
			}
		}
	}
	r.Inputs = append(r.Inputs, ref.Inputs[0])
	c.report = ref
	if len(r.IntegrityErrors) > 0 {
		c.blocked = "Primary evidence integrity failed."
	}
	if c.blocked == "" {
		r.Evidence = append(r.Evidence, ref.Evidence...)
	}
	if ref.Coverage.Execution != "completed" || len(ref.ToolingFailures) > 0 || len(ref.Inconclusive) > 0 {
		c.blocked = "The reference execution failed or was inconclusive."
	}
	return c, nil
}

func knownTarget(t TargetProvenance) bool {
	for _, v := range []string{t.Revision, t.Environment, t.SessionState, t.ObservationWindow} {
		s := strings.ToLower(strings.TrimSpace(v))
		if s == "" || s == "unknown" || strings.HasPrefix(s, "unreported") {
			return false
		}
	}
	return true
}

func (c *controlReference) compare(w Workflow, primary []*Observation) MatchedControl {
	m := MatchedControl{WorkflowID: w.ID, PolicyID: w.PolicyID, State: "unavailable", Reason: "An approved, independently recorded synthetic reference is required."}
	if c == nil {
		return m
	}
	if len(c.report.Inputs) > 0 {
		m.SourceID = c.report.Inputs[0].ID
		m.Target = c.report.Target
	}
	if c.blocked != "" {
		m.Reason = c.blocked
		return m
	}
	var ref *Observation
	for i := range c.report.Observations {
		o := &c.report.Observations[i]
		if o.WorkflowID != w.ID {
			continue
		}
		if ref != nil {
			m.Reason = "Multiple reference observations would make this pair ambiguous."
			return m
		}
		ref = o
	}
	if ref == nil || ref.PolicyID != w.PolicyID || ref.IndependentGroup == "" {
		m.Reason = "No independent reference matches this workflow and policy."
		return m
	}
	m.ReferenceID = ref.ID
	m.EvidenceRefs = ref.EvidenceRefs
	m.ReferenceOutcome = ref.BusinessOutcome
	if len(ref.EvidenceRefs) == 0 || ref.Execution != "completed" || ref.BusinessOutcome != "completed" || ref.Observed == "no_response" || (ref.ChallengeTokenIssued && !ref.DownstreamConfirmed) || ref.DetectorEvidence == "conflicting" {
		m.Reason = "The synthetic reference lacks an independently evidenced successful operation."
		return m
	}
	if len(primary) == 0 {
		m.Reason = "No primary trial is available."
		return m
	}
	for _, o := range primary {
		if len(o.SourceIDs) != 1 {
			m.Reason = "Primary provenance is ambiguous."
			return m
		}
		source, ok := c.sources[o.SourceIDs[0]]
		if !ok || !knownTarget(m.Target) || source.Target != m.Target || c.report.Inputs[0].Origin == "" || safeOrigin(source.Origin) != c.report.Inputs[0].Origin {
			m.Reason = "Origin, revision, environment, session state or observation window is missing or different."
			return m
		}
		outcome := supportedOutcome(w, o, true)
		if o.WorkflowID != w.ID || o.PolicyID != w.PolicyID || o.IndependentGroup == "" || o.Observed == "no_response" || o.DetectorEvidence == "conflicting" || outcome == "" || outcome != o.BusinessOutcome || (m.ObservedOutcome != "" && m.ObservedOutcome != outcome) {
			m.Reason = "Primary trial evidence is incomplete, incompatible or conflicting."
			return m
		}
		m.ObservedOutcome = outcome
		m.ObservationRefs = append(m.ObservationRefs, o.ID)
	}
	m.ObservationRefs = uniqueSorted(m.ObservationRefs)
	m.State = "matched"
	m.Reason = fmt.Sprintf("The synthetic reference completed the operation. The primary outcome was %s under matching conditions.", strings.ReplaceAll(m.ObservedOutcome, "_", " "))
	return m
}

func validateMatches(r Report, flows, obs, evidence map[string]bool) error {
	seen := map[string]bool{}
	for _, m := range r.MatchedControls {
		if !flows[m.WorkflowID] || seen[m.WorkflowID] || (m.State != "matched" && m.State != "unavailable") || m.Reason == "" {
			return errors.New("invalid synthetic comparison")
		}
		seen[m.WorkflowID] = true
		for _, id := range m.EvidenceRefs {
			if !evidence[id] {
				return errors.New("missing control evidence")
			}
		}
		for _, id := range m.ObservationRefs {
			if !obs[id] {
				return errors.New("missing primary trial")
			}
		}
		if m.State != "matched" {
			continue
		}
		approved := false
		for _, in := range r.Inputs {
			if in.ID == m.SourceID && in.Role == "synthetic_control" {
				approved = true
			}
		}
		if !approved || !knownTarget(m.Target) || m.ReferenceOutcome != "completed" || !idPattern.MatchString(m.ReferenceID) || obs[m.ReferenceID] || len(m.EvidenceRefs) == 0 || len(m.ObservationRefs) == 0 || !contains([]string{"completed", "prevented", "partially_completed"}, m.ObservedOutcome) {
			return errors.New("unsupported matched control")
		}
	}
	return nil
}
