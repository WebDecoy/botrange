package assessment

import (
	"errors"
	"fmt"
	"strings"
)

// ActionResult contains only bounded fields suitable for a public check report.
// Neither free-form evidence nor the runner's claim of integrity is forwarded.
type ActionResult struct {
	Workflow string `json:"workflow"`
	Outcome  string `json:"outcome"`
	Detector string `json:"detector_evidence"`
	Status   int    `json:"status,omitempty"`
}

// Answer keeps the observed status separate from the business outcome.
func (r ActionResult) Answer() string {
	detector := map[string]string{
		"observed_action": "detector action recorded",
		"unavailable":     "no detector evidence",
		"conflicting":     "conflicting detector evidence",
	}[r.Detector]
	if r.Status != 0 {
		return fmt.Sprintf("HTTP %d, %s", r.Status, detector)
	}
	return detector
}

// ActionResults evaluates observations supplied by the application's test
// runner. Page exposure and HTTP status alone establish no action outcome.
func ActionResults(data []byte, origin string) ([]ActionResult, error) {
	var file ObservationFile
	if strictJSON(data, &file) != nil || validateObservationFile(file) != nil {
		return nil, errors.New("expected valid assessment-observations.v1 from the action runner")
	}
	if !strings.EqualFold(file.Source.Origin, origin) || origin == "" {
		return nil, fmt.Errorf("action evidence must match the requested origin %s", origin)
	}
	if len(file.Failures) != 0 || len(file.Observations) == 0 {
		return nil, errors.New("action runner reported tooling failures or no observations")
	}
	results := make([]ActionResult, 0, len(file.Observations))
	for _, o := range file.Observations {
		if !idPattern.MatchString(o.WorkflowID) || (o.Status != 0 && (o.Status < 100 || o.Status > 599)) {
			return nil, errors.New("action runner supplied an invalid workflow ID or status")
		}
		// check reports observed effects without evaluating a separate policy file.
		outcome := supportedOutcome(Workflow{PolicyID: o.PolicyID}, &o, false)
		switch {
		case o.Execution == "skipped":
			outcome = "not_attempted"
		case outcome == "" || o.DetectorEvidence == "conflicting":
			outcome = "inconclusive"
		case outcome == "prevented" && o.DetectorEvidence != "observed_action":
			// A failed application operation alone cannot prove intervention.
			outcome = "inconclusive"
		}
		results = append(results, ActionResult{Workflow: o.WorkflowID, Outcome: outcome, Detector: o.DetectorEvidence, Status: o.Status})
	}
	return results, nil
}
