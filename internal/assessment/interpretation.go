package assessment

import "context"

// Interpreter is intentionally narrow: callers receive only allowlisted,
// already-redacted categorical facts and cannot change measured verdicts.
type Interpreter interface {
	Name() string
	Interpret(context.Context, InterpretationFacts) (InterpretationResponse, error)
}

type InterpretationFacts struct {
	Schema       string                      `json:"schema"`
	Observations []InterpretationObservation `json:"observations"`
	Workflows    []InterpretationWorkflow    `json:"workflows"`
	Failures     []InterpretationFailure     `json:"tooling_failures"`
	Limitations  []string                    `json:"limitations"`
}

type InterpretationObservation struct {
	ID               string `json:"id"`
	Observed         string `json:"observed"`
	BusinessOutcome  string `json:"business_outcome"`
	DetectorEvidence string `json:"detector_evidence"`
}

type InterpretationWorkflow struct{ ID, Expected, Observed, State string }
type InterpretationFailure struct{ ID, Stage, Category string }

type InterpretationResponse struct {
	Schema      string       `json:"schema"`
	Provider    string       `json:"provider"`
	Usage       Costs        `json:"usage"`
	Suggestions []Suggestion `json:"suggestions"`
}

func interpretationFacts(report Report) InterpretationFacts {
	facts := InterpretationFacts{Schema: "assessment-interpretation-facts.v1", Observations: []InterpretationObservation{}, Workflows: []InterpretationWorkflow{}, Failures: []InterpretationFailure{}, Limitations: append([]string(nil), report.Limitations...)}
	for _, item := range report.Observations {
		facts.Observations = append(facts.Observations, InterpretationObservation{ID: item.ID, Observed: item.Observed, BusinessOutcome: item.BusinessOutcome, DetectorEvidence: item.DetectorEvidence})
	}
	for _, item := range report.Workflows {
		facts.Workflows = append(facts.Workflows, InterpretationWorkflow{ID: item.ID, Expected: item.ExpectedOutcome, Observed: item.ObservedOutcome, State: item.State})
	}
	for _, item := range report.ToolingFailures {
		facts.Failures = append(facts.Failures, InterpretationFailure{ID: item.ID, Stage: item.Stage, Category: item.Category})
	}
	return facts
}
