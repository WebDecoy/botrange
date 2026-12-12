package worker

import (
	"encoding/json"
	"github.com/webdecoy/botrange/internal/fcaptcha"
	"slices"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/model"
)

func evaluateBusinessOutcome(scenario model.Scenario, observations []model.HTTPObservation) model.BusinessOutcome {
	var capturedAt time.Time
	connectionAltered := false
	alteredBy := ""
	for _, observation := range observations {
		if observation.FinishedAt.After(capturedAt) {
			capturedAt = observation.FinishedAt
		}
		if observation.Provenance.ConnectionAltered {
			connectionAltered = true
			if alteredBy == "" {
				alteredBy = observation.Provenance.ConnectionAlteredBy
			}
		}
	}
	if capturedAt.IsZero() {
		capturedAt = time.Now().UTC()
	}
	outcome := model.BusinessOutcome{
		Effect:     "unobserved",
		Assertions: []model.BusinessOutcomeAssertionResult{},
		Provenance: model.Provenance{
			Observer:             model.PlaneWorker,
			Implementation:       "scenario target-outcome evaluator",
			ImplementationVer:    "1",
			ConnectionAltered:    connectionAltered,
			ConnectionAlteredBy:  alteredBy,
			CapturedAt:           capturedAt,
			TransportAttribution: "Target response status or explicit FCaptcha token decision observed by the runner; detector classification was not used",
		},
	}
	if len(scenario.OutcomeAssertions) == 0 {
		outcome.Reason = "scenario declares no target outcome assertion"
		return outcome
	}
	totalCompleted, totalPartial, totalPrevented, totalUnobserved := 0, 0, 0, 0
	for _, assertion := range scenario.OutcomeAssertions {
		result := model.BusinessOutcomeAssertionResult{ID: assertion.ID, Action: assertion.Action}
		for _, observation := range observations {
			if observation.ScenarioAction != assertion.Action {
				continue
			}
			result.Attempts++
			if observation.Provenance.Implementation == "Chromium FCaptcha response capture" {
				var decision fcaptcha.Decision
				if observation.Error != "" || observation.ResponseStatus != 200 || observation.ResponseBody == nil || json.Unmarshal([]byte(observation.ResponseBody.Text), &decision) != nil || decision.Schema != fcaptcha.Schema || decision.Success != decision.TokenIssued {
					result.Unobserved++
				} else if decision.TokenIssued {
					result.Completed++
				} else {
					result.Prevented++
				}
				continue
			}
			switch {
			case observation.Error != "" || observation.ResponseStatus <= 0:
				result.Unobserved++
			case slices.Contains(assertion.CompletedStatuses, observation.ResponseStatus):
				result.Completed++
			case slices.Contains(assertion.PartiallyCompletedStatuses, observation.ResponseStatus):
				result.PartiallyCompleted++
			case slices.Contains(assertion.PreventedStatuses, observation.ResponseStatus):
				result.Prevented++
			default:
				result.Unobserved++
			}
		}
		if result.Attempts == 0 {
			result.Unobserved = 1
		}
		outcome.Assertions = append(outcome.Assertions, result)
		totalCompleted += result.Completed
		totalPartial += result.PartiallyCompleted
		totalPrevented += result.Prevented
		totalUnobserved += result.Unobserved
	}
	switch {
	case totalCompleted > 0:
		outcome.Effect = "completed"
	case totalPartial > 0:
		outcome.Effect = "partially_completed"
	case totalPrevented > 0 && totalUnobserved == 0:
		outcome.Effect = "prevented"
	default:
		outcome.Reason = "target outcome assertions did not produce a conclusive business effect"
	}
	return outcome
}

func unobservedBusinessOutcome(reason string, capturedAt time.Time) *model.BusinessOutcome {
	if capturedAt.IsZero() {
		capturedAt = time.Now().UTC()
	}
	return &model.BusinessOutcome{
		Effect:     "unobserved",
		Reason:     strings.TrimSpace(reason),
		Assertions: []model.BusinessOutcomeAssertionResult{},
		Provenance: model.Provenance{Observer: model.PlaneWorker, Implementation: "BotRange worker", ImplementationVer: "1", CapturedAt: capturedAt.UTC(), TransportAttribution: "none"},
	}
}
