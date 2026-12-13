package worker

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	scenariopkg "github.com/webdecoy/botrange/internal/scenario"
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
			normalized := normalizedOutcomeForEvaluation(observation)
			if normalized != nil {
				if observation.Error != "" || observation.ResponseStatus != 200 || normalized.Objective != "challenge_issuance" {
					result.Unobserved++
				} else if normalized.Effect == "completed" && normalized.TokenPresence {
					result.Completed++
				} else if normalized.Effect == "prevented" {
					result.Prevented++
				} else {
					result.Unobserved++
				}
				continue
			}
			switch {
			case observation.Error != "" || observation.ResponseStatus <= 0 || egressDenial(observation) != "":
				// A response written by the BotRange egress boundary never reached
				// the target, so it cannot establish a target outcome.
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

// egressDenial returns the reason the BotRange egress boundary refused a
// request, or "" when the response came from the target.
func egressDenial(observation model.HTTPObservation) string {
	return strings.TrimSpace(observation.ResponseHeaders.Get("X-BotRange-Egress-Denial"))
}

// harnessLimitation reports why scenario traffic could not measure the target
// at all. It returns "" when at least part of the scenario reached routes the
// target serves. The two cases are requests refused by the BotRange egress
// boundary, and assertions whose every request returned 404 when the scenario
// does not classify 404 as an outcome.
func harnessLimitation(scenario model.Scenario, observations []model.HTTPObservation) string {
	denied, total := 0, 0
	reasons := []string{}
	for _, observation := range observations {
		if observation.ScenarioAction == "" || scenariopkg.IsLifecycleAction(observation.ScenarioAction) {
			continue
		}
		total++
		if reason := egressDenial(observation); reason != "" {
			denied++
			if !slices.Contains(reasons, reason) {
				reasons = append(reasons, reason)
			}
		}
	}
	if denied > 0 {
		slices.Sort(reasons)
		return fmt.Sprintf("BotRange egress boundary refused %d of %d scenario requests (%s); the refusals never reached the target and are not attributed to it", denied, total, strings.Join(reasons, ", "))
	}
	if len(scenario.OutcomeAssertions) == 0 {
		return ""
	}
	missing, attempted := 0, 0
	for _, assertion := range scenario.OutcomeAssertions {
		if slices.Contains(assertion.CompletedStatuses, http.StatusNotFound) || slices.Contains(assertion.PartiallyCompletedStatuses, http.StatusNotFound) || slices.Contains(assertion.PreventedStatuses, http.StatusNotFound) {
			return ""
		}
		for _, observation := range observations {
			if observation.ScenarioAction != assertion.Action {
				continue
			}
			attempted++
			if observation.Error == "" && observation.ResponseStatus == http.StatusNotFound {
				missing++
			}
		}
	}
	if attempted > 0 && missing == attempted {
		return fmt.Sprintf("the target returned 404 for all %d scenario requests; the scenario's routes do not exist on this target. Run botrange discover and pass --discovery-map to bind the scenario to routes the target serves", attempted)
	}
	return ""
}
