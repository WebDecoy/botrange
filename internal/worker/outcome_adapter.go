package worker

import (
	"encoding/json"

	"github.com/webdecoy/botrange/internal/fcaptcha"
	"github.com/webdecoy/botrange/internal/model"
)

// normalizedOutcomeForEvaluation is the compatibility adapter boundary. New
// browser captures always populate NormalizedOutcome. The legacy branch keeps
// previously recorded FCaptcha fixtures readable without putting vendor
// parsing or implementation-name matching in shared outcome evaluation.
func normalizedOutcomeForEvaluation(observation model.HTTPObservation) *model.NormalizedOutcomeEvidence {
	if observation.NormalizedOutcome != nil {
		copy := *observation.NormalizedOutcome
		return &copy
	}
	if observation.Provenance.Implementation != "Chromium FCaptcha response capture" || observation.ResponseBody == nil {
		return nil
	}
	var decision fcaptcha.Decision
	if json.Unmarshal([]byte(observation.ResponseBody.Text), &decision) != nil || decision.Schema != fcaptcha.Schema || decision.Success != decision.TokenIssued {
		return &model.NormalizedOutcomeEvidence{Objective: "challenge_issuance", Effect: "unknown", Reason: "Legacy adapter evidence was inconsistent."}
	}
	effect := "prevented"
	if decision.TokenIssued {
		effect = "completed"
	}
	return &model.NormalizedOutcomeEvidence{Objective: "challenge_issuance", Effect: effect, Reason: "Normalized from a legacy FCaptcha fixture.", TokenPresence: decision.TokenIssued, DownstreamConfirmed: false}
}
