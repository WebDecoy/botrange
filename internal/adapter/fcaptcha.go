package adapter

import (
	"encoding/json"
	"github.com/webdecoy/botrange/internal/fcaptcha"
	"github.com/webdecoy/botrange/internal/model"
)

type fcaptchaResponse struct{}

func (fcaptchaResponse) Declaration() Declaration {
	return Declaration{Schema: "detector.v1", ID: "fcaptcha-response", Version: "1", Capabilities: []string{"action", "raw-score", "synchronous"}, EvidencePlanes: []string{"worker"}, ApplicableRuntimes: []string{"R2"}, ActionVocabulary: []string{"allow", "block", "unknown"}, RawScoreSemantics: "FCaptcha bot score in [0,1]; no threshold inferred; experimental fields excluded", InstrumentationRequirements: []string{"profile-pinned FCaptcha browser response capture"}}
}
func (fcaptchaResponse) Evaluate(cell model.Cell, observations []model.HTTPObservation) model.Verdict {
	v := baseVerdict(cell, "FCaptcha verification response")
	v.State = "unavailable"
	v.Reason = "no explicit FCaptcha verification decision observed"
	for _, o := range observations {
		if o.Provenance.Implementation != "Chromium FCaptcha response capture" || o.Error != "" || o.ResponseStatus != 200 || o.ResponseBody == nil {
			continue
		}
		var d fcaptcha.Decision
		if json.Unmarshal([]byte(o.ResponseBody.Text), &d) != nil || d.Schema != fcaptcha.Schema || d.Success != d.TokenIssued {
			continue
		}
		v.State = "observed"
		v.Applicable = true
		v.Reason = ""
		v.Classification = "unknown"
		v.Action = "block"
		if d.TokenIssued {
			v.Action = "allow"
		}
		v.RawScore = d.Score
		v.Signal = "explicit verification success and token presence; token value not retained"
		at := o.FinishedAt
		v.ObservedAt = &at
		v.Provenance = o.Provenance
	}
	return v
}
