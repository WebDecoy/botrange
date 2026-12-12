package adapter

import (
	"github.com/webdecoy/botrange/internal/model"
	"testing"
)

func TestFCaptchaAdapterDoesNotConfuseHTTP200WithTokenIssuance(t *testing.T) {
	a, _ := New("fcaptcha-response", nil)
	cell := model.Cell{Runtime: "R2"}
	for _, success := range []bool{false, true} {
		body := `{"schema":"fcaptcha-decision.v1","success":false,"token_issued":false,"score":0.9}`
		want := "block"
		if success {
			body = `{"schema":"fcaptcha-decision.v1","success":true,"token_issued":true,"score":0.1}`
			want = "allow"
		}
		o := model.HTTPObservation{ResponseStatus: 200, ResponseBody: &model.CapturedBody{Text: body}, Provenance: model.Provenance{Implementation: "Chromium FCaptcha response capture"}}
		v := a.Evaluate(cell, []model.HTTPObservation{o})
		if v.Action != want || v.Classification != "unknown" || v.Threshold != nil {
			t.Fatalf("%+v", v)
		}
		o.Provenance.Implementation = "ordinary fetch"
		if a.Evaluate(cell, []model.HTTPObservation{o}).State != "unavailable" {
			t.Fatal("untrusted normalized body accepted")
		}
	}
	if a.Evaluate(cell, []model.HTTPObservation{{ResponseStatus: 200}}).State != "unavailable" {
		t.Fatal("HTTP 200 inferred a decision")
	}
}
