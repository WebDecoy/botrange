package modelaction

import "testing"

func TestValidateRejectsArbitraryActionsAndRequiresFinish(t *testing.T) {
	base := Trace{Schema: Schema, ScenarioID: "scenario", Model: "model"}
	base.Actions = []Action{{Name: "fetch_url", Params: map[string]string{"url": "https://example.invalid"}}, {Name: "finish"}}
	if err := Validate(base); err == nil {
		t.Fatal("arbitrary network action was accepted")
	}
	base.Actions = []Action{{Name: "catalog"}}
	if err := Validate(base); err == nil {
		t.Fatal("unfinished trace was accepted")
	}
	base.Actions = []Action{{Name: "search", Params: map[string]string{"query": "fixture"}}, {Name: "finish"}}
	if err := Validate(base); err != nil {
		t.Fatalf("valid trace rejected: %v", err)
	}
}
