package ocirun

import (
	"github.com/webdecoy/botrange/internal/model"
	"testing"
)

func TestGatewayUsageIncludesSubresourcesAndRejectsMissingCounters(t *testing.T) {
	out := RunOutput{Results: []model.CellResult{{Cell: model.Cell{ID: "test"}, Requests: 2, Bytes: 100, Mutations: 1}}}
	if err := applyGatewayUsage(&out, `{"msg":"botrange-final-usage","cell_id":"test","requests":8,"bytes":2000,"mutations":2,"active":0}`); err != nil {
		t.Fatal(err)
	}
	if out.Results[0].Requests != 8 || out.Results[0].Bytes != 2000 || out.Results[0].Mutations != 2 {
		t.Fatal(out)
	}
	if applyGatewayUsage(&out, "") == nil {
		t.Fatal("missing usage accepted")
	}
	if applyGatewayUsage(&out, `{"msg":"botrange-final-usage","cell_id":"test","requests":8,"bytes":2000,"mutations":2,"active":1}`) == nil {
		t.Fatal("in-flight traffic accepted")
	}
}
