package assessment

import (
	"encoding/json"
	"testing"
)

func TestActionResults(t *testing.T) {
	const origin = "https://shop.example.test"
	for _, tc := range []struct{ outcome, detector, want string }{
		{"prevented", "observed_action", "prevented"},
		{"prevented", "unavailable", "inconclusive"},
		{"completed", "conflicting", "inconclusive"},
		{"completed", "unavailable", "completed"},
		{"unknown", "observed_action", "inconclusive"},
	} {
		o := Observation{ID: "attempt", WorkflowID: "sign-in", Execution: "completed", Observed: "response",
			Status: 200, BusinessOutcome: tc.outcome, DetectorEvidence: tc.detector, EvidenceRefs: []string{"receipt"}}
		file := ObservationFile{Schema: ObservationSchema, Source: Source{ID: "test", Integrity: "unsigned_evidence", Origin: origin},
			Observations: []Observation{o}, Evidence: []EvidenceInput{{ID: "receipt", Integrity: "unsigned_evidence"}}}
		data, err := json.Marshal(file)
		if err != nil {
			t.Fatal(err)
		}
		results, err := ActionResults(data, origin)
		if err != nil || len(results) != 1 || results[0].Outcome != tc.want {
			t.Errorf("%+v: got %v, %v", tc, results, err)
		}
		for _, wrong := range []string{"http://shop.example.test", origin + ":1234", "https://www.shop.example.test"} {
			if _, err := ActionResults(data, wrong); err == nil {
				t.Errorf("accepted mismatched origin %s", wrong)
			}
		}
	}
}
