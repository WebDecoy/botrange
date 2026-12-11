package modelaction

import (
	"strings"
	"testing"
	"time"
)

func TestValidateTranscriptRejectsMisleadingOrUnboundedFeedback(t *testing.T) {
	now := time.Now().UTC()
	valid := Transcript{
		Schema: TranscriptSchema, CellID: "cell", Trial: 1, Seed: 1,
		ControllerMode: "interactive_oci", ControllerImage: "sha256:" + strings.Repeat("a", 64), Protocol: "mcp-streamable-http-v1",
		StartedAt: now, FinishedAt: now.Add(time.Second),
		Entries: []TranscriptEntry{
			{Sequence: 1, Action: "catalog", ParamsSHA256: strings.Repeat("b", 64), Feedback: Feedback{State: "executed", RequestCount: 1, ResponseStatuses: []int{200}}, ObservedAt: now.Add(100 * time.Millisecond)},
			{Sequence: 2, Action: "finish", ParamsSHA256: strings.Repeat("c", 64), Feedback: Feedback{State: "finished", ResponseStatuses: []int{}}, ObservedAt: now.Add(200 * time.Millisecond)},
		},
	}
	if err := ValidateTranscript(valid); err != nil {
		t.Fatalf("valid transcript rejected: %v", err)
	}
	invalid := valid
	invalid.Entries = append([]TranscriptEntry(nil), valid.Entries...)
	invalid.Entries[0].Feedback = Feedback{State: "failed", ErrorCategory: "raw target error"}
	if err := ValidateTranscript(invalid); err == nil {
		t.Fatal("unbounded error category accepted")
	}
	invalid = valid
	invalid.Entries = append([]TranscriptEntry(nil), valid.Entries...)
	invalid.Entries[0].ParamsSHA256 = "raw-query"
	if err := ValidateTranscript(invalid); err == nil {
		t.Fatal("raw action parameter accepted in digest field")
	}
}
