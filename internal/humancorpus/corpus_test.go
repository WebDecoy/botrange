package humancorpus

import (
	"strings"
	"testing"
	"time"
)

func TestValidateAndSeparateSummary(t *testing.T) {
	corpus := Corpus{Schema: CorpusSchema, CorpusID: "reviewed-fixture", TargetOrigin: "https://owned.example", CollectedAt: time.Now(), ConsentRecordHash: strings.Repeat("a", 64), ConsentReviewedBy: "human-reviewer", Sessions: []Session{{PseudonymousID: "a", Stratum: "desktop", DetectorOutcome: "automation", EvidenceSHA256: strings.Repeat("b", 64), RequestCount: 2}, {PseudonymousID: "b", Stratum: "desktop", DetectorOutcome: "human", EvidenceSHA256: strings.Repeat("c", 64), RequestCount: 2}, {PseudonymousID: "c", Stratum: "desktop", DetectorOutcome: "human", EvidenceSHA256: strings.Repeat("d", 64), RequestCount: 2}, {PseudonymousID: "d", Stratum: "desktop", DetectorOutcome: "unknown", EvidenceSHA256: strings.Repeat("e", 64), RequestCount: 2}}}
	if err := Validate(corpus); err != nil {
		t.Fatal(err)
	}
	report := Summarize(corpus, time.Now())
	if !report.SeparateFromAutomatedBaseline || report.FalsePositiveRate.State != "observed" || report.FalsePositiveRate.Denominator != 3 || report.FalsePositiveRate.Numerator != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
}

func TestRejectsUnreviewedOrDuplicateCorpus(t *testing.T) {
	corpus := Corpus{Schema: CorpusSchema, CorpusID: "x", TargetOrigin: "https://owned.example", CollectedAt: time.Now(), ConsentRecordHash: strings.Repeat("a", 64), Sessions: []Session{{PseudonymousID: "same", Stratum: "desktop", DetectorOutcome: "human", EvidenceSHA256: strings.Repeat("b", 64), RequestCount: 1}}}
	if err := Validate(corpus); err == nil {
		t.Fatal("corpus without named human consent reviewer accepted")
	}
}
