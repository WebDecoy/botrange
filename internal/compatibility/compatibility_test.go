package compatibility

import "testing"

func TestCurrentWindowIsExplicitAndFailClosed(t *testing.T) {
	doc := Current()
	if doc.Schema != Schema || len(doc.Contracts) != 35 || len(doc.Limitations) == 0 {
		t.Fatalf("incomplete compatibility document: %+v", doc)
	}
	if err := Check("manifest", "manifest.v1", "read"); err != nil {
		t.Fatal(err)
	}
	for _, supported := range []struct{ name, version string }{
		{"detector", "detector.v1"},
		{"egress-performance", "egress-performance.v1"},
		{"cleanup-conformance", "cleanup-conformance.v1"},
		{"human-corpus", "human-corpus.v1"},
		{"investigation-profile", "investigation-profile.v1"},
		{"investigation", "investigation.v1"},
		{"investigation-evaluation", "investigation-evaluation.v1"},
		{"leaderboard-submission", "leaderboard-submission.v1"},
		{"leaderboard-verification", "leaderboard-verification.v1"},
		{"model-provider-session", "model-provider-session.v1"},
		{"encrypted-evidence", "encrypted-evidence.v1"},
		{"owasp-mapping-registry", "owasp-mapping-registry.v1"},
		{"ownership-proof", "ownership-proof.v1"},
		{"regression-gate", "regression-gate.v1"},
		{"run-event", "run-event.v1"},
		{"run-index", "run-index.v1"},
		{"sarif-export", "sarif-2.1.0"},
		{"trace-parquet", "botrange.trace.parquet.v1"},
		{"zap-export", "zap-alerts.v1"},
	} {
		if err := Check(supported.name, supported.version, "write"); err != nil {
			t.Fatalf("published contract missing from matrix: %+v: %v", supported, err)
		}
	}
	for _, item := range []struct{ name, version, mode string }{
		{"manifest", "manifest.v2", "read"},
		{"scoring", "0.1.0-alpha.1", "write"},
		{"scoring", "0.1.0-alpha.2", "read"},
		{"unknown", "v1", "read"},
		{"report", "report.v1", "convert"},
	} {
		if err := Check(item.name, item.version, item.mode); err == nil {
			t.Fatalf("unsupported contract accepted: %+v", item)
		}
	}
}
