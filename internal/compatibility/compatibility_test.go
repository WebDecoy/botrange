package compatibility

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/model"
)

func TestCurrentWindowIsExplicitAndFailClosed(t *testing.T) {
	doc := Current()
	if doc.Schema != Schema || len(doc.Contracts) == 0 || len(doc.Limitations) == 0 {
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

func TestMatrixRoundTripAndExactVersions(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range Current().Contracts {
		if seen[c.Name] || c.Name == "" {
			t.Fatalf("empty or duplicate contract %q", c.Name)
		}
		seen[c.Name] = true
		for mode, versions := range map[string][]string{"read": c.Readable, "write": c.Writable} {
			for _, v := range versions {
				if err := Check(c.Name, v, mode); err != nil {
					t.Errorf("%s %s %s: %v", mode, c.Name, v, err)
				}
				err := Check(c.Name, v+".future", mode)
				if err == nil || !strings.Contains(err.Error(), v) {
					t.Errorf("%s %s: expected rejection naming supported version %s, got %v", mode, c.Name, v, err)
				}
			}
		}
	}
	for _, name := range []string{
		"coverage-policy", "coverage-observations", "coverage-report", "coverage-snapshot",
		"coverage-history", "coverage-interruptions", "coverage-review",
		"visit-comparison", "visit-audit", "visitor-replay",
	} {
		for _, mode := range []string{"read", "write"} {
			if err := Check(name, name+".v1", mode); err != nil {
				t.Errorf("%s %s: %v", mode, name, err)
			}
		}
	}
	for _, mode := range []string{"read", "write"} {
		if err := Check("scoring", model.ScoringVersion, mode); err != nil {
			t.Fatal(err)
		}
		if err := Check("coverage-history", "coverage-snapshot.v1", mode); err == nil {
			t.Fatal("snapshot and summary were treated as interchangeable")
		}
	}
}

func TestSavedVisitSchemaVersions(t *testing.T) {
	for _, name := range []string{"visit-comparison", "visit-audit", "visitor-replay"} {
		raw, err := os.ReadFile("../../schemas/" + name + ".v1.schema.json")
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Properties struct{ Schema struct{ Const string } }
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"read", "write"} {
			if err := Check(name, doc.Properties.Schema.Const, mode); err != nil {
				t.Errorf("%s %s: %v", name, mode, err)
			}
		}
	}
}
