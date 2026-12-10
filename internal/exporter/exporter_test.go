package exporter

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apache/arrow-go/v18/parquet/file"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/scoring"
)

func fixtureReport() scoring.Report {
	return scoring.Report{RunID: "run", GeneratedAt: time.Unix(0, 0).UTC(), Findings: []scoring.Finding{{Fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", CellID: "cell", ScenarioID: "oat-008-credential-stuffing", RouteSelector: "login-form", OAT: []string{"OAT-008"}, Severity: "high", Summary: "detector miss", Verdict: model.Verdict{State: "observed"}, Evidence: []model.EvidenceSummary{{Kind: "finding-shareable", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}}}
}

func TestTraceParquetPreservesPlannedRowsAndMissingState(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "manifest.json")
	resultsPath := filepath.Join(dir, "results.json")
	outputPath := filepath.Join(dir, "trace.parquet")
	first := model.Cell{ID: "cell-a", Kind: "attack", ScenarioID: "scenario", ScenarioVersion: 1, OAT: []string{"OAT-011"}, Runtime: "R0", Controller: "script", Identity: "undeclared", Condition: model.Condition{ID: "local"}, Posture: "observe", LabelMode: "blind", PlanState: "planned"}
	second := first
	second.ID = "cell-b"
	manifest := model.Manifest{Schema: model.ManifestSchema, RunID: "run", PlanID: "plan", ScoringVersion: model.ScoringVersion, Cells: []model.Cell{first, second}}
	results := runResults{Results: []model.CellResult{{Cell: first, Verdict: model.Verdict{State: "observed", Classification: "automation", Provenance: model.Provenance{Observer: model.PlaneDetector, Implementation: "fixture"}}, Requests: 2, Bytes: 42, StateReset: "clean"}}, Errors: []string{}, EnvironmentFacts: map[string]string{}}
	for path, value := range map[string]any{manifestPath: manifest, resultsPath: results} {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := WriteTraceParquet(manifestPath, resultsPath, outputPath)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := file.OpenParquetFile(outputPath, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if rows != 2 || reader.NumRows() != 2 || reader.MetaData().Schema.NumColumns() != len(traceSchema.Fields()) {
		t.Fatalf("unexpected Parquet shape: rows=%d metadata_rows=%d columns=%d", rows, reader.NumRows(), reader.MetaData().Schema.NumColumns())
	}
	if _, err := WriteTraceParquet(manifestPath, resultsPath, outputPath); err == nil {
		t.Fatal("existing Parquet output was overwritten")
	}
}

func TestSARIFCarriesStableFingerprintAndRemediation(t *testing.T) {
	value := BuildSARIF(fixtureReport(), "0.5.0")
	if value.Version != "2.1.0" || len(value.Runs) != 1 || len(value.Runs[0].Results) != 1 {
		t.Fatalf("unexpected SARIF: %+v", value)
	}
	result := value.Runs[0].Results[0]
	if result.PartialFingerprints["botrange/v1"] == "" || result.Properties.Remediation == "" || len(result.Properties.Evidence) != 1 {
		t.Fatalf("SARIF lost finding context: %+v", result)
	}
}

func TestZAPCarriesHonestAlertContext(t *testing.T) {
	value := BuildZAP(fixtureReport())
	alert := value.Site[0].Alerts[0]
	if alert.RiskCode != "3" || alert.Instances[0].URI != "botrange://route-selector/login-form" || alert.CWEID != "0" {
		t.Fatalf("unexpected ZAP alert: %+v", alert)
	}
}
