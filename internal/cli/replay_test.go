package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	manifestio "github.com/webdecoy/botrange/internal/manifest"
	"github.com/webdecoy/botrange/internal/model"
)

func TestLoadReplayFindingRequiresManifestHashAndScoredFinding(t *testing.T) {
	runDir := filepath.Join(t.TempDir(), "runs", "20261210T000000Z-123456789abc")
	cell := model.Cell{
		ID: "1234567890abcdef12345678", Kind: "attack", ScenarioID: "oat-018-footprinting", ScenarioVersion: 1,
		OAT: []string{"OAT-018"}, Runtime: "R0", Controller: "script", Identity: "undeclared",
		Condition: model.Condition{ID: "local", Concurrency: 1, NetworkClass: "local", Fingerprint: "stable"},
		Posture:   "observe", LabelMode: "blind", ExpectedTrafficClass: "automation", Seed: 1,
		Budget: model.Budget{Requests: 1, Bytes: 1024, Concurrency: 1, RatePerSec: 1, TimeoutSec: 1}, PlanState: "planned",
	}
	evidenceDir := filepath.Join(runDir, "cells", cell.ID, "evidence")
	if err := os.MkdirAll(evidenceDir, 0o750); err != nil {
		t.Fatal(err)
	}
	bundle, err := json.Marshal(struct {
		Schema string     `json:"schema"`
		Cell   model.Cell `json:"cell"`
	}{model.FindingSchema, cell})
	if err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(evidenceDir, "shareable.json")
	if err := os.WriteFile(bundlePath, bundle, 0o640); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(bundle)
	manifest := model.Manifest{
		Schema: model.ManifestSchema, RunID: "20261210T000000Z-123456789abc", PlanID: strings.Repeat("a", 64),
		BotRangeVersion: "test", ScoringVersion: model.ScoringVersion, CreatedAt: time.Now().UTC(), ConfigHash: strings.Repeat("b", 64),
		Cells: []model.Cell{cell}, EvidenceHashes: []model.NamedHash{{Name: cell.ID + "/finding-shareable", SHA256: hex.EncodeToString(sum[:])}},
	}
	if err := manifestio.Write(filepath.Join(runDir, "manifest.json"), manifest); err != nil {
		t.Fatal(err)
	}
	reportData, err := json.Marshal(struct {
		Schema   string `json:"schema"`
		Findings []struct {
			CellID string `json:"cell_id"`
		} `json:"findings"`
	}{Schema: model.ReportSchema, Findings: []struct {
		CellID string `json:"cell_id"`
	}{{CellID: cell.ID}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "report.json"), reportData, 0o640); err != nil {
		t.Fatal(err)
	}
	loaded, source, gotRunDir, err := loadReplayFinding(bundlePath, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ID != cell.ID || source.RunID != manifest.RunID || gotRunDir != runDir {
		t.Fatalf("unexpected replay source: cell=%s run=%s dir=%s", loaded.ID, source.RunID, gotRunDir)
	}
	if err := os.WriteFile(bundlePath, append(bundle, '\n'), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := loadReplayFinding(bundlePath, model.Config{}); err == nil || !strings.Contains(err.Error(), "hash is absent or mismatched") {
		t.Fatalf("tampered bundle accepted: %v", err)
	}
}

func TestLoadReplayFindingRejectsNonFindingCell(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, []byte(`{"schema":"report.v1","findings":[]}`), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := verifyScoredFinding(path, "cell"); err == nil || !strings.Contains(err.Error(), "is not a finding") {
		t.Fatalf("non-finding cell accepted: %v", err)
	}
}
