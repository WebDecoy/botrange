package leaderboard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/scoring"
	"github.com/webdecoy/botrange/internal/signing"
)

func TestPrepareAndVerifyAggregateSubmission(t *testing.T) {
	paths := writeSourceArtifacts(t)
	created := time.Date(2026, 12, 10, 20, 30, 0, 0, time.UTC)
	submission, err := Prepare(paths.manifest, paths.report, paths.jws, paths.publicKey, paths.submission, created)
	if err != nil {
		t.Fatal(err)
	}
	if submission.PublicationReady || submission.HumanGates.CounselReview != "pending" || submission.EvidenceHashesVerified != 1 {
		t.Fatalf("unsafe or incomplete submission: %+v", submission)
	}
	data, err := os.ReadFile(paths.submission)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"base_url", "/synthetic-route", "private-secret"} {
		if strings.Contains(string(data), forbidden) {
			t.Fatalf("submission leaked %q", forbidden)
		}
	}
	verification, err := Verify(paths.submission, paths.manifest, paths.report, paths.jws, paths.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !verification.TechnicalValid || verification.PublicationReady || verification.Schema != VerificationSchema {
		t.Fatalf("unexpected verification: %+v", verification)
	}
	if _, err := Prepare(paths.manifest, paths.report, paths.jws, paths.publicKey, paths.submission, created); err == nil {
		t.Fatal("prepare overwrote an existing submission")
	}
}

func TestVerifyRejectsTamperingAndClaimedApproval(t *testing.T) {
	paths := writeSourceArtifacts(t)
	if _, err := Prepare(paths.manifest, paths.report, paths.jws, paths.publicKey, paths.submission, time.Now()); err != nil {
		t.Fatal(err)
	}
	evidencePath := filepath.Join(filepath.Dir(paths.manifest), "cells", testCellID, "evidence", "shareable.json")
	if err := os.WriteFile(evidencePath, []byte("tampered\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(paths.submission, paths.manifest, paths.report, paths.jws, paths.publicKey); err == nil || !strings.Contains(err.Error(), "evidence hash mismatch") {
		t.Fatalf("evidence tampering was not rejected: %v", err)
	}
	paths = writeSourceArtifacts(t)
	if _, err := Prepare(paths.manifest, paths.report, paths.jws, paths.publicKey, paths.submission, time.Now()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(paths.submission)
	if err != nil {
		t.Fatal(err)
	}
	var submission Submission
	if err := json.Unmarshal(data, &submission); err != nil {
		t.Fatal(err)
	}
	submission.HumanGates.CounselReview = "approved"
	writeJSON(t, paths.submission, submission)
	if _, err := Verify(paths.submission, paths.manifest, paths.report, paths.jws, paths.publicKey); err == nil {
		t.Fatal("an unauthenticated human approval was accepted")
	}
}

const testCellID = "0123456789abcdef01234567"

type sourcePaths struct {
	manifest, report, jws, publicKey, submission string
}

func writeSourceArtifacts(t *testing.T) sourcePaths {
	t.Helper()
	root := t.TempDir()
	evidenceDir := filepath.Join(root, "cells", testCellID, "evidence")
	if err := os.MkdirAll(evidenceDir, 0o750); err != nil {
		t.Fatal(err)
	}
	evidence := []byte("{\"schema\":\"finding.v1\",\"note\":\"private-secret\"}\n")
	evidencePath := filepath.Join(evidenceDir, "shareable.json")
	if err := os.WriteFile(evidencePath, evidence, 0o640); err != nil {
		t.Fatal(err)
	}
	finished := time.Date(2026, 12, 10, 20, 0, 0, 0, time.UTC)
	manifest := model.Manifest{
		Schema: model.ManifestSchema, RunID: "local-test-run", PlanID: strings.Repeat("a", 64), BotRangeVersion: "test", ScoringVersion: model.ScoringVersion, CreatedAt: finished.Add(-time.Minute), FinishedAt: &finished,
		Environment:    model.Environment{OS: "darwin", Architecture: "arm64", WorkerDigest: "sha256:" + strings.Repeat("b", 64), BrowserVersion: "Chromium test", CorpusHashes: []model.NamedHash{}},
		Target:         model.TargetState{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:8787", Build: "reference.test"},
		Detector:       model.DetectorEnv{Adapter: "reference-response", Version: "test", ConfigDigest: strings.Repeat("c", 64)},
		Cells:          []model.Cell{{ID: testCellID, Kind: "attack", ScenarioID: "local-test", ScenarioVersion: 1, RouteSelector: "/synthetic-route", OAT: []string{"OAT-011"}, Runtime: "R0", Controller: "script", Identity: "none", Posture: "observe", PlanState: "planned"}},
		EvidenceHashes: []model.NamedHash{{Name: testCellID + "/finding-shareable", SHA256: digest(evidence)}}, ScenarioHashes: []model.NamedHash{},
	}
	report := scoring.Report{
		Schema: model.ReportSchema, RunID: manifest.RunID, PlanID: manifest.PlanID, GeneratedAt: finished, ScoringVersion: manifest.ScoringVersion,
		Coverage:           scoring.Coverage{Planned: 1, Executed: 1, Observed: 1},
		OAT:                []scoring.OATMetrics{{OAT: "OAT-011", Coverage: scoring.Coverage{Planned: 1, Executed: 1, Observed: 1}, ClassificationRate: scoring.Metric{State: "unavailable", Numerator: 1, Denominator: 1, MinimumSamples: 3, Reason: "minimum sample count not met"}, MitigationRate: scoring.Metric{State: "unavailable", Numerator: 0, Denominator: 1, MinimumSamples: 3, Reason: "minimum sample count not met"}}},
		LegitimateBaseline: scoring.BaselineMetrics{Corpus: "automated", Limitation: "not human traffic", FalsePositiveRate: scoring.Metric{State: "unavailable", MinimumSamples: 3, Reason: "no samples"}, ByStratum: map[string]scoring.Metric{}},
		OWASPRegistry:      scoring.OWASPRegistryMetadata{SHA256: strings.Repeat("d", 64)}, Findings: []scoring.Finding{}, Limitations: []string{"test fixture"},
	}
	paths := sourcePaths{manifest: filepath.Join(root, "manifest.json"), report: filepath.Join(root, "report.json"), jws: filepath.Join(root, "manifest.jws"), publicKey: filepath.Join(root, "public.pem"), submission: filepath.Join(root, "submission.json")}
	writeJSON(t, paths.manifest, manifest)
	writeJSON(t, paths.report, report)
	privateKey := filepath.Join(root, "private.pem")
	if _, err := signing.GenerateFiles(privateKey, paths.publicKey); err != nil {
		t.Fatal(err)
	}
	if _, err := signing.SignFile(paths.manifest, privateKey, paths.jws); err != nil {
		t.Fatal(err)
	}
	return paths
}

func writeJSON(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o640); err != nil {
		t.Fatal(err)
	}
}
