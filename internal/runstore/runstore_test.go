package runstore

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/ocirun"
	"github.com/webdecoy/botrange/internal/schemaio"
	"github.com/webdecoy/botrange/internal/scoring"
)

func TestEventStreamAndSQLiteIndex(t *testing.T) {
	root := t.TempDir()
	runID := "20261210T210000Z-abcdef123456"
	runDir := filepath.Join(root, runID)
	if err := os.Mkdir(runDir, 0o750); err != nil {
		t.Fatal(err)
	}
	finished := time.Date(2026, 12, 10, 21, 1, 0, 0, time.UTC)
	manifest := model.Manifest{Schema: model.ManifestSchema, RunID: runID, PlanID: strings.Repeat("a", 64), ScoringVersion: model.ScoringVersion, CreatedAt: finished.Add(-time.Minute), FinishedAt: &finished, Target: model.TargetState{Mode: model.TargetLocal, Build: "reference.test"}, Detector: model.DetectorEnv{Adapter: "fixture", Version: "1"}}
	result := model.CellResult{Cell: model.Cell{ID: "0123456789abcdef01234567"}, Verdict: model.Verdict{State: "observed", Provenance: model.Provenance{Observer: model.PlaneTarget, Implementation: "local-fixture"}}, Requests: 2, Bytes: 42, Mutations: 0, FinishedAt: finished, StateReset: "clean"}
	output := ocirun.RunOutput{Results: []model.CellResult{result}, Errors: []string{"private-secret at http://127.0.0.1/route"}}
	eventPath := filepath.Join(runDir, "events.jsonl")
	eventHash, err := WriteEvents(eventPath, manifest, output)
	if err != nil {
		t.Fatal(err)
	}
	if len(eventHash) != 64 {
		t.Fatalf("event hash=%q", eventHash)
	}
	eventData, err := os.ReadFile(eventPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"private-secret", "http://", "/route"} {
		if strings.Contains(string(eventData), forbidden) {
			t.Fatalf("event stream leaked %q", forbidden)
		}
	}
	scanner := bufio.NewScanner(strings.NewReader(string(eventData)))
	events := 0
	for scanner.Scan() {
		var event Event
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		if event.Schema != EventSchema || event.RunID != runID || event.Limitation == "" {
			t.Fatalf("invalid event: %+v", event)
		}
		document := filepath.Join(t.TempDir(), "event.json")
		if err := os.WriteFile(document, scanner.Bytes(), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "run-event.v1.schema.json"), document); err != nil {
			t.Fatal(err)
		}
		events++
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if events != 2 {
		t.Fatalf("events=%d", events)
	}
	manifest.Environment.AdditionalFacts = map[string]string{"run_event_schema": EventSchema, "run_event_sha256": eventHash}
	manifestPath := filepath.Join(runDir, "manifest.json")
	reportPath := filepath.Join(runDir, "report.json")
	writeTestJSON(t, manifestPath, manifest)
	report := scoring.Report{Schema: model.ReportSchema, RunID: runID, PlanID: manifest.PlanID, ScoringVersion: manifest.ScoringVersion, Coverage: scoring.Coverage{Planned: 1, Executed: 1, Observed: 1}}
	writeTestJSON(t, reportPath, report)
	entry, err := Record(root, manifest, report, len(output.Errors), manifestPath, reportPath, eventPath)
	if err != nil {
		t.Fatal(err)
	}
	if entry.Status != "completed_with_errors" || entry.EventLogSHA256 != eventHash {
		t.Fatalf("entry=%+v", entry)
	}
	index, err := List(root, 10)
	if err != nil {
		t.Fatal(err)
	}
	if index.Schema != IndexSchema || len(index.Runs) != 1 || index.Runs[0].RunID != runID {
		t.Fatalf("index=%+v", index)
	}
	indexDocument := filepath.Join(t.TempDir(), "index.json")
	writeTestJSON(t, indexDocument, index)
	if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "run-index.v1.schema.json"), indexDocument); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(root, IndexName))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("index mode=%o", info.Mode().Perm())
	}
	if err := os.RemoveAll(runDir); err != nil {
		t.Fatal(err)
	}
	removed, err := Reconcile(root)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("reconciled=%d", removed)
	}
	index, err = List(root, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(index.Runs) != 0 {
		t.Fatalf("stale index entries: %+v", index.Runs)
	}
}

func writeTestJSON(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o640); err != nil {
		t.Fatal(err)
	}
}
