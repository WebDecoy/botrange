package runstore

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/ocirun"
	"github.com/webdecoy/botrange/internal/scoring"
	_ "modernc.org/sqlite"
)

const (
	EventSchema = "run-event.v1"
	IndexSchema = "run-index.v1"
	IndexName   = "index.sqlite"
)

var runIDPattern = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[a-f0-9]{12}$`)

type Event struct {
	Schema         string    `json:"schema"`
	Type           string    `json:"type"`
	RunID          string    `json:"run_id"`
	At             time.Time `json:"at"`
	CellID         string    `json:"cell_id,omitempty"`
	VerdictState   string    `json:"verdict_state,omitempty"`
	Observer       string    `json:"observer,omitempty"`
	Implementation string    `json:"implementation,omitempty"`
	Requests       int       `json:"requests"`
	Bytes          int64     `json:"bytes"`
	Mutations      int       `json:"mutations"`
	StateReset     string    `json:"state_reset,omitempty"`
	ErrorCount     int       `json:"error_count"`
	Limitation     string    `json:"limitation"`
}

type Entry struct {
	RunID           string           `json:"run_id"`
	PlanID          string           `json:"plan_id"`
	CreatedAt       time.Time        `json:"created_at"`
	FinishedAt      time.Time        `json:"finished_at"`
	Status          string           `json:"status"`
	ScoringVersion  string           `json:"scoring_version"`
	TargetMode      model.TargetMode `json:"target_mode"`
	TargetBuild     string           `json:"target_build"`
	Detector        string           `json:"detector"`
	DetectorVersion string           `json:"detector_version"`
	Coverage        scoring.Coverage `json:"coverage"`
	ErrorCount      int              `json:"error_count"`
	ManifestSHA256  string           `json:"manifest_sha256"`
	ReportSHA256    string           `json:"report_sha256"`
	EventLogSHA256  string           `json:"event_log_sha256"`
	ManifestPath    string           `json:"manifest_path"`
	ReportPath      string           `json:"report_path"`
	EventLogPath    string           `json:"event_log_path"`
}

type Index struct {
	Schema string  `json:"schema"`
	Runs   []Entry `json:"runs"`
}

func WriteEvents(path string, manifest model.Manifest, output ocirun.RunOutput) (string, error) {
	if manifest.FinishedAt == nil {
		return "", errors.New("event log requires a finished manifest")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return "", err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return "", err
	}
	complete := false
	defer func() {
		_ = file.Close()
		if !complete {
			_ = os.Remove(path)
		}
	}()
	hash := sha256.New()
	writer := bufio.NewWriter(io.MultiWriter(file, hash))
	encode := func(value Event) error {
		data, err := json.Marshal(value)
		if err != nil {
			return err
		}
		if len(data) > 16<<10 {
			return errors.New("run event exceeds 16 KiB")
		}
		_, err = writer.Write(append(data, '\n'))
		return err
	}
	for _, result := range output.Results {
		at := result.FinishedAt
		if at.IsZero() {
			at = *manifest.FinishedAt
		}
		if err := encode(Event{Schema: EventSchema, Type: "cell-result", RunID: manifest.RunID, At: at.UTC(), CellID: result.Cell.ID, VerdictState: result.Verdict.State, Observer: string(result.Verdict.Provenance.Observer), Implementation: result.Verdict.Provenance.Implementation, Requests: result.Requests, Bytes: result.Bytes, Mutations: result.Mutations, StateReset: result.StateReset, Limitation: "The event index excludes URLs, headers, bodies, signals, secrets and evidence content."}); err != nil {
			return "", err
		}
	}
	if err := encode(Event{Schema: EventSchema, Type: "run-summary", RunID: manifest.RunID, At: manifest.FinishedAt.UTC(), ErrorCount: len(output.Errors), Limitation: "Error details remain in the local results artifact and are not duplicated into the index stream."}); err != nil {
		return "", err
	}
	if err := writer.Flush(); err != nil {
		return "", err
	}
	if err := file.Close(); err != nil {
		return "", err
	}
	complete = true
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func Record(root string, manifest model.Manifest, report scoring.Report, errorCount int, manifestPath, reportPath, eventPath string) (Entry, error) {
	if manifest.FinishedAt == nil || manifest.RunID == "" || !runIDPattern.MatchString(manifest.RunID) {
		return Entry{}, errors.New("run index requires a valid finished run")
	}
	if report.RunID != manifest.RunID || report.PlanID != manifest.PlanID || report.ScoringVersion != manifest.ScoringVersion {
		return Entry{}, errors.New("report identity differs from manifest")
	}
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		return Entry{}, err
	}
	paths := []string{manifestPath, reportPath, eventPath}
	expectedNames := []string{"manifest.json", "report.json", "events.jsonl"}
	hashes := make([]string, len(paths))
	for index, path := range paths {
		absolutePath, err := filepath.Abs(path)
		if err != nil {
			return Entry{}, err
		}
		if absolutePath != filepath.Join(absoluteRoot, manifest.RunID, expectedNames[index]) {
			return Entry{}, fmt.Errorf("run artifact path is outside its indexed run directory: %s", path)
		}
		value, err := hashRegular(path, 64<<20)
		if err != nil {
			return Entry{}, err
		}
		hashes[index] = value
	}
	if manifest.Environment.AdditionalFacts["run_event_schema"] != EventSchema || manifest.Environment.AdditionalFacts["run_event_sha256"] != hashes[2] {
		return Entry{}, errors.New("manifest does not bind the run event stream")
	}
	status := "completed"
	if errorCount > 0 || report.Coverage.AdapterError > 0 || report.Coverage.TargetError > 0 || report.Coverage.InvalidRun > 0 || report.Coverage.Missing > 0 {
		status = "completed_with_errors"
	}
	entry := Entry{
		RunID: manifest.RunID, PlanID: manifest.PlanID, CreatedAt: manifest.CreatedAt.UTC(), FinishedAt: manifest.FinishedAt.UTC(), Status: status, ScoringVersion: manifest.ScoringVersion,
		TargetMode: manifest.Target.Mode, TargetBuild: manifest.Target.Build, Detector: manifest.Detector.Adapter, DetectorVersion: manifest.Detector.Version, Coverage: report.Coverage, ErrorCount: errorCount,
		ManifestSHA256: hashes[0], ReportSHA256: hashes[1], EventLogSHA256: hashes[2],
		ManifestPath: filepath.Join(manifest.RunID, filepath.Base(manifestPath)), ReportPath: filepath.Join(manifest.RunID, filepath.Base(reportPath)), EventLogPath: filepath.Join(manifest.RunID, filepath.Base(eventPath)),
	}
	db, err := open(root)
	if err != nil {
		return Entry{}, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return Entry{}, err
	}
	defer tx.Rollback()
	coverage, err := json.Marshal(entry.Coverage)
	if err != nil {
		return Entry{}, err
	}
	_, err = tx.Exec(`INSERT INTO runs(run_id,plan_id,created_at,finished_at,status,scoring_version,target_mode,target_build,detector,detector_version,coverage_json,error_count,manifest_sha256,report_sha256,event_log_sha256,manifest_path,report_path,event_log_path)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(run_id) DO UPDATE SET plan_id=excluded.plan_id,created_at=excluded.created_at,finished_at=excluded.finished_at,status=excluded.status,scoring_version=excluded.scoring_version,target_mode=excluded.target_mode,target_build=excluded.target_build,detector=excluded.detector,detector_version=excluded.detector_version,coverage_json=excluded.coverage_json,error_count=excluded.error_count,manifest_sha256=excluded.manifest_sha256,report_sha256=excluded.report_sha256,event_log_sha256=excluded.event_log_sha256,manifest_path=excluded.manifest_path,report_path=excluded.report_path,event_log_path=excluded.event_log_path`,
		entry.RunID, entry.PlanID, entry.CreatedAt.Format(time.RFC3339Nano), entry.FinishedAt.Format(time.RFC3339Nano), entry.Status, entry.ScoringVersion, entry.TargetMode, entry.TargetBuild, entry.Detector, entry.DetectorVersion, string(coverage), entry.ErrorCount, entry.ManifestSHA256, entry.ReportSHA256, entry.EventLogSHA256, entry.ManifestPath, entry.ReportPath, entry.EventLogPath)
	if err != nil {
		return Entry{}, err
	}
	if err := tx.Commit(); err != nil {
		return Entry{}, err
	}
	return entry, nil
}

func List(root string, limit int) (Index, error) {
	if limit < 1 || limit > 1000 {
		return Index{}, errors.New("run index limit must be between 1 and 1000")
	}
	db, err := open(root)
	if err != nil {
		return Index{}, err
	}
	defer db.Close()
	rows, err := db.Query(`SELECT run_id,plan_id,created_at,finished_at,status,scoring_version,target_mode,target_build,detector,detector_version,coverage_json,error_count,manifest_sha256,report_sha256,event_log_sha256,manifest_path,report_path,event_log_path FROM runs ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return Index{}, err
	}
	defer rows.Close()
	result := Index{Schema: IndexSchema, Runs: []Entry{}}
	for rows.Next() {
		var entry Entry
		var created, finished, targetMode, coverage string
		if err := rows.Scan(&entry.RunID, &entry.PlanID, &created, &finished, &entry.Status, &entry.ScoringVersion, &targetMode, &entry.TargetBuild, &entry.Detector, &entry.DetectorVersion, &coverage, &entry.ErrorCount, &entry.ManifestSHA256, &entry.ReportSHA256, &entry.EventLogSHA256, &entry.ManifestPath, &entry.ReportPath, &entry.EventLogPath); err != nil {
			return Index{}, err
		}
		entry.TargetMode = model.TargetMode(targetMode)
		entry.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
		if err != nil {
			return Index{}, err
		}
		entry.FinishedAt, err = time.Parse(time.RFC3339Nano, finished)
		if err != nil {
			return Index{}, err
		}
		decoder := json.NewDecoder(bytes.NewBufferString(coverage))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&entry.Coverage); err != nil {
			return Index{}, err
		}
		result.Runs = append(result.Runs, entry)
	}
	return result, rows.Err()
}

func Reconcile(root string) (int, error) {
	index, err := List(root, 1000)
	if err != nil {
		return 0, err
	}
	missing := []string{}
	for _, entry := range index.Runs {
		info, statErr := os.Lstat(filepath.Join(root, entry.RunID))
		if errors.Is(statErr, os.ErrNotExist) {
			missing = append(missing, entry.RunID)
			continue
		}
		if statErr != nil {
			return 0, statErr
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return 0, fmt.Errorf("indexed run path is not a regular directory: %s", entry.RunID)
		}
	}
	if len(missing) == 0 {
		return 0, nil
	}
	db, err := open(root)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	for _, runID := range missing {
		if _, err := tx.Exec(`DELETE FROM runs WHERE run_id=?`, runID); err != nil {
			return 0, err
		}
	}
	return len(missing), tx.Commit()
}

func open(root string) (*sql.DB, error) {
	absolute, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if absolute == string(filepath.Separator) || filepath.Dir(absolute) == absolute {
		return nil, errors.New("refusing run index at filesystem root")
	}
	if err := os.MkdirAll(absolute, 0o750); err != nil {
		return nil, err
	}
	path := filepath.Join(absolute, IndexName)
	if info, err := os.Lstat(path); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return nil, errors.New("run index path is not a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	for _, statement := range []string{`PRAGMA journal_mode=DELETE`, `PRAGMA busy_timeout=5000`, `PRAGMA foreign_keys=ON`, `CREATE TABLE IF NOT EXISTS runs(
		run_id TEXT PRIMARY KEY, plan_id TEXT NOT NULL, created_at TEXT NOT NULL, finished_at TEXT NOT NULL, status TEXT NOT NULL, scoring_version TEXT NOT NULL,
		target_mode TEXT NOT NULL, target_build TEXT NOT NULL, detector TEXT NOT NULL, detector_version TEXT NOT NULL, coverage_json TEXT NOT NULL, error_count INTEGER NOT NULL,
		manifest_sha256 TEXT NOT NULL, report_sha256 TEXT NOT NULL, event_log_sha256 TEXT NOT NULL, manifest_path TEXT NOT NULL, report_path TEXT NOT NULL, event_log_path TEXT NOT NULL
	)`} {
		if _, err := db.Exec(statement); err != nil {
			db.Close()
			return nil, err
		}
	}
	if err := os.Chmod(path, 0o640); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func hashRegular(path string, limit int64) (string, error) {
	linkInfo, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if linkInfo.Mode()&os.ModeSymlink != 0 || !linkInfo.Mode().IsRegular() {
		return "", fmt.Errorf("artifact is not a regular file: %s", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(linkInfo, info) {
		return "", fmt.Errorf("artifact is not a regular file: %s", path)
	}
	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(file, limit+1))
	if err != nil {
		return "", err
	}
	if written > limit {
		return "", errors.New("run artifact exceeds index limit")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
