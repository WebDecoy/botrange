package leaderboard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/scoring"
	"github.com/webdecoy/botrange/internal/signing"
)

const (
	SubmissionSchema   = "leaderboard-submission.v1"
	VerificationSchema = "leaderboard-verification.v1"
)

type Hash struct {
	SHA256 string `json:"sha256"`
}

type ManifestAttestation struct {
	SHA256    string `json:"sha256"`
	JWSSHA256 string `json:"jws_sha256"`
	KeyID     string `json:"key_id"`
}

type HumanGates struct {
	CounselReview           string `json:"counsel_review"`
	PublicationPolicy       string `json:"publication_policy"`
	IndependentReproduction string `json:"independent_reproduction"`
}

type Environment struct {
	TargetMode      model.TargetMode `json:"target_mode"`
	TargetBuild     string           `json:"target_build"`
	Detector        string           `json:"detector"`
	DetectorVersion string           `json:"detector_version"`
	ConfigDigest    string           `json:"config_digest"`
	OS              string           `json:"os"`
	Architecture    string           `json:"architecture"`
	WorkerDigest    string           `json:"worker_digest"`
	BrowserVersion  string           `json:"browser_version,omitempty"`
	Postures        []string         `json:"postures"`
}

type OATAggregate struct {
	OAT                string           `json:"oat"`
	Coverage           scoring.Coverage `json:"coverage"`
	ClassificationRate scoring.Metric   `json:"classification_rate"`
	MitigationRate     scoring.Metric   `json:"mitigation_rate"`
}

type Submission struct {
	Schema                 string                  `json:"schema"`
	CreatedAt              time.Time               `json:"created_at"`
	RunID                  string                  `json:"run_id"`
	PlanID                 string                  `json:"plan_id"`
	ScoringVersion         string                  `json:"scoring_version"`
	RunFinishedAt          *time.Time              `json:"run_finished_at,omitempty"`
	Manifest               ManifestAttestation     `json:"manifest"`
	Report                 Hash                    `json:"report"`
	EvidenceHashesVerified int                     `json:"evidence_hashes_verified"`
	Environment            Environment             `json:"environment"`
	Coverage               scoring.Coverage        `json:"coverage"`
	OATMetrics             []OATAggregate          `json:"oat_metrics"`
	LegitimateBaseline     scoring.BaselineMetrics `json:"legitimate_baseline"`
	OWASPRegistrySHA256    string                  `json:"owasp_registry_sha256"`
	DisclosureState        string                  `json:"disclosure_state"`
	HumanGates             HumanGates              `json:"human_gates"`
	PublicationReady       bool                    `json:"publication_ready"`
	Limitations            []string                `json:"limitations"`
}

type Verification struct {
	Schema                 string     `json:"schema"`
	TechnicalValid         bool       `json:"technical_valid"`
	PublicationReady       bool       `json:"publication_ready"`
	RunID                  string     `json:"run_id"`
	KeyID                  string     `json:"key_id"`
	EvidenceHashesVerified int        `json:"evidence_hashes_verified"`
	HumanGates             HumanGates `json:"human_gates"`
	Limitation             string     `json:"limitation"`
}

var (
	hashPattern   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	cellIDPattern = regexp.MustCompile(`^[a-f0-9]{24}$`)
)

func Prepare(manifestPath, reportPath, jwsPath, publicKeyPath, outputPath string, now time.Time) (Submission, error) {
	value, err := build(manifestPath, reportPath, jwsPath, publicKeyPath, now)
	if err != nil {
		return Submission{}, err
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return Submission{}, err
	}
	if err := writeExclusive(outputPath, append(data, '\n')); err != nil {
		return Submission{}, err
	}
	return value, nil
}

func Verify(submissionPath, manifestPath, reportPath, jwsPath, publicKeyPath string) (Verification, error) {
	data, err := readBounded(submissionPath, 1<<20)
	if err != nil {
		return Verification{}, err
	}
	var submission Submission
	if err := decodeExact(data, &submission); err != nil {
		return Verification{}, fmt.Errorf("submission: %w", err)
	}
	if err := validateSubmission(submission); err != nil {
		return Verification{}, err
	}
	expected, err := build(manifestPath, reportPath, jwsPath, publicKeyPath, submission.CreatedAt)
	if err != nil {
		return Verification{}, err
	}
	if !reflect.DeepEqual(submission, expected) {
		return Verification{}, errors.New("submission does not exactly match the verified source artifacts")
	}
	return Verification{
		Schema:                 VerificationSchema,
		TechnicalValid:         true,
		PublicationReady:       false,
		RunID:                  submission.RunID,
		KeyID:                  submission.Manifest.KeyID,
		EvidenceHashesVerified: submission.EvidenceHashesVerified,
		HumanGates:             submission.HumanGates,
		Limitation:             "Technical verification authenticates source artifacts only. It does not authenticate human approvals and never grants publication readiness.",
	}, nil
}

func build(manifestPath, reportPath, jwsPath, publicKeyPath string, now time.Time) (Submission, error) {
	manifestData, err := readBounded(manifestPath, 64<<20)
	if err != nil {
		return Submission{}, err
	}
	var manifest model.Manifest
	if err := decodeExact(manifestData, &manifest); err != nil {
		return Submission{}, fmt.Errorf("manifest: %w", err)
	}
	if manifest.Schema != model.ManifestSchema || manifest.RunID == "" || !hashPattern.MatchString(manifest.PlanID) {
		return Submission{}, errors.New("manifest identity is invalid")
	}
	reportData, err := readBounded(reportPath, 64<<20)
	if err != nil {
		return Submission{}, err
	}
	var report scoring.Report
	if err := decodeExact(reportData, &report); err != nil {
		return Submission{}, fmt.Errorf("report: %w", err)
	}
	if report.Schema != model.ReportSchema || report.RunID != manifest.RunID || report.PlanID != manifest.PlanID || report.ScoringVersion != manifest.ScoringVersion || report.Coverage.Planned != len(manifest.Cells) {
		return Submission{}, errors.New("report identity or planned denominator differs from manifest")
	}
	keyID, err := signing.VerifyFile(manifestPath, jwsPath, publicKeyPath)
	if err != nil {
		return Submission{}, fmt.Errorf("manifest signature: %w", err)
	}
	evidenceCount, err := verifyEvidence(filepath.Dir(manifestPath), manifest.EvidenceHashes)
	if err != nil {
		return Submission{}, err
	}
	jwsData, err := readBounded(jwsPath, 64<<20)
	if err != nil {
		return Submission{}, err
	}
	postureSet := map[string]bool{}
	for _, cell := range manifest.Cells {
		if cell.Posture != "" {
			postureSet[cell.Posture] = true
		}
	}
	postures := make([]string, 0, len(postureSet))
	for posture := range postureSet {
		postures = append(postures, posture)
	}
	sort.Strings(postures)
	oat := make([]OATAggregate, 0, len(report.OAT))
	for _, metric := range report.OAT {
		oat = append(oat, OATAggregate{OAT: metric.OAT, Coverage: metric.Coverage, ClassificationRate: metric.ClassificationRate, MitigationRate: metric.MitigationRate})
	}
	return Submission{
		Schema: SubmissionSchema, CreatedAt: now.UTC(), RunID: manifest.RunID, PlanID: manifest.PlanID, ScoringVersion: manifest.ScoringVersion, RunFinishedAt: manifest.FinishedAt,
		Manifest: ManifestAttestation{SHA256: digest(manifestData), JWSSHA256: digest(jwsData), KeyID: keyID}, Report: Hash{SHA256: digest(reportData)},
		EvidenceHashesVerified: evidenceCount,
		Environment:            Environment{TargetMode: manifest.Target.Mode, TargetBuild: manifest.Target.Build, Detector: manifest.Detector.Adapter, DetectorVersion: manifest.Detector.Version, ConfigDigest: manifest.Detector.ConfigDigest, OS: manifest.Environment.OS, Architecture: manifest.Environment.Architecture, WorkerDigest: manifest.Environment.WorkerDigest, BrowserVersion: manifest.Environment.BrowserVersion, Postures: postures},
		Coverage:               report.Coverage, OATMetrics: oat, LegitimateBaseline: report.LegitimateBaseline, OWASPRegistrySHA256: report.OWASPRegistry.SHA256,
		DisclosureState:  "aggregate-only",
		HumanGates:       HumanGates{CounselReview: "pending", PublicationPolicy: "pending", IndependentReproduction: "pending"},
		PublicationReady: false,
		Limitations:      []string{"The aggregate submission omits finding details and reproduction recipes.", "Technical verification does not approve comparative publication.", "Counsel, publication-policy and independent-reproduction gates remain pending and must not be inferred from this artifact."},
	}, nil
}

func verifyEvidence(runDir string, values []model.NamedHash) (int, error) {
	seen := map[string]bool{}
	files := map[string]string{"finding-shareable": "shareable.json", "finding-private": "private.enc.json", "session-har-shareable": "session.har.json", "browser-screenshot-shareable": "screenshot.png"}
	for _, value := range values {
		if seen[value.Name] || !hashPattern.MatchString(value.SHA256) {
			return 0, errors.New("duplicate evidence name or invalid evidence hash")
		}
		seen[value.Name] = true
		parts := strings.Split(value.Name, "/")
		if len(parts) != 2 || !cellIDPattern.MatchString(parts[0]) {
			return 0, fmt.Errorf("invalid evidence name %q", value.Name)
		}
		fileName := files[parts[1]]
		if fileName == "" {
			return 0, fmt.Errorf("unsupported evidence kind %q", parts[1])
		}
		data, err := readBounded(filepath.Join(runDir, "cells", parts[0], "evidence", fileName), 64<<20)
		if err != nil {
			return 0, err
		}
		if digest(data) != value.SHA256 {
			return 0, fmt.Errorf("evidence hash mismatch for %s", value.Name)
		}
	}
	return len(values), nil
}

func validateSubmission(value Submission) error {
	pending := value.HumanGates.CounselReview == "pending" && value.HumanGates.PublicationPolicy == "pending" && value.HumanGates.IndependentReproduction == "pending"
	if value.Schema != SubmissionSchema || value.CreatedAt.IsZero() || value.RunID == "" || !hashPattern.MatchString(value.PlanID) || !hashPattern.MatchString(value.Manifest.SHA256) || !hashPattern.MatchString(value.Manifest.JWSSHA256) || !hashPattern.MatchString(value.Report.SHA256) || !hashPattern.MatchString(value.OWASPRegistrySHA256) || value.Manifest.KeyID == "" || value.DisclosureState != "aggregate-only" || value.PublicationReady || !pending || len(value.Limitations) == 0 {
		return errors.New("invalid leaderboard submission")
	}
	return nil
}

func readBounded(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("artifact exceeds verification limit")
	}
	return data, nil
}

func decodeExact(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

func writeExclusive(path string, data []byte) error {
	if path == "" || filepath.Clean(path) == "." {
		return errors.New("output path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return err
	}
	complete := false
	defer func() {
		_ = file.Close()
		if !complete {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	complete = true
	return nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
