package regression

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"

	manifestio "github.com/webdecoy/botrange/internal/manifest"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/scoring"
)

type Thresholds struct {
	ClassificationDrop float64
	MitigationDrop     float64
	FalsePositiveRise  float64
}

type Change struct {
	Metric                 string  `json:"metric"`
	OAT                    string  `json:"oat,omitempty"`
	Baseline               float64 `json:"baseline"`
	Current                float64 `json:"current"`
	Delta                  float64 `json:"delta"`
	PracticalThreshold     float64 `json:"practical_threshold"`
	StatisticallySupported bool    `json:"statistically_supported"`
	Regression             bool    `json:"regression"`
}

type Gate struct {
	Schema         string   `json:"schema"`
	Comparable     bool     `json:"comparable"`
	Reasons        []string `json:"reasons"`
	BaselineRunID  string   `json:"baseline_run_id"`
	CurrentRunID   string   `json:"current_run_id"`
	BaselineSHA256 string   `json:"baseline_manifest_sha256"`
	Changes        []Change `json:"changes"`
	Failed         bool     `json:"failed"`
}

func Compare(baselineManifestPath, baselineReportPath, currentManifestPath, currentReportPath, pinnedSHA string, thresholds Thresholds) (Gate, error) {
	gate := Gate{Schema: "regression-gate.v1", Reasons: []string{}, Changes: []Change{}}
	if err := validateThresholds(thresholds); err != nil {
		return gate, err
	}
	baselineRaw, err := os.ReadFile(baselineManifestPath)
	if err != nil {
		return gate, err
	}
	sum := sha256.Sum256(baselineRaw)
	gate.BaselineSHA256 = hex.EncodeToString(sum[:])
	if len(pinnedSHA) != 64 || gate.BaselineSHA256 != pinnedSHA {
		return gate, errors.New("baseline manifest SHA-256 does not match the required explicit pin")
	}
	baselineManifest, err := manifestio.Read(baselineManifestPath)
	if err != nil {
		return gate, fmt.Errorf("baseline manifest: %w", err)
	}
	currentManifest, err := manifestio.Read(currentManifestPath)
	if err != nil {
		return gate, fmt.Errorf("current manifest: %w", err)
	}
	baselineReport, err := readReport(baselineReportPath)
	if err != nil {
		return gate, fmt.Errorf("baseline report: %w", err)
	}
	currentReport, err := readReport(currentReportPath)
	if err != nil {
		return gate, fmt.Errorf("current report: %w", err)
	}
	gate.BaselineRunID, gate.CurrentRunID = baselineManifest.RunID, currentManifest.RunID
	gate.Reasons = ComparabilityReasons(baselineManifest, baselineReport, currentManifest, currentReport)
	gate.Comparable = len(gate.Reasons) == 0
	if !gate.Comparable {
		return gate, nil
	}
	baseOAT, currentOAT := oatMap(baselineReport.OAT), oatMap(currentReport.OAT)
	keys := make([]string, 0, len(baseOAT))
	for oat := range baseOAT {
		keys = append(keys, oat)
	}
	sort.Strings(keys)
	for _, oat := range keys {
		base, current := baseOAT[oat], currentOAT[oat]
		gate.Changes = append(gate.Changes,
			detectionDrop("classification_rate", oat, base.ClassificationRate, current.ClassificationRate, thresholds.ClassificationDrop),
			detectionDrop("mitigation_rate", oat, base.MitigationRate, current.MitigationRate, thresholds.MitigationDrop),
		)
	}
	gate.Changes = append(gate.Changes, falsePositiveRise(baselineReport.LegitimateBaseline.FalsePositiveRate, currentReport.LegitimateBaseline.FalsePositiveRate, thresholds.FalsePositiveRise))
	for _, change := range gate.Changes {
		gate.Failed = gate.Failed || change.Regression
	}
	return gate, nil
}

func readReport(path string) (scoring.Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return scoring.Report{}, err
	}
	var value scoring.Report
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return value, err
	}
	if value.Schema != model.ReportSchema {
		return value, errors.New("unsupported report schema")
	}
	return value, nil
}

func ComparabilityReasons(base model.Manifest, baseReport scoring.Report, current model.Manifest, currentReport scoring.Report) []string {
	var reasons []string
	check := func(equal bool, reason string) {
		if !equal {
			reasons = append(reasons, reason)
		}
	}
	check(baseReport.RunID == base.RunID && currentReport.RunID == current.RunID, "report and manifest run IDs do not match")
	check(baseReport.PlanID == base.PlanID && currentReport.PlanID == current.PlanID, "report and manifest plan IDs do not match")
	check(base.ScoringVersion == current.ScoringVersion && baseReport.ScoringVersion == currentReport.ScoringVersion, "scoring versions differ")
	check(reflect.DeepEqual(base.ScenarioHashes, current.ScenarioHashes), "scenario hashes differ")
	check(reflect.DeepEqual(base.Cells, current.Cells), "planned cell dimensions differ")
	check(base.Target.Mode == current.Target.Mode && base.Target.BaseURL == current.Target.BaseURL && base.Target.Build == current.Target.Build, "target identity or build differs")
	check(base.Detector.Adapter == current.Detector.Adapter && base.Detector.Version == current.Detector.Version && base.Detector.ConfigDigest == current.Detector.ConfigDigest, "detector policy or version differs")
	check(base.Environment.WorkerDigest == current.Environment.WorkerDigest && base.Environment.WorkerOS == current.Environment.WorkerOS && base.Environment.BrowserVersion == current.Environment.BrowserVersion && base.Environment.Architecture == current.Environment.Architecture && base.Environment.OS == current.Environment.OS && base.Environment.Concurrency == current.Environment.Concurrency, "material worker environment differs")
	check(reflect.DeepEqual(metricOATs(baseReport.OAT), metricOATs(currentReport.OAT)), "reported OAT sets differ")
	return reasons
}

func detectionDrop(name, oat string, baseline, current scoring.Metric, threshold float64) Change {
	change := Change{Metric: name, OAT: oat, PracticalThreshold: threshold}
	if baseline.State != "observed" || current.State != "observed" || baseline.Value == nil || current.Value == nil || baseline.Interval == nil || current.Interval == nil {
		return change
	}
	change.Baseline, change.Current = *baseline.Value, *current.Value
	change.Delta = change.Baseline - change.Current
	change.StatisticallySupported = current.Interval.Upper < baseline.Interval.Lower
	change.Regression = change.Delta >= threshold && change.StatisticallySupported
	return change
}

func falsePositiveRise(baseline, current scoring.Metric, threshold float64) Change {
	change := Change{Metric: "legitimate_baseline_false_positive_rate", PracticalThreshold: threshold}
	if baseline.State != "observed" || current.State != "observed" || baseline.Value == nil || current.Value == nil || baseline.Interval == nil || current.Interval == nil {
		return change
	}
	change.Baseline, change.Current = *baseline.Value, *current.Value
	change.Delta = change.Current - change.Baseline
	change.StatisticallySupported = current.Interval.Lower > baseline.Interval.Upper
	change.Regression = change.Delta >= threshold && change.StatisticallySupported
	return change
}

func oatMap(values []scoring.OATMetrics) map[string]scoring.OATMetrics {
	out := make(map[string]scoring.OATMetrics, len(values))
	for _, value := range values {
		out[value.OAT] = value
	}
	return out
}

func metricOATs(values []scoring.OATMetrics) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, value.OAT)
	}
	sort.Strings(out)
	return out
}

func validateThresholds(values Thresholds) error {
	for name, value := range map[string]float64{"classification drop": values.ClassificationDrop, "mitigation drop": values.MitigationDrop, "false-positive rise": values.FalsePositiveRise} {
		if value < 0 || value > 1 {
			return fmt.Errorf("%s threshold must be between 0 and 1", name)
		}
	}
	return nil
}
