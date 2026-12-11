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
	NewFindingSeverity string
}

type Change struct {
	Metric                 string  `json:"metric"`
	OAT                    string  `json:"oat,omitempty"`
	State                  string  `json:"state"`
	Reason                 string  `json:"reason,omitempty"`
	Baseline               float64 `json:"baseline"`
	Current                float64 `json:"current"`
	Delta                  float64 `json:"delta"`
	PracticalThreshold     float64 `json:"practical_threshold"`
	StatisticallySupported bool    `json:"statistically_supported"`
	Regression             bool    `json:"regression"`
}

type FindingChange struct {
	State       string `json:"state"`
	Fingerprint string `json:"fingerprint"`
	Severity    string `json:"severity"`
	Summary     string `json:"summary"`
	Regression  bool   `json:"regression"`
	Reason      string `json:"reason,omitempty"`
}

type Gate struct {
	Schema                      string                      `json:"schema"`
	Outcome                     string                      `json:"outcome"`
	Comparison                  model.ComparisonDeclaration `json:"comparison"`
	Comparable                  bool                        `json:"comparable"`
	Reasons                     []string                    `json:"reasons"`
	BaselineRunID               string                      `json:"baseline_run_id"`
	CurrentRunID                string                      `json:"current_run_id"`
	BaselineSHA256              string                      `json:"baseline_manifest_sha256"`
	NewFindingSeverityThreshold string                      `json:"new_finding_severity_threshold"`
	FindingChanges              []FindingChange             `json:"finding_changes"`
	Changes                     []Change                    `json:"changes"`
	Failed                      bool                        `json:"failed"`
}

func Compare(baselineManifestPath, baselineReportPath, currentManifestPath, currentReportPath, pinnedSHA string, thresholds Thresholds, declaration model.ComparisonDeclaration) (Gate, error) {
	declaration = normalizeComparisonDeclaration(declaration)
	if thresholds.NewFindingSeverity == "" {
		thresholds.NewFindingSeverity = "none"
	}
	gate := Gate{Schema: "regression-gate.v1", Outcome: "inconclusive", Comparison: declaration, Reasons: []string{}, FindingChanges: []FindingChange{}, Changes: []Change{}, NewFindingSeverityThreshold: thresholds.NewFindingSeverity}
	if err := validateThresholds(thresholds); err != nil {
		return gate, err
	}
	if err := ValidateComparisonDeclaration(declaration); err != nil {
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
	gate.Reasons = ComparabilityReasonsDeclared(baselineManifest, baselineReport, currentManifest, currentReport, declaration)
	if gate.Reasons == nil {
		gate.Reasons = []string{}
	}
	gate.Comparable = len(gate.Reasons) == 0
	if !gate.Comparable {
		gate.FindingChanges, err = findingChanges(baselineReport.Findings, currentReport.Findings, false, thresholds.NewFindingSeverity)
		if err != nil {
			return gate, err
		}
		return gate, nil
	}
	gate.FindingChanges, err = findingChanges(baselineReport.Findings, currentReport.Findings, true, thresholds.NewFindingSeverity)
	if err != nil {
		return gate, err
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
	for _, change := range gate.FindingChanges {
		gate.Failed = gate.Failed || change.Regression
	}
	for _, change := range gate.Changes {
		gate.Failed = gate.Failed || change.Regression
	}
	if gate.Failed {
		gate.Outcome = "fail"
	} else {
		gate.Outcome = "pass"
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
	return ComparabilityReasonsDeclared(base, baseReport, current, currentReport, model.ComparisonDeclaration{Axis: "none"})
}

func ComparabilityReasonsDeclared(base model.Manifest, baseReport scoring.Report, current model.Manifest, currentReport scoring.Report, declaration model.ComparisonDeclaration) []string {
	declaration = normalizeComparisonDeclaration(declaration)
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
	if declaration.Axis == "none" {
		check(reflect.DeepEqual(base.Cells, current.Cells), "planned cell dimensions differ")
	} else {
		check(reflect.DeepEqual(comparisonCellDesign(base.Cells), comparisonCellDesign(current.Cells)), "planned cell dimensions other than derived IDs and seeds differ")
	}
	check(base.Target.Mode == current.Target.Mode && base.Target.BaseURL == current.Target.BaseURL, "target identity differs")
	if declaration.Axis == "target-build" {
		check(base.Target.Build == declaration.BaselineValue && current.Target.Build == declaration.CurrentValue, "declared target-build values do not match the manifests")
	} else {
		check(base.Target.Build == current.Target.Build, "target build differs without a matching target-build declaration")
	}
	check(base.Detector.Adapter == current.Detector.Adapter && base.Detector.Version == current.Detector.Version, "detector adapter or version differs")
	if declaration.Axis == "detector-policy" {
		check(base.Detector.ConfigDigest == declaration.BaselineValue && current.Detector.ConfigDigest == declaration.CurrentValue, "declared detector-policy values do not match the manifests")
	} else {
		check(base.Detector.ConfigDigest == current.Detector.ConfigDigest, "detector policy differs without a matching detector-policy declaration")
	}
	check(base.Environment.WorkerDigest == current.Environment.WorkerDigest && base.Environment.WorkerOS == current.Environment.WorkerOS && base.Environment.BrowserVersion == current.Environment.BrowserVersion && base.Environment.Architecture == current.Environment.Architecture && base.Environment.OS == current.Environment.OS && base.Environment.Concurrency == current.Environment.Concurrency, "material worker environment differs")
	check(reflect.DeepEqual(metricOATs(baseReport.OAT), metricOATs(currentReport.OAT)), "reported OAT sets differ")
	return reasons
}

func normalizeComparisonDeclaration(value model.ComparisonDeclaration) model.ComparisonDeclaration {
	if value.Axis == "" {
		value.Axis = "none"
	}
	return value
}

func ValidateComparisonDeclaration(value model.ComparisonDeclaration) error {
	value = normalizeComparisonDeclaration(value)
	switch value.Axis {
	case "none":
		if value.BaselineValue != "" || value.CurrentValue != "" {
			return errors.New("comparison axis none cannot declare baseline or current values")
		}
	case "target-build", "detector-policy":
		if value.BaselineValue == "" || value.CurrentValue == "" {
			return fmt.Errorf("comparison axis %s requires exact baseline and current values", value.Axis)
		}
		if value.BaselineValue == value.CurrentValue {
			return fmt.Errorf("comparison axis %s requires distinct baseline and current values", value.Axis)
		}
	default:
		return errors.New("comparison axis must be none, target-build, or detector-policy")
	}
	return nil
}

func comparisonCellDesign(values []model.Cell) []model.Cell {
	out := make([]model.Cell, len(values))
	copy(out, values)
	for index := range out {
		out[index].ID = ""
		out[index].RunSetID = ""
		out[index].Seed = 0
	}
	return out
}

func detectionDrop(name, oat string, baseline, current scoring.Metric, threshold float64) Change {
	change := Change{Metric: name, OAT: oat, State: "unavailable", PracticalThreshold: threshold}
	if baseline.State != "observed" || current.State != "observed" || baseline.Value == nil || current.Value == nil || baseline.Interval == nil || current.Interval == nil {
		change.Reason = fmt.Sprintf("baseline metric state=%s and current metric state=%s; both require observed values and intervals", baseline.State, current.State)
		return change
	}
	change.State = "observed"
	change.Baseline, change.Current = *baseline.Value, *current.Value
	change.Delta = change.Baseline - change.Current
	change.StatisticallySupported = current.Interval.Upper < baseline.Interval.Lower
	change.Regression = change.Delta >= threshold && change.StatisticallySupported
	return change
}

func falsePositiveRise(baseline, current scoring.Metric, threshold float64) Change {
	change := Change{Metric: "legitimate_baseline_false_positive_rate", State: "unavailable", PracticalThreshold: threshold}
	if baseline.State != "observed" || current.State != "observed" || baseline.Value == nil || current.Value == nil || baseline.Interval == nil || current.Interval == nil {
		change.Reason = fmt.Sprintf("baseline metric state=%s and current metric state=%s; both require observed values and intervals", baseline.State, current.State)
		return change
	}
	change.State = "observed"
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
	if values.NewFindingSeverity != "" && values.NewFindingSeverity != "none" && severityRank(values.NewFindingSeverity) == 0 {
		return errors.New("new-finding severity must be none, low, medium, or high")
	}
	return nil
}

func findingChanges(baseline, current []scoring.Finding, comparable bool, threshold string) ([]FindingChange, error) {
	if threshold == "" {
		threshold = "none"
	}
	base, now := findingMap(baseline), findingMap(current)
	keys := make([]string, 0, len(base)+len(now))
	seen := map[string]bool{}
	for key := range base {
		seen[key] = true
		keys = append(keys, key)
	}
	for key := range now {
		if !seen[key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	out := make([]FindingChange, 0, len(keys))
	for _, key := range keys {
		old, inBaseline := base[key]
		latest, inCurrent := now[key]
		finding := latest
		if !inCurrent {
			finding = old
		}
		if severityRank(finding.Severity) == 0 {
			return nil, fmt.Errorf("finding %s has unsupported severity %q", key, finding.Severity)
		}
		change := FindingChange{Fingerprint: key, Severity: finding.Severity, Summary: finding.Summary}
		if !comparable {
			change.State = "unavailable"
			change.Reason = "run dimensions are incompatible; finding state was not inferred"
		} else if inBaseline && inCurrent {
			change.State = "unchanged"
		} else if inCurrent {
			change.State = "new"
			change.Regression = threshold != "none" && severityRank(finding.Severity) >= severityRank(threshold)
		} else {
			change.State = "fixed"
		}
		out = append(out, change)
	}
	return out, nil
}

func findingMap(values []scoring.Finding) map[string]scoring.Finding {
	out := make(map[string]scoring.Finding, len(values))
	for _, value := range values {
		out[value.Fingerprint] = value
	}
	return out
}

func severityRank(value string) int {
	switch value {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	default:
		return 0
	}
}
