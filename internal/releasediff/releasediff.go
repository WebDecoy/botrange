package releasediff

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"

	manifestio "github.com/webdecoy/botrange/internal/manifest"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/regression"
	"github.com/webdecoy/botrange/internal/scoring"
)

func Compare(baselineManifestPath, baselineReportPath, currentManifestPath, currentReportPath, baselinePin string, declaration model.ComparisonDeclaration) (scoring.Report, error) {
	if err := regression.ValidateComparisonDeclaration(declaration); err != nil {
		return scoring.Report{}, err
	}
	baselineRaw, err := os.ReadFile(baselineManifestPath)
	if err != nil {
		return scoring.Report{}, err
	}
	sum := sha256.Sum256(baselineRaw)
	if baselinePin == "" || baselinePin != hex.EncodeToString(sum[:]) {
		return scoring.Report{}, errors.New("baseline manifest SHA-256 does not match the required explicit pin")
	}
	baselineManifest, err := manifestio.Read(baselineManifestPath)
	if err != nil {
		return scoring.Report{}, fmt.Errorf("baseline manifest: %w", err)
	}
	currentManifest, err := manifestio.Read(currentManifestPath)
	if err != nil {
		return scoring.Report{}, fmt.Errorf("current manifest: %w", err)
	}
	baselineReport, err := readReport(baselineReportPath)
	if err != nil {
		return scoring.Report{}, fmt.Errorf("baseline report: %w", err)
	}
	currentReport, err := readReport(currentReportPath)
	if err != nil {
		return scoring.Report{}, fmt.Errorf("current report: %w", err)
	}
	currentReport.Diff = BuildDeclared(baselineManifest, baselineReport, currentManifest, currentReport, declaration)
	for index := range currentReport.OWASPEvidence {
		if currentReport.OWASPEvidence[index].ASVS == nil {
			currentReport.OWASPEvidence[index].ASVS = []string{}
		}
		if currentReport.OWASPEvidence[index].APISecurityTop10 == nil {
			currentReport.OWASPEvidence[index].APISecurityTop10 = []string{}
		}
		if currentReport.OWASPEvidence[index].RelatedReferences == nil {
			currentReport.OWASPEvidence[index].RelatedReferences = []string{}
		}
	}
	return currentReport, nil
}

func Build(baselineManifest model.Manifest, baselineReport scoring.Report, currentManifest model.Manifest, currentReport scoring.Report) *scoring.ReleaseDiff {
	return BuildDeclared(baselineManifest, baselineReport, currentManifest, currentReport, model.ComparisonDeclaration{Axis: "none"})
}

func BuildDeclared(baselineManifest model.Manifest, baselineReport scoring.Report, currentManifest model.Manifest, currentReport scoring.Report, declaration model.ComparisonDeclaration) *scoring.ReleaseDiff {
	if declaration.Axis == "" {
		declaration.Axis = "none"
	}
	diff := &scoring.ReleaseDiff{BaselineRunID: baselineManifest.RunID, CurrentRunID: currentManifest.RunID, Comparison: declaration, Reasons: regression.ComparabilityReasonsDeclared(baselineManifest, baselineReport, currentManifest, currentReport, declaration), Entries: []scoring.DiffEntry{}}
	if diff.Reasons == nil {
		diff.Reasons = []string{}
	}
	diff.Comparable = len(diff.Reasons) == 0
	baseline := findingMap(baselineReport.Findings)
	current := findingMap(currentReport.Findings)
	keys := make([]string, 0, len(baseline)+len(current))
	seen := map[string]bool{}
	for key := range baseline {
		seen[key] = true
		keys = append(keys, key)
	}
	for key := range current {
		if !seen[key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		base, inBase := baseline[key]
		cur, inCurrent := current[key]
		finding := cur
		if !inCurrent {
			finding = base
		}
		entry := scoring.DiffEntry{Fingerprint: key, ScenarioID: finding.ScenarioID, RouteSelector: finding.RouteSelector, Severity: finding.Severity, Summary: finding.Summary}
		if !diff.Comparable {
			entry.State = "unavailable"
			entry.Reason = "run dimensions are incompatible; this finding cannot be labeled new or fixed"
			diff.Unavailable++
		} else {
			switch {
			case inBase && inCurrent:
				entry.State = "unchanged"
				diff.Unchanged++
			case inCurrent:
				entry.State = "new"
				diff.New++
			default:
				entry.State = "fixed"
				diff.Fixed++
			}
		}
		diff.Entries = append(diff.Entries, entry)
	}
	return diff
}

func findingMap(values []scoring.Finding) map[string]scoring.Finding {
	out := make(map[string]scoring.Finding, len(values))
	for _, value := range values {
		out[value.Fingerprint] = value
	}
	return out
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
