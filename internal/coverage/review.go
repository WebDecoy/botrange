package coverage

import (
	"crypto/sha256"
	"fmt"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/scoring"
)

// Review is one snapshot shared by all renderers. The digests cover the
// exact bytes passed to the evaluator, even if the source files change later.
type Review struct {
	Schema       string         `json:"schema"`
	Version      string         `json:"botrange_version"`
	Revision     string         `json:"revision"`
	Method       string         `json:"method"`
	Generated    time.Time      `json:"generated_utc"`
	PolicyHash   string         `json:"policy_sha256"`
	EvidenceHash string         `json:"observations_sha256"`
	Rates        string         `json:"rates"`
	Scope        string         `json:"scope"`
	Limits       string         `json:"limitations"`
	Counts       ReviewCounts   `json:"counts"`
	Cases        []ReviewedCase `json:"cases"`
	Permitted    Interruptions  `json:"permitted"`
}

type ReviewCounts struct {
	Planned      int `json:"planned"`
	Measured     int `json:"measured"`
	Passed       int `json:"passed"`
	Failed       int `json:"failed"`
	Inconclusive int `json:"inconclusive"`
	Skipped      int `json:"skipped"`
	Untested     int `json:"untested"`
}

type ReviewedCase struct {
	Result      Result `json:"result"`
	Evidence    string `json:"evidence"`
	Explanation string `json:"explanation"`
}

// Source builds may share a CLI version with the last packaged release.
func buildRevision() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unavailable"
	}
	var revision string
	var modified bool
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			revision = setting.Value
		case "vcs.modified":
			modified = setting.Value == "true"
		}
	}
	if revision == "" {
		return "unavailable"
	}
	if modified {
		return revision + " (modified)"
	}
	return revision
}

func ReviewFiles(policyPath, evidencePath, version string) (Review, error) {
	p, err := readInput(policyPath, "policy")
	if err != nil {
		return Review{}, err
	}
	e, err := readInput(evidencePath, "observations")
	if err != nil {
		return Review{}, err
	}
	report, err := EvaluateJSON(p, e)
	if err != nil {
		return Review{}, err
	}
	out := Review{
		Rates:        fmt.Sprintf("Rates require %d observations per group and include 95%% Wilson intervals. Interruptions count challenges and blocks among known service outcomes. Flags count monitoring, challenges, throttling and blocks among known detector actions.", scoring.MinimumSamples),
		Schema:       "coverage-review.v1",
		Version:      version,
		Revision:     buildRevision(),
		Method:       "coverage-policy.v1",
		Generated:    time.Now().UTC(),
		PolicyHash:   fmt.Sprintf("%x", sha256.Sum256(p)),
		EvidenceHash: fmt.Sprintf("%x", sha256.Sum256(e)),
		Scope:        "Each planned case counts once. Conclusive policy verdicts count passes and failures. Observed service outcomes count known outcomes for permitted visits with matching identities, even if another check lacks evidence. Missing evidence cannot clear an established failure. Only an explicitly disabled browser counts as skipped.",
		Limits:       "Local observations describe these automated visits only. Identity comes from the producer. Detector actions alone cannot explain a service outcome. The timestamp records report generation.",
		Permitted:    report.PermittedVisits(),
	}
	c := report.Total
	out.Counts = ReviewCounts{Planned: len(report.Results), Measured: c.Pass + c.Fail, Passed: c.Pass, Failed: c.Fail, Inconclusive: c.Inconclusive, Untested: c.Untested}
	for _, result := range report.Results {
		row := ReviewedCase{Result: result, Evidence: result.Status, Explanation: explain(result)}
		switch {
		case result.Status == "pass" || result.Status == "fail":
			row.Evidence = "measured"
		case result.Status == "untested" && slices.Contains(result.Reasons, "browser_disabled"):
			row.Evidence = "skipped"
			out.Counts.Skipped++
			out.Counts.Untested--
		}
		out.Cases = append(out.Cases, row)
	}
	if err := out.ValidateTotals(); err != nil {
		return Review{}, err
	}
	return out, nil
}

// ValidateTotals checks relationships across cases that JSON Schema cannot
// express. Use the original observations on each row for the service counts.
func (r Review) ValidateTotals() error {
	var counts ReviewCounts
	report := Report{Suite: r.Permitted.Suite, Source: r.Permitted.Source}
	seen := make(map[string]bool, len(r.Cases))
	for i, row := range r.Cases {
		v := row.Result
		if seen[v.ID] {
			return fmt.Errorf("duplicate case at position %d", i+1)
		}
		seen[v.ID] = true
		report.Results = append(report.Results, v)
		counts.Planned++
		switch v.Status {
		case "pass":
			counts.Passed++
		case "fail":
			counts.Failed++
		case "inconclusive":
			counts.Inconclusive++
		case "untested":
			if slices.Contains(v.Reasons, "browser_disabled") {
				counts.Skipped++
			} else {
				counts.Untested++
			}
		default:
			return fmt.Errorf("invalid status at position %d", i+1)
		}
	}
	counts.Measured = counts.Passed + counts.Failed
	if counts != r.Counts {
		return fmt.Errorf("case totals disagree with the individual results")
	}
	if !reflect.DeepEqual(r.Permitted, report.PermittedVisits()) {
		return fmt.Errorf("permitted visit summary disagrees with the individual results")
	}
	return nil
}

var reasonText = map[string]string{
	"missing_observation":  "No observation was supplied.",
	"browser_disabled":     "The QA browser was explicitly disabled.",
	"browser_not_found":    "The QA browser was unavailable.",
	"browser_start_failed": "The QA browser could not start.",
	"identity_mismatch":    "The reported identity does not match the policy.",
	"unknown_outcome":      "The service outcome is unknown.",

	"incomplete_invitation": "Invitation evidence is incomplete.",
	"session_created":       "The visit created a session.",
	"invitation_consumed":   "The visit consumed the invitation.",
	"confirmation_failed":   "The later confirmation failed.",
}

func explain(r Result) string {
	if r.Status == "pass" {
		if r.DetectorAction == "monitor" && r.Outcome == "served" {
			return "The detector recorded a monitoring action. The visitor received service as expected."
		}
		return fmt.Sprintf("The %s visit matched the expected identity and outcome. All required checks passed.", r.Purpose)
	}
	var parts []string
	for _, code := range r.Reasons {
		if code == "unexpected_outcome" {
			parts = append(parts, fmt.Sprintf("The policy expected the visit to be %s. It was %s.", r.Expect, r.Outcome))
			continue
		}
		if text, ok := reasonText[code]; ok {
			parts = append(parts, text)
			continue
		}
		view, rest, _ := strings.Cut(code, ".")
		field, key, _ := strings.Cut(rest, ".")
		label := "HTML"
		if view == "markdown" {
			label = "Markdown"
		}
		switch {
		case view == "different":
			parts = append(parts, "HTML and Markdown disagree on "+rest+".")
		case field == "missing_view":
			parts = append(parts, label+" evidence is missing.")
		case field == "context_mismatch":
			parts = append(parts, label+" describes a different item, role or revision.")
		case field == "missing":
			parts = append(parts, label+" lacks the required field "+key+".")
		case field == "forbidden":
			parts = append(parts, label+" includes the prohibited field "+key+".")
		default:
			parts = append(parts, code)
		}
	}
	return strings.Join(parts, " ")
}
