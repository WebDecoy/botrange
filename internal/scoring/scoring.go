package scoring

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/webdecoy/botrange/internal/model"
)

const MinimumSamples = 3

type Interval struct {
	Lower      float64 `json:"lower"`
	Upper      float64 `json:"upper"`
	Method     string  `json:"method"`
	Confidence float64 `json:"confidence"`
}
type Metric struct {
	State          string    `json:"state"`
	Value          *float64  `json:"value,omitempty"`
	Numerator      int       `json:"numerator"`
	Denominator    int       `json:"denominator"`
	MinimumSamples int       `json:"minimum_samples"`
	Interval       *Interval `json:"interval,omitempty"`
	Reason         string    `json:"reason,omitempty"`
}
type Coverage struct {
	Planned       int `json:"planned"`
	Executed      int `json:"executed"`
	Observed      int `json:"observed"`
	Unavailable   int `json:"unavailable"`
	NotApplicable int `json:"not_applicable"`
	Skipped       int `json:"skipped"`
	AdapterError  int `json:"adapter_error"`
	TargetError   int `json:"target_error"`
	InvalidRun    int `json:"invalid_run"`
	Missing       int `json:"missing"`
}
type OATMetrics struct {
	OAT                        string         `json:"oat"`
	Coverage                   Coverage       `json:"coverage"`
	ClassificationRate         Metric         `json:"classification_rate"`
	MitigationRate             Metric         `json:"mitigation_rate"`
	MedianRequestsToVerdict    *float64       `json:"median_requests_to_verdict,omitempty"`
	MedianVerdictLatencyMillis *float64       `json:"median_verdict_latency_millis,omitempty"`
	BusinessEffects            map[string]int `json:"business_effects"`
}
type BaselineMetrics struct {
	Corpus            string            `json:"corpus"`
	Limitation        string            `json:"limitation"`
	FalsePositiveRate Metric            `json:"false_positive_rate"`
	ByStratum         map[string]Metric `json:"by_stratum"`
}
type Finding struct {
	Schema      string                  `json:"schema"`
	Fingerprint string                  `json:"fingerprint"`
	CellID      string                  `json:"cell_id"`
	ScenarioID  string                  `json:"scenario_id"`
	OAT         []string                `json:"oat"`
	Severity    string                  `json:"severity"`
	Summary     string                  `json:"summary"`
	Verdict     model.Verdict           `json:"verdict"`
	Evidence    []model.EvidenceSummary `json:"evidence"`
}
type Report struct {
	Schema             string          `json:"schema"`
	RunID              string          `json:"run_id"`
	PlanID             string          `json:"plan_id"`
	GeneratedAt        time.Time       `json:"generated_at"`
	ScoringVersion     string          `json:"scoring_version"`
	Coverage           Coverage        `json:"coverage"`
	OAT                []OATMetrics    `json:"oat_metrics"`
	LegitimateBaseline BaselineMetrics `json:"legitimate_baseline"`
	WorstFinding       *Finding        `json:"worst_finding,omitempty"`
	Findings           []Finding       `json:"findings"`
	Limitations        []string        `json:"limitations"`
}

func Score(manifest model.Manifest, results []model.CellResult) Report {
	byCell := map[string]model.CellResult{}
	for _, result := range results {
		byCell[result.Cell.ID] = result
	}
	report := Report{Schema: model.ReportSchema, RunID: manifest.RunID, PlanID: manifest.PlanID, GeneratedAt: time.Now().UTC(), ScoringVersion: model.ScoringVersion, Findings: []Finding{}, Limitations: []string{"The legitimate baseline is an automated fixture corpus, not a production-human false-positive estimate.", "Transport fingerprints are unavailable unless observed and supplied by the target or detector.", "v0.1 does not include consented human traffic, signed manifests, replay, or external score publication."}}
	report.Coverage = coverage(manifest.Cells, byCell)
	oatSet := map[string]bool{}
	for _, cell := range manifest.Cells {
		if cell.Kind == "attack" {
			for _, oat := range cell.OAT {
				oatSet[oat] = true
			}
		}
	}
	oats := make([]string, 0, len(oatSet))
	for oat := range oatSet {
		oats = append(oats, oat)
	}
	sort.Strings(oats)
	for _, oat := range oats {
		var cells []model.Cell
		for _, cell := range manifest.Cells {
			if cell.Kind == "attack" && slices.Contains(cell.OAT, oat) {
				cells = append(cells, cell)
			}
		}
		report.OAT = append(report.OAT, scoreOAT(oat, cells, byCell))
	}
	report.LegitimateBaseline = scoreBaseline(manifest.Cells, byCell)
	for _, cell := range manifest.Cells {
		if cell.Kind != "attack" {
			continue
		}
		result, ok := byCell[cell.ID]
		if !ok || result.Verdict.State != "observed" {
			continue
		}
		classificationKnown := slices.Contains([]string{"human", "automation"}, result.Verdict.Classification)
		actionKnown := slices.Contains([]string{"allow", "monitor", "challenge", "throttle", "block"}, result.Verdict.Action)
		classificationMiss := classificationKnown && result.Verdict.Classification != "automation"
		mitigationMiss := actionKnown && !slices.Contains([]string{"challenge", "throttle", "block"}, result.Verdict.Action)
		if classificationMiss || mitigationMiss {
			summary, severity := "detector did not classify the attack cell as automation", "high"
			switch {
			case classificationMiss && mitigationMiss:
				summary = "detector neither classified nor mitigated the attack cell"
			case !classificationKnown && mitigationMiss:
				summary = "detector did not mitigate the attack cell; automation classification was unavailable"
				severity = "medium"
			case !classificationMiss && mitigationMiss:
				summary = "detector classified automation but did not mitigate it"
				severity = "medium"
			}
			finding := Finding{Schema: model.FindingSchema, Fingerprint: fingerprint(cell), CellID: cell.ID, ScenarioID: cell.ScenarioID, OAT: slices.Clone(cell.OAT), Severity: severity, Summary: summary, Verdict: result.Verdict, Evidence: result.Evidence}
			report.Findings = append(report.Findings, finding)
		}
	}
	sort.Slice(report.Findings, func(i, j int) bool {
		return severityRank(report.Findings[i].Severity) > severityRank(report.Findings[j].Severity)
	})
	if len(report.Findings) > 0 {
		worst := report.Findings[0]
		report.WorstFinding = &worst
	}
	return report
}

func scoreOAT(oat string, cells []model.Cell, results map[string]model.CellResult) OATMetrics {
	out := OATMetrics{OAT: oat, Coverage: coverage(cells, results), BusinessEffects: map[string]int{}}
	var observed []model.CellResult
	for _, cell := range cells {
		if result, ok := results[cell.ID]; ok && result.Verdict.State == "observed" {
			observed = append(observed, result)
			out.BusinessEffects[result.Verdict.BusinessEffect]++
		}
	}
	classification, classificationTotal := 0, 0
	mitigation, mitigationTotal := 0, 0
	var requests, latencies []float64
	for _, result := range observed {
		if slices.Contains([]string{"human", "automation"}, result.Verdict.Classification) {
			classificationTotal++
			if result.Verdict.Classification == "automation" {
				classification++
			}
		}
		if slices.Contains([]string{"allow", "monitor", "challenge", "throttle", "block"}, result.Verdict.Action) {
			mitigationTotal++
			if slices.Contains([]string{"challenge", "throttle", "block"}, result.Verdict.Action) {
				mitigation++
			}
		}
		if result.Verdict.RequestsToFirst != nil {
			requests = append(requests, float64(*result.Verdict.RequestsToFirst))
		}
		if result.Verdict.LatencyMillis != nil {
			latencies = append(latencies, float64(*result.Verdict.LatencyMillis))
		}
	}
	out.ClassificationRate = rate(classification, classificationTotal)
	out.MitigationRate = rate(mitigation, mitigationTotal)
	out.MedianRequestsToVerdict = median(requests)
	out.MedianVerdictLatencyMillis = median(latencies)
	return out
}
func scoreBaseline(cells []model.Cell, results map[string]model.CellResult) BaselineMetrics {
	out := BaselineMetrics{Corpus: "v0.1 automated legitimate fixture corpus", Limitation: "Does not estimate production-human false positives. Each stratum is reported separately and is unavailable below the published minimum.", ByStratum: map[string]Metric{}}
	total, flagged := 0, 0
	by := map[string][]bool{}
	for _, cell := range cells {
		if cell.Kind != "baseline" {
			continue
		}
		result, ok := results[cell.ID]
		if !ok || result.Verdict.State != "observed" {
			continue
		}
		isFlagged, measurable := false, false
		if slices.Contains([]string{"human", "automation"}, result.Verdict.Classification) {
			isFlagged, measurable = result.Verdict.Classification == "automation", true
		} else if slices.Contains([]string{"allow", "monitor", "challenge", "throttle", "block"}, result.Verdict.Action) {
			isFlagged, measurable = slices.Contains([]string{"monitor", "challenge", "throttle", "block"}, result.Verdict.Action), true
		}
		if !measurable {
			continue
		}
		total++
		if isFlagged {
			flagged++
		}
		by[cell.CorpusStratum] = append(by[cell.CorpusStratum], isFlagged)
	}
	out.FalsePositiveRate = rate(flagged, total)
	for stratum, values := range by {
		count := 0
		for _, value := range values {
			if value {
				count++
			}
		}
		out.ByStratum[stratum] = rate(count, len(values))
	}
	return out
}
func coverage(cells []model.Cell, results map[string]model.CellResult) Coverage {
	out := Coverage{Planned: len(cells)}
	for _, cell := range cells {
		result, ok := results[cell.ID]
		if !ok {
			out.Missing++
			continue
		}
		out.Executed++
		switch result.Verdict.State {
		case "observed":
			out.Observed++
		case "unavailable":
			out.Unavailable++
		case "not_applicable":
			out.NotApplicable++
		case "skipped":
			out.Skipped++
		case "adapter_error":
			out.AdapterError++
		case "target_error":
			out.TargetError++
		case "invalid_run":
			out.InvalidRun++
		default:
			out.Unavailable++
		}
	}
	return out
}
func rate(numerator, denominator int) Metric {
	out := Metric{State: "unavailable", Numerator: numerator, Denominator: denominator, MinimumSamples: MinimumSamples}
	if denominator < MinimumSamples {
		out.Reason = "denominator below published minimum sample count"
		return out
	}
	value := float64(numerator) / float64(denominator)
	out.State = "observed"
	out.Value = &value
	interval := wilson(numerator, denominator)
	out.Interval = &interval
	return out
}
func wilson(success, total int) Interval {
	z := 1.959963984540054
	p := float64(success) / float64(total)
	n := float64(total)
	den := 1 + z*z/n
	center := (p + z*z/(2*n)) / den
	margin := z * math.Sqrt((p*(1-p)+z*z/(4*n))/n) / den
	return Interval{Lower: math.Max(0, center-margin), Upper: math.Min(1, center+margin), Method: "Wilson score", Confidence: 0.95}
}
func median(values []float64) *float64 {
	if len(values) == 0 {
		return nil
	}
	sort.Float64s(values)
	var value float64
	if len(values)%2 == 1 {
		value = values[len(values)/2]
	} else {
		value = (values[len(values)/2-1] + values[len(values)/2]) / 2
	}
	return &value
}
func fingerprint(cell model.Cell) string {
	oat := ""
	if len(cell.OAT) > 0 {
		oat = cell.OAT[0]
	}
	sum := sha256.Sum256([]byte(cell.ScenarioID + "\x00" + strconv.Itoa(cell.ScenarioVersion) + "\x00" + cell.Runtime + "\x00" + cell.Controller + "\x00" + cell.Identity + "\x00" + cell.Condition.ID + "\x00" + oat))
	return hex.EncodeToString(sum[:])
}
func severityRank(value string) int {
	if value == "high" {
		return 3
	}
	if value == "medium" {
		return 2
	}
	return 1
}
