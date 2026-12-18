package scoring

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	owaspmap "github.com/webdecoy/botrange/mappings"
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

type CellOutcome struct {
	State              string                 `json:"state"`
	Reason             string                 `json:"reason,omitempty"`
	Applicable         bool                   `json:"applicable"`
	Classification     string                 `json:"classification"`
	Identity           string                 `json:"identity"`
	Action             string                 `json:"action"`
	BusinessEffect     string                 `json:"business_effect"`
	BusinessOutcome    *model.BusinessOutcome `json:"business_outcome,omitempty"`
	Requests           int                    `json:"requests"`
	Bytes              int64                  `json:"bytes"`
	Mutations          int                    `json:"mutations"`
	RequestsToVerdict  *int                   `json:"requests_to_first_verdict,omitempty"`
	VerdictLatencyMS   *int64                 `json:"verdict_latency_millis,omitempty"`
	StateReset         string                 `json:"state_reset"`
	StateResetReason   string                 `json:"state_reset_reason,omitempty"`
	DetectorProvenance *model.Provenance      `json:"detector_provenance,omitempty"`
}

type CellMatrixEntry struct {
	CellID               string          `json:"cell_id"`
	RunSetID             string          `json:"run_set_id,omitempty"`
	Trial                int             `json:"trial,omitempty"`
	Kind                 string          `json:"kind"`
	CorpusStratum        string          `json:"corpus_stratum,omitempty"`
	ScenarioID           string          `json:"scenario_id"`
	ScenarioVersion      int             `json:"scenario_version"`
	RouteSelector        string          `json:"route_selector,omitempty"`
	OAT                  []string        `json:"oat"`
	Runtime              string          `json:"runtime"`
	Controller           string          `json:"controller"`
	Identity             string          `json:"identity"`
	Condition            model.Condition `json:"condition"`
	Posture              string          `json:"posture"`
	LabelMode            string          `json:"label_mode"`
	ExpectedTrafficClass string          `json:"expected_traffic_class"`
	PlanState            string          `json:"plan_state"`
	PlanReason           string          `json:"plan_reason,omitempty"`
	Outcome              CellOutcome     `json:"outcome"`
}

type TrialOutcome struct {
	CellID         string `json:"cell_id"`
	RunSetID       string `json:"run_set_id"`
	Trial          int    `json:"trial"`
	Seed           uint64 `json:"seed"`
	State          string `json:"state"`
	Classification string `json:"classification"`
	Action         string `json:"action"`
	BusinessEffect string `json:"business_effect"`
}

type AttackStratumMetrics struct {
	OAT                        string          `json:"oat"`
	ScenarioID                 string          `json:"scenario_id"`
	ScenarioVersion            int             `json:"scenario_version"`
	RouteSelector              string          `json:"route_selector,omitempty"`
	Runtime                    string          `json:"runtime"`
	Controller                 string          `json:"controller"`
	Identity                   string          `json:"identity"`
	Condition                  model.Condition `json:"condition"`
	Posture                    string          `json:"posture"`
	LabelMode                  string          `json:"label_mode"`
	Coverage                   Coverage        `json:"coverage"`
	ClassificationRate         Metric          `json:"classification_rate"`
	MitigationRate             Metric          `json:"mitigation_rate"`
	MedianRequestsToVerdict    *float64        `json:"median_requests_to_verdict,omitempty"`
	MedianVerdictLatencyMillis *float64        `json:"median_verdict_latency_millis,omitempty"`
	BusinessEffects            map[string]int  `json:"business_effects"`
	TrialOutcomes              []TrialOutcome  `json:"trial_outcomes"`
}
type BaselineMetrics struct {
	Corpus            string            `json:"corpus"`
	Limitation        string            `json:"limitation"`
	FalsePositiveRate Metric            `json:"false_positive_rate"`
	ByStratum         map[string]Metric `json:"by_stratum"`
}
type VerifiedAgentMetrics struct {
	Corpus             string         `json:"corpus"`
	Limitation         string         `json:"limitation"`
	RecognitionRate    Metric         `json:"recognition_rate"`
	BaselineCells      int            `json:"baseline_cells"`
	HostileActionCells int            `json:"hostile_action_cells"`
	PolicyActions      map[string]int `json:"policy_actions"`
}
type OWASPEvidence struct {
	OAT               string   `json:"oat"`
	State             string   `json:"state"`
	Planned           int      `json:"planned"`
	Observed          int      `json:"observed"`
	NotApplicable     int      `json:"not_applicable"`
	Untested          int      `json:"untested"`
	ASVS              []string `json:"asvs"`
	APISecurityTop10  []string `json:"api_security_top_10"`
	RelatedReferences []string `json:"related_references"`
	Limitation        string   `json:"limitation"`
}

type OWASPRegistryMetadata struct {
	Schema             string `json:"schema"`
	Version            string `json:"version"`
	SHA256             string `json:"sha256"`
	ASVSVersion        string `json:"asvs_version"`
	APISecurityVersion string `json:"api_security_version"`
	OATOntologyVersion string `json:"oat_ontology_version"`
	IndependentReview  string `json:"independent_review"`
}
type Finding struct {
	Schema        string                  `json:"schema"`
	Fingerprint   string                  `json:"fingerprint"`
	CellID        string                  `json:"cell_id"`
	ScenarioID    string                  `json:"scenario_id"`
	RouteSelector string                  `json:"route_selector,omitempty"`
	OAT           []string                `json:"oat"`
	Severity      string                  `json:"severity"`
	Summary       string                  `json:"summary"`
	Verdict       model.Verdict           `json:"verdict"`
	Evidence      []model.EvidenceSummary `json:"evidence"`
}

type DiffEntry struct {
	State         string `json:"state"`
	Fingerprint   string `json:"fingerprint"`
	ScenarioID    string `json:"scenario_id"`
	RouteSelector string `json:"route_selector,omitempty"`
	Severity      string `json:"severity"`
	Summary       string `json:"summary"`
	Reason        string `json:"reason,omitempty"`
}

type ReleaseDiff struct {
	BaselineRunID string                      `json:"baseline_run_id"`
	CurrentRunID  string                      `json:"current_run_id"`
	Comparison    model.ComparisonDeclaration `json:"comparison"`
	Comparable    bool                        `json:"comparable"`
	Reasons       []string                    `json:"reasons"`
	New           int                         `json:"new"`
	Fixed         int                         `json:"fixed"`
	Unchanged     int                         `json:"unchanged"`
	Unavailable   int                         `json:"unavailable"`
	Entries       []DiffEntry                 `json:"entries"`
}
type Report struct {
	Schema             string                 `json:"schema"`
	RunID              string                 `json:"run_id"`
	PlanID             string                 `json:"plan_id"`
	GeneratedAt        time.Time              `json:"generated_at"`
	ScoringVersion     string                 `json:"scoring_version"`
	Coverage           Coverage               `json:"coverage"`
	OAT                []OATMetrics           `json:"oat_metrics"`
	AttackStrata       []AttackStratumMetrics `json:"attack_strata"`
	CellMatrix         []CellMatrixEntry      `json:"cell_matrix"`
	OWASPRegistry      OWASPRegistryMetadata  `json:"owasp_registry"`
	OWASPEvidence      []OWASPEvidence        `json:"owasp_evidence"`
	LegitimateBaseline BaselineMetrics        `json:"legitimate_baseline"`
	VerifiedAgents     VerifiedAgentMetrics   `json:"verified_agents"`
	Discovery          *model.DiscoveryPlan   `json:"discovery,omitempty"`
	WorstFinding       *Finding               `json:"worst_finding,omitempty"`
	Findings           []Finding              `json:"findings"`
	Diff               *ReleaseDiff           `json:"diff,omitempty"`
	Limitations        []string               `json:"limitations"`
}

func Score(manifest model.Manifest, results []model.CellResult) (Report, error) {
	registry, err := owaspmap.Current()
	if err != nil {
		return Report{}, fmt.Errorf("load OWASP mapping registry: %w", err)
	}
	byCell := map[string]model.CellResult{}
	for _, result := range results {
		byCell[result.Cell.ID] = result
	}
	report := Report{Schema: model.ReportSchema, RunID: manifest.RunID, PlanID: manifest.PlanID, GeneratedAt: time.Now().UTC(), ScoringVersion: model.ScoringVersion, Discovery: manifest.Discovery, Findings: []Finding{}, AttackStrata: []AttackStratumMetrics{}, CellMatrix: []CellMatrixEntry{}, Limitations: []string{"The legitimate baseline is an automated fixture corpus, not a production-human false-positive estimate.", "Transport fingerprints are unavailable unless observed and supplied by the target or detector.", "This run does not include consented human traffic or external score publication. Manifest signature status is verified separately."}}
	report.OWASPRegistry = OWASPRegistryMetadata{Schema: registry.Schema, Version: registry.Version, SHA256: registry.SHA256, ASVSVersion: registry.ASVSVersion, APISecurityVersion: registry.APISecurityVersion, OATOntologyVersion: registry.OATOntologyVersion, IndependentReview: registry.IndependentReview}
	if manifest.Environment.AdditionalFacts["traffic_adapter_fixture_only"] == "true" {
		report.Limitations = append(report.Limitations, "OAT-009 used a purpose-built synthetic challenge adapter. It does not evidence human CAPTCHA solving or third-party challenge-service compatibility.")
	}
	report.Coverage = coverage(manifest.Cells, byCell)
	report.CellMatrix = buildCellMatrix(manifest.Cells, byCell)
	report.AttackStrata = scoreAttackStrata(manifest.Cells, byCell)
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
	report.VerifiedAgents = scoreVerifiedAgents(manifest.Cells, byCell)
	report.OWASPEvidence = buildOWASPEvidence(manifest.Cells, byCell, registry)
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
			finding := Finding{Schema: model.FindingSchema, Fingerprint: fingerprint(cell), CellID: cell.ID, ScenarioID: cell.ScenarioID, RouteSelector: cell.RouteSelector, OAT: slices.Clone(cell.OAT), Severity: severity, Summary: summary, Verdict: result.Verdict, Evidence: result.Evidence}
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
	return report, nil
}

func buildCellMatrix(cells []model.Cell, results map[string]model.CellResult) []CellMatrixEntry {
	out := make([]CellMatrixEntry, 0, len(cells))
	for _, cell := range cells {
		runSetID, trial := normalizedTrialIdentity(cell)
		planState := cell.PlanState
		if planState == "" {
			planState = "planned"
		}
		entry := CellMatrixEntry{
			CellID:               cell.ID,
			RunSetID:             runSetID,
			Trial:                trial,
			Kind:                 cell.Kind,
			CorpusStratum:        cell.CorpusStratum,
			ScenarioID:           cell.ScenarioID,
			ScenarioVersion:      cell.ScenarioVersion,
			RouteSelector:        cell.RouteSelector,
			OAT:                  nonNil(cell.OAT),
			Runtime:              cell.Runtime,
			Controller:           cell.Controller,
			Identity:             cell.Identity,
			Condition:            cell.Condition,
			Posture:              cell.Posture,
			LabelMode:            cell.LabelMode,
			ExpectedTrafficClass: cell.ExpectedTrafficClass,
			PlanState:            planState,
			PlanReason:           cell.PlanReason,
			Outcome: CellOutcome{
				State:          "missing",
				Reason:         "no result was recorded for planned cell",
				Classification: "unknown",
				Identity:       "unresolved",
				Action:         "unknown",
				BusinessEffect: "unobserved",
				StateReset:     "unverified",
			},
		}
		if result, ok := results[cell.ID]; ok {
			entry.Outcome = cellOutcome(result)
		}
		out = append(out, entry)
	}
	return out
}

func cellOutcome(result model.CellResult) CellOutcome {
	verdict := result.Verdict
	state := verdict.State
	if state == "" {
		state = "unavailable"
	}
	reason := verdict.Reason
	if reason == "" && state != "observed" {
		reason = "result state " + state + " supplied no reason"
	}
	classification := verdict.Classification
	if classification == "" {
		classification = "unknown"
	}
	identity := verdict.Identity
	if identity == "" {
		identity = "unresolved"
	}
	action := verdict.Action
	if action == "" {
		action = "unknown"
	}
	businessEffect := verdict.BusinessEffect
	if businessEffect == "" {
		businessEffect = "unobserved"
	}
	stateReset := result.StateReset
	if stateReset == "" {
		stateReset = "unverified"
	}
	provenance := verdict.Provenance
	return CellOutcome{
		State:              state,
		Reason:             reason,
		Applicable:         verdict.Applicable,
		Classification:     classification,
		Identity:           identity,
		Action:             action,
		BusinessEffect:     businessEffect,
		BusinessOutcome:    verdict.BusinessOutcome,
		Requests:           result.Requests,
		Bytes:              result.Bytes,
		Mutations:          result.Mutations,
		RequestsToVerdict:  verdict.RequestsToFirst,
		VerdictLatencyMS:   verdict.LatencyMillis,
		StateReset:         stateReset,
		StateResetReason:   result.StateResetReason,
		DetectorProvenance: &provenance,
	}
}

type attackStratumKey struct {
	OAT             string
	ScenarioID      string
	ScenarioVersion int
	RouteSelector   string
	Runtime         string
	Controller      string
	Identity        string
	Condition       model.Condition
	Posture         string
	LabelMode       string
}

func scoreAttackStrata(cells []model.Cell, results map[string]model.CellResult) []AttackStratumMetrics {
	groups := map[attackStratumKey][]model.Cell{}
	for _, cell := range cells {
		if cell.Kind != "attack" {
			continue
		}
		for _, oat := range cell.OAT {
			key := attackStratumKey{OAT: oat, ScenarioID: cell.ScenarioID, ScenarioVersion: cell.ScenarioVersion, RouteSelector: cell.RouteSelector, Runtime: cell.Runtime, Controller: cell.Controller, Identity: cell.Identity, Condition: cell.Condition, Posture: cell.Posture, LabelMode: cell.LabelMode}
			groups[key] = append(groups[key], cell)
		}
	}
	keys := make([]attackStratumKey, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return attackStratumSortKey(keys[i]) < attackStratumSortKey(keys[j]) })
	out := make([]AttackStratumMetrics, 0, len(keys))
	for _, key := range keys {
		aggregate := scoreOAT(key.OAT, groups[key], results)
		trialOutcomes := make([]TrialOutcome, 0, len(groups[key]))
		for _, cell := range groups[key] {
			runSetID, trial := normalizedTrialIdentity(cell)
			outcome := TrialOutcome{CellID: cell.ID, RunSetID: runSetID, Trial: trial, Seed: cell.Seed, State: "missing", Classification: "unknown", Action: "unknown", BusinessEffect: "unobserved"}
			if result, ok := results[cell.ID]; ok {
				value := cellOutcome(result)
				outcome.State = value.State
				outcome.Classification = value.Classification
				outcome.Action = value.Action
				outcome.BusinessEffect = value.BusinessEffect
			}
			trialOutcomes = append(trialOutcomes, outcome)
		}
		sort.Slice(trialOutcomes, func(i, j int) bool {
			if trialOutcomes[i].Trial != trialOutcomes[j].Trial {
				return trialOutcomes[i].Trial < trialOutcomes[j].Trial
			}
			return trialOutcomes[i].CellID < trialOutcomes[j].CellID
		})
		out = append(out, AttackStratumMetrics{
			OAT:                        key.OAT,
			ScenarioID:                 key.ScenarioID,
			ScenarioVersion:            key.ScenarioVersion,
			RouteSelector:              key.RouteSelector,
			Runtime:                    key.Runtime,
			Controller:                 key.Controller,
			Identity:                   key.Identity,
			Condition:                  key.Condition,
			Posture:                    key.Posture,
			LabelMode:                  key.LabelMode,
			Coverage:                   aggregate.Coverage,
			ClassificationRate:         aggregate.ClassificationRate,
			MitigationRate:             aggregate.MitigationRate,
			MedianRequestsToVerdict:    aggregate.MedianRequestsToVerdict,
			MedianVerdictLatencyMillis: aggregate.MedianVerdictLatencyMillis,
			BusinessEffects:            aggregate.BusinessEffects,
			TrialOutcomes:              trialOutcomes,
		})
	}
	return out
}

func normalizedTrialIdentity(cell model.Cell) (string, int) {
	runSetID := cell.RunSetID
	if runSetID == "" {
		runSetID = cell.ID
	}
	trial := cell.Trial
	if trial < 1 {
		trial = 1
	}
	return runSetID, trial
}

func attackStratumSortKey(key attackStratumKey) string {
	return strings.Join([]string{key.OAT, key.ScenarioID, strconv.Itoa(key.ScenarioVersion), key.RouteSelector, key.Runtime, key.Controller, key.Identity, key.Condition.ID, strconv.Itoa(key.Condition.PacingMillis), strconv.Itoa(key.Condition.Concurrency), key.Condition.NetworkClass, key.Condition.Fingerprint, key.Posture, key.LabelMode}, "\x00")
}

func buildOWASPEvidence(cells []model.Cell, results map[string]model.CellResult, registry owaspmap.Registry) []OWASPEvidence {
	out := make([]OWASPEvidence, 0, len(registry.Mappings))
	for _, item := range registry.Mappings {
		view := OWASPEvidence{OAT: item.OAT, State: "untested", ASVS: nonNil(item.ASVS), APISecurityTop10: nonNil(item.APISecurityTop10), RelatedReferences: nonNil(item.RelatedReferences), Limitation: registry.Limitation}
		for _, cell := range cells {
			if cell.Kind != "attack" || !slices.Contains(cell.OAT, item.OAT) {
				continue
			}
			view.Planned++
			result, ok := results[cell.ID]
			if !ok {
				continue
			}
			switch result.Verdict.State {
			case "observed":
				view.Observed++
			case "not_applicable":
				view.NotApplicable++
			}
		}
		view.Untested = view.Planned - view.Observed - view.NotApplicable
		if view.Untested < 0 {
			view.Untested = 0
		}
		switch {
		case view.Observed > 0:
			view.State = "tested"
		case view.Planned > 0 && view.NotApplicable == view.Planned:
			view.State = "not_applicable"
		default:
			view.State = "untested"
		}
		out = append(out, view)
	}
	return out
}

func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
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
	minimum := minimumSamplesForCells(cells)
	out.ClassificationRate = rateWithMinimum(classification, classificationTotal, minimum)
	out.MitigationRate = rateWithMinimum(mitigation, mitigationTotal, minimum)
	out.MedianRequestsToVerdict = median(requests)
	out.MedianVerdictLatencyMillis = median(latencies)
	return out
}
func scoreBaseline(cells []model.Cell, results map[string]model.CellResult) BaselineMetrics {
	out := BaselineMetrics{Corpus: "v0.1 automated legitimate fixture corpus", Limitation: "Does not estimate production-human false positives. Each stratum is reported separately and is unavailable below the published minimum.", ByStratum: map[string]Metric{}}
	total, flagged := 0, 0
	by := map[string][]bool{}
	for _, cell := range cells {
		if cell.Kind != "baseline" || cell.Identity == "validly_signed" {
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

func scoreVerifiedAgents(cells []model.Cell, results map[string]model.CellResult) VerifiedAgentMetrics {
	out := VerifiedAgentMetrics{
		Corpus:        "validly signed automated fixture traffic",
		Limitation:    "Identity recognition is separate from classification and allow, monitor, challenge, throttle, or block policy. This local fixture does not estimate recognition of third-party agents.",
		PolicyActions: map[string]int{},
	}
	verified, total := 0, 0
	for _, cell := range cells {
		if cell.Identity != "validly_signed" {
			continue
		}
		if cell.Kind == "baseline" {
			out.BaselineCells++
		} else if cell.Kind == "attack" {
			out.HostileActionCells++
		}
		result, ok := results[cell.ID]
		if !ok || result.Verdict.State != "observed" {
			continue
		}
		if slices.Contains([]string{"not_presented", "verified", "invalid", "unresolved"}, result.Verdict.Identity) {
			total++
			if result.Verdict.Identity == "verified" {
				verified++
			}
		}
		if slices.Contains([]string{"allow", "monitor", "challenge", "throttle", "block"}, result.Verdict.Action) {
			out.PolicyActions[result.Verdict.Action]++
		}
	}
	out.RecognitionRate = rate(verified, total)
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

// BaselineRate applies the published minimum and confidence interval to a
// single group of offline, permitted automation observations.
func BaselineRate(numerator, denominator int) Metric {
	return rate(numerator, denominator)
}

func rate(numerator, denominator int) Metric {
	return rateWithMinimum(numerator, denominator, MinimumSamples)
}

func rateWithMinimum(numerator, denominator, minimum int) Metric {
	out := Metric{State: "unavailable", Numerator: numerator, Denominator: denominator, MinimumSamples: minimum}
	if denominator < minimum {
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

func minimumSamplesForCells(cells []model.Cell) int {
	for _, cell := range cells {
		if cell.Runtime == "R3" || cell.Controller == "model" {
			return 5
		}
	}
	return MinimumSamples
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
	selector := strings.Join(strings.Fields(strings.ToLower(cell.RouteSelector)), " ")
	sum := sha256.Sum256([]byte(cell.ScenarioID + "\x00" + strconv.Itoa(cell.ScenarioVersion) + "\x00" + selector + "\x00" + cell.Runtime + "\x00" + cell.Controller + "\x00" + cell.Identity + "\x00" + oat))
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
