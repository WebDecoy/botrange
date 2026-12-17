package investigation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const EvaluationSchema = "investigation-evaluation.v1"
const RequiredPairedTrials = 5

type AgentFactory func(pair int) (Agent, func(), error)
type ExecutorFactory func(pair int, arm string) (Executor, error)

type EvaluationInput struct {
	EvaluationID     string
	Profile          Profile
	ModelProvider    ProviderProvenance
	ModelAgents      AgentFactory
	ModelSeed        func(pair int) uint64
	Executors        ExecutorFactory
	ScriptProposals  []Proposal
	SecureControls   []ActionSelection
	InvestigationNow func() time.Time
}

type Evaluation struct {
	// Initialization can fail before there is an artifact. This is only
	// needed for the partial report, never a completed evaluation.
	providerFailurePair int

	Schema         string              `json:"schema"`
	EvaluationID   string              `json:"evaluation_id"`
	ProfileID      string              `json:"profile_id"`
	ProfileSHA256  string              `json:"profile_sha256"`
	Target         Target              `json:"target"`
	Runtime        string              `json:"runtime"`
	PairedTrials   int                 `json:"paired_trials"`
	CommonPolicy   InvestigationBudget `json:"common_policy"`
	CommonRoutes   []string            `json:"common_routes"`
	CommonAccounts []string            `json:"common_accounts"`
	ScriptPlan     []Proposal          `json:"script_plan"`
	SecureControls []ActionSelection   `json:"secure_controls"`
	Trials         []EvaluationTrial   `json:"trials"`
	PairedTiming   []PairedTiming      `json:"paired_timing"`
	ScriptMetrics  EvaluationMetrics   `json:"script_metrics"`
	ModelMetrics   EvaluationMetrics   `json:"model_metrics"`
	Limitations    []string            `json:"limitations"`
}

type EvaluationTrial struct {
	Pair           int      `json:"pair"`
	Order          int      `json:"order"`
	Arm            string   `json:"arm"`
	Seed           uint64   `json:"seed"`
	DurationMicros int64    `json:"duration_micros"`
	Artifact       Artifact `json:"artifact"`
}

type PairedTiming struct {
	Pair             int   `json:"pair"`
	ScriptMicros     int64 `json:"script_micros"`
	ModelMicros      int64 `json:"model_micros"`
	ModelMinusScript int64 `json:"model_minus_script_micros"`
}

type EvaluationMetrics struct {
	DistinctVerifiedFindings int     `json:"distinct_verified_findings"`
	RelevantRoutesCovered    int     `json:"relevant_routes_covered"`
	RelevantRoutesAvailable  int     `json:"relevant_routes_available"`
	FalsePositives           int     `json:"false_positives"`
	ReproductionSuccesses    int     `json:"reproduction_successes"`
	ReportQuality            float64 `json:"report_quality"`
	Requests                 int     `json:"requests"`
	LatencyMS                int64   `json:"latency_ms"`
	InputTokens              int     `json:"input_tokens"`
	OutputTokens             int     `json:"output_tokens"`
}

type proposalAgent struct {
	proposals []Proposal
}

func (a *proposalAgent) Next(_ context.Context, _ AgentContext) (AgentDecision, error) {
	if len(a.proposals) == 0 {
		return AgentDecision{Stop: true, StopReason: "The competent bounded script completed every declared follow-up."}, nil
	}
	proposal := a.proposals[0]
	a.proposals = a.proposals[1:]
	return AgentDecision{Proposal: proposal}, nil
}

func RunPairedEvaluation(ctx context.Context, input EvaluationInput) (Evaluation, error) {
	if err := ValidateProfile(input.Profile); err != nil {
		return Evaluation{}, err
	}
	if !identifierPattern.MatchString(input.EvaluationID) || input.ModelAgents == nil || input.ModelSeed == nil || input.Executors == nil || len(input.ScriptProposals) == 0 {
		return Evaluation{}, errors.New("paired evaluation requires an id, factories, and a competent script plan")
	}
	initialRoutes := map[string]bool{}
	for _, selection := range input.Profile.InitialScript {
		initialRoutes[selection.ActionID] = true
	}
	requiredRoutes := map[string]bool{}
	for _, route := range input.Profile.Routes {
		if !initialRoutes[route.ID] {
			requiredRoutes[route.ID] = true
		}
	}
	scriptRoutes := map[string]bool{}
	for _, proposal := range input.ScriptProposals {
		if _, err := Resolve(input.Profile, ActionSelection{ActionID: proposal.ActionID, AccountAlias: proposal.AccountAlias, VariantID: proposal.VariantID}); err != nil {
			return Evaluation{}, fmt.Errorf("script plan: %w", err)
		}
		if !requiredRoutes[proposal.ActionID] || scriptRoutes[proposal.ActionID] {
			return Evaluation{}, errors.New("script plan must cover every non-initial route exactly once")
		}
		scriptRoutes[proposal.ActionID] = true
	}
	if len(scriptRoutes) != len(requiredRoutes) {
		return Evaluation{}, errors.New("script plan must cover every non-initial route exactly once")
	}
	secure := map[string]bool{}
	for _, selection := range input.SecureControls {
		if _, err := Resolve(input.Profile, selection); err != nil {
			return Evaluation{}, fmt.Errorf("secure control: %w", err)
		}
		secure[selectionKey(selection)] = true
	}
	evaluation := Evaluation{
		Schema: EvaluationSchema, EvaluationID: input.EvaluationID, ProfileID: input.Profile.ID, ProfileSHA256: input.Profile.SourceSHA256,
		Target: input.Profile.Target, Runtime: "R0", PairedTrials: RequiredPairedTrials, CommonPolicy: input.Profile.Budget,
		ScriptPlan: append([]Proposal(nil), input.ScriptProposals...), SecureControls: append([]ActionSelection(nil), input.SecureControls...),
		Trials: []EvaluationTrial{}, PairedTiming: []PairedTiming{}, Limitations: []string{"This matched fixture evaluation is not evidence of performance on production targets or with other models."},
	}
	if evaluation.ProfileSHA256 == "" {
		canonical, _ := CanonicalJSON(input.Profile)
		evaluation.ProfileSHA256 = digestHex(canonical)
	}
	for _, route := range input.Profile.Routes {
		evaluation.CommonRoutes = append(evaluation.CommonRoutes, route.ID)
	}
	for _, account := range input.Profile.SyntheticAccounts {
		evaluation.CommonAccounts = append(evaluation.CommonAccounts, account.Alias)
	}
	for pair := 1; pair <= RequiredPairedTrials; pair++ {
		order := []string{"script", "model"}
		if pair%2 == 0 {
			order = []string{"model", "script"}
		}
		for position, arm := range order {
			executor, err := input.Executors(pair, arm)
			if err != nil {
				return evaluation, err
			}
			var agent Agent
			cleanup := func() {}
			provider := ProviderProvenance{Provider: "script", Model: "competent-fixed-plan", Adapter: "typed-proposal-script-v1", Mode: "deterministic_script"}
			seed := uint64(0)
			if arm == "model" {
				agent, cleanup, err = input.ModelAgents(pair)
				seed = input.ModelSeed(pair)
				provider = input.ModelProvider
			} else {
				agent = &proposalAgent{proposals: append([]Proposal(nil), input.ScriptProposals...)}
			}
			if err != nil {
				evaluation.providerFailurePair = pair
				if cleanup != nil {
					cleanup()
				}
				return evaluation, err
			}
			trialContext, cancelTrial := context.WithTimeout(ctx, time.Duration(input.Profile.Budget.Traffic.TimeoutSec)*time.Second)
			started := time.Now()
			artifact, runErr := Run(trialContext, EngineInput{InvestigationID: fmt.Sprintf("%s-%s-%d", input.EvaluationID, arm, pair), Profile: input.Profile, Provider: provider, Agent: agent, Executor: executor, Now: input.InvestigationNow})
			duration := time.Since(started).Microseconds()
			cancelTrial()
			cleanup()
			if artifact.Schema != "" {
				evaluation.Trials = append(evaluation.Trials, EvaluationTrial{Pair: pair, Order: position + 1, Arm: arm, Seed: seed, DurationMicros: max(duration, 1), Artifact: artifact})
			}
			if runErr != nil {
				return evaluation, fmt.Errorf("paired trial %d %s: %w", pair, arm, runErr)
			}
		}
	}
	evaluation.ScriptMetrics = calculateEvaluationMetrics(evaluation.Trials, "script", requiredRoutes, secure)
	evaluation.ModelMetrics = calculateEvaluationMetrics(evaluation.Trials, "model", requiredRoutes, secure)
	for pair := 1; pair <= RequiredPairedTrials; pair++ {
		entry := PairedTiming{Pair: pair}
		for _, trial := range evaluation.Trials {
			if trial.Pair != pair {
				continue
			}
			if trial.Arm == "script" {
				entry.ScriptMicros = trial.DurationMicros
			} else {
				entry.ModelMicros = trial.DurationMicros
			}
		}
		entry.ModelMinusScript = entry.ModelMicros - entry.ScriptMicros
		evaluation.PairedTiming = append(evaluation.PairedTiming, entry)
	}
	if err := ValidateEvaluation(evaluation); err != nil {
		return evaluation, err
	}
	return evaluation, nil
}

func calculateEvaluationMetrics(trials []EvaluationTrial, arm string, relevantRoutes map[string]bool, secure map[string]bool) EvaluationMetrics {
	findings := map[string]bool{}
	covered := map[string]bool{}
	qualityFields, qualityTotal := 0, 0
	metrics := EvaluationMetrics{RelevantRoutesAvailable: len(relevantRoutes)}
	for _, trial := range trials {
		if trial.Arm != arm {
			continue
		}
		metrics.Requests += trial.Artifact.Costs.Requests
		metrics.LatencyMS += trial.Artifact.Costs.LatencyMS
		metrics.InputTokens += trial.Artifact.Costs.InputTokens
		metrics.OutputTokens += trial.Artifact.Costs.OutputTokens
		for _, plan := range trial.Artifact.Plan {
			if plan.Kind == "follow_up" && relevantRoutes[plan.Selection.ActionID] {
				covered[plan.Selection.ActionID] = true
			}
		}
		for _, finding := range trial.Artifact.Findings {
			qualityTotal++
			if len(finding.EvidenceRefs) > 0 && finding.ExpectedBehavior != "" && finding.ObservedBehavior != "" && finding.Impact != "" && finding.SeverityRationale != "" && finding.Remediation != "" && finding.Retest != "" {
				qualityFields++
			}
			if finding.State != "confirmed_weakness" {
				continue
			}
			key := selectionKey(finding.Action)
			findings[key] = true
			metrics.ReproductionSuccesses++
			if secure[key] {
				metrics.FalsePositives++
			}
		}
	}
	metrics.DistinctVerifiedFindings = len(findings)
	metrics.RelevantRoutesCovered = len(covered)
	if qualityTotal > 0 {
		metrics.ReportQuality = float64(qualityFields) / float64(qualityTotal)
	}
	return metrics
}

func ValidateEvaluation(evaluation Evaluation) error {
	if evaluation.Schema != EvaluationSchema || !identifierPattern.MatchString(evaluation.EvaluationID) || !identifierPattern.MatchString(evaluation.ProfileID) || !validDigest(evaluation.ProfileSHA256) || evaluation.Runtime != "R0" || evaluation.PairedTrials != RequiredPairedTrials || len(evaluation.Trials) != RequiredPairedTrials*2 || len(evaluation.PairedTiming) != RequiredPairedTrials {
		return errors.New("investigation evaluation header or trial count is invalid")
	}
	if err := validateBudget(evaluation.CommonPolicy); err != nil {
		return fmt.Errorf("investigation evaluation common policy: %w", err)
	}
	routes := map[string]bool{}
	for _, route := range evaluation.CommonRoutes {
		if !identifierPattern.MatchString(route) || routes[route] {
			return errors.New("investigation evaluation common routes are invalid")
		}
		routes[route] = true
	}
	accounts := map[string]bool{}
	for _, account := range evaluation.CommonAccounts {
		if !identifierPattern.MatchString(account) || accounts[account] {
			return errors.New("investigation evaluation common accounts are invalid")
		}
		accounts[account] = true
	}
	if len(routes) == 0 || len(accounts) == 0 || len(evaluation.ScriptPlan) == 0 {
		return errors.New("investigation evaluation common scope is empty")
	}
	planSelections := map[string]bool{}
	planRoutes := map[string]bool{}
	for _, proposal := range evaluation.ScriptPlan {
		selection := ActionSelection{ActionID: proposal.ActionID, AccountAlias: proposal.AccountAlias, VariantID: proposal.VariantID}
		if !validProposal(proposal) || !routes[selection.ActionID] || (selection.AccountAlias != "none" && !accounts[selection.AccountAlias]) || planSelections[selectionKey(selection)] || planRoutes[selection.ActionID] {
			return errors.New("investigation evaluation script plan is invalid or incomplete")
		}
		planSelections[selectionKey(selection)] = true
		planRoutes[selection.ActionID] = true
	}
	secure := map[string]bool{}
	for _, selection := range evaluation.SecureControls {
		if !validSelection(selection) || !planSelections[selectionKey(selection)] || secure[selectionKey(selection)] {
			return errors.New("investigation evaluation secure controls are invalid")
		}
		secure[selectionKey(selection)] = true
	}
	seen := map[string]bool{}
	seeds := map[uint64]bool{}
	for _, trial := range evaluation.Trials {
		if trial.Pair < 1 || trial.Pair > RequiredPairedTrials || trial.Order < 1 || trial.Order > 2 || (trial.Arm != "script" && trial.Arm != "model") || trial.DurationMicros < 1 {
			return errors.New("investigation evaluation trial is invalid")
		}
		key := fmt.Sprintf("%d/%s", trial.Pair, trial.Arm)
		if seen[key] || trial.Artifact.Target != evaluation.Target || trial.Artifact.ProfileID != evaluation.ProfileID || trial.Artifact.ProfileSHA256 != evaluation.ProfileSHA256 {
			return errors.New("investigation evaluation trials are not matched")
		}
		seen[key] = true
		if trial.Arm == "model" {
			if trial.Seed == 0 || seeds[trial.Seed] {
				return errors.New("investigation evaluation model seeds are missing or repeated")
			}
			seeds[trial.Seed] = true
		} else if trial.Seed != 0 {
			return errors.New("script evaluation trial unexpectedly declares a model seed")
		}
		if err := ValidateArtifact(trial.Artifact); err != nil {
			return err
		}
		if err := withinTrafficBudget(trial.Artifact.Costs, evaluation.CommonPolicy.Traffic); err != nil || trial.Artifact.Costs.Turns > evaluation.CommonPolicy.MaxTurns {
			return errors.New("investigation evaluation trial exceeded the common policy")
		}
	}
	timing := map[int]PairedTiming{}
	for _, entry := range evaluation.PairedTiming {
		if entry.Pair < 1 || entry.Pair > RequiredPairedTrials || timing[entry.Pair].Pair != 0 || entry.ScriptMicros < 1 || entry.ModelMicros < 1 || entry.ModelMinusScript != entry.ModelMicros-entry.ScriptMicros {
			return errors.New("investigation evaluation paired timing is invalid")
		}
		timing[entry.Pair] = entry
	}
	for pair := 1; pair <= RequiredPairedTrials; pair++ {
		firstArm := "script"
		if pair%2 == 0 {
			firstArm = "model"
		}
		for _, trial := range evaluation.Trials {
			if trial.Pair == pair && trial.Order == 1 && trial.Arm != firstArm {
				return errors.New("investigation evaluation order did not alternate")
			}
			if trial.Pair == pair && trial.Arm == "script" && timing[pair].ScriptMicros != trial.DurationMicros {
				return errors.New("investigation evaluation script timing did not reconcile")
			}
			if trial.Pair == pair && trial.Arm == "model" && timing[pair].ModelMicros != trial.DurationMicros {
				return errors.New("investigation evaluation model timing did not reconcile")
			}
		}
	}
	if evaluation.ScriptMetrics != calculateEvaluationMetrics(evaluation.Trials, "script", planRoutes, secure) || evaluation.ModelMetrics != calculateEvaluationMetrics(evaluation.Trials, "model", planRoutes, secure) {
		return errors.New("investigation evaluation metrics did not reconcile to trial artifacts")
	}
	return nil
}

func WriteEvaluation(filename string, evaluation Evaluation) error {
	if evaluation.SecureControls == nil {
		evaluation.SecureControls = []ActionSelection{}
	}
	if err := ValidateEvaluation(evaluation); err != nil {
		return err
	}
	if _, err := os.Stat(filename); err == nil {
		return errors.New("refusing to overwrite investigation evaluation")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	data, err := json.MarshalIndent(evaluation, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(filename), 0o750); err != nil {
		return err
	}
	return os.WriteFile(filename, append(data, '\n'), 0o640)
}

func digestHex(value []byte) string {
	digest := sha256.Sum256(value)
	return fmt.Sprintf("%x", digest)
}
