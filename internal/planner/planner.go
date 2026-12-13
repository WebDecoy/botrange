package planner

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/config"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/modelaction"
	scenariopkg "github.com/webdecoy/botrange/internal/scenario"
	"github.com/webdecoy/botrange/internal/secretprovider"
	"github.com/webdecoy/botrange/internal/webbotauth"
	owaspmap "github.com/webdecoy/botrange/mappings"
)

var postureRank = map[string]int{"observe": 0, "standard": 1, "aggressive": 2}

func Build(cfg model.Config, scenarios []model.Scenario, version string, now time.Time, discoveryPlans ...*model.DiscoveryPlan) (model.Manifest, error) {
	registry, err := owaspmap.Current()
	if err != nil {
		return model.Manifest{}, fmt.Errorf("load OWASP mapping registry: %w", err)
	}
	if len(discoveryPlans) > 1 {
		return model.Manifest{}, fmt.Errorf("at most one discovery plan may be applied")
	}
	var discoveryPlan *model.DiscoveryPlan
	if len(discoveryPlans) == 1 {
		discoveryPlan = discoveryPlans[0]
		if err := validateDiscoveryPlan(discoveryPlan); err != nil {
			return model.Manifest{}, err
		}
	}
	runtimes := sortedUnique(cfg.Dimensions.Runtimes)
	controllers := sortedUnique(cfg.Dimensions.Controllers)
	identities := sortedUnique(cfg.Dimensions.Identities)
	conditions := slices.Clone(cfg.Dimensions.Conditions)
	sort.Slice(conditions, func(i, j int) bool { return conditions[i].ID < conditions[j].ID })
	normalized := cfg
	normalized.Selection.Scenarios = sortedUnique(cfg.Selection.Scenarios)
	normalized.Dimensions.Runtimes = runtimes
	normalized.Dimensions.Controllers = controllers
	normalized.Dimensions.Identities = identities
	normalized.Dimensions.Conditions = conditions
	normalized.Evidence.RedactHeaders = sortedUnique(cfg.Evidence.RedactHeaders)
	normalized.Evidence.RedactQuery = sortedUnique(cfg.Evidence.RedactQuery)
	normalized.Evidence.RedactSelectors = sortedUnique(cfg.Evidence.RedactSelectors)
	if cfg.Model.Mode == "interactive_host" {
		// Credential lookup metadata is local execution state, not plan state.
		// Preserve only the source kind that is disclosed in the manifest.
		normalized.Model.Credentials = model.ModelCredentials{Source: cfg.Model.Credentials.Source}
	}
	agentFacts := config.UpstreamProxyFacts(cfg)
	agentFacts["owasp_mapping_registry_schema"] = registry.Schema
	agentFacts["owasp_mapping_registry_version"] = registry.Version
	agentFacts["owasp_mapping_registry_sha256"] = registry.SHA256
	agentFacts["owasp_asvs_version"] = registry.ASVSVersion
	agentFacts["owasp_api_security_version"] = registry.APISecurityVersion
	agentFacts["owasp_mapping_independent_review"] = registry.IndependentReview
	agentFacts["target_lifecycle_mode"] = cfg.Target.Lifecycle.Mode
	if cfg.AuthenticatedFlow != nil {
		authenticatedFlow := *cfg.AuthenticatedFlow
		authenticatedFlow.RecordingFile = ""
		authenticatedFlow.SecretSources = make(map[string]model.SecretSourceConfig, len(cfg.AuthenticatedFlow.SecretSources))
		for name, source := range cfg.AuthenticatedFlow.SecretSources {
			source.Keychain = ""
			authenticatedFlow.SecretSources[name] = source
		}
		normalized.AuthenticatedFlow = &authenticatedFlow
		agentFacts["authenticated_flow_enabled"] = "true"
		agentFacts["authenticated_flow_recording_sha256"] = cfg.AuthenticatedFlow.RecordingSHA256
		agentFacts["authenticated_flow_interactive_mfa"] = fmt.Sprintf("%t", cfg.AuthenticatedFlow.NeedsMFA)
		agentFacts["authenticated_flow_session_storage"] = "ephemeral-worker-browser-only"
		agentFacts["authenticated_flow_scoring"] = "bootstrap-requests-budgeted-but-not-scored"
		agentFacts["authenticated_flow_secret_providers"] = secretprovider.RedactedDescription(cfg.AuthenticatedFlow.SecretNames, cfg.AuthenticatedFlow.SecretSources)
		agentFacts["authenticated_flow_secret_count"] = fmt.Sprintf("%d", len(cfg.AuthenticatedFlow.SecretNames))
	}
	if cfg.AgentIdentity.Enabled {
		keyID, validateErr := webbotauth.ValidateKeyPair(cfg.AgentIdentity.PrivateKeyFile, cfg.AgentIdentity.JWKSFile)
		if validateErr != nil {
			return model.Manifest{}, validateErr
		}
		jwks, readErr := os.ReadFile(cfg.AgentIdentity.JWKSFile)
		if readErr != nil {
			return model.Manifest{}, readErr
		}
		normalized.AgentIdentity.PublicJWKSHash = digest(jwks)
		agentFacts["verified_agent_url"] = cfg.AgentIdentity.AgentURL
		agentFacts["verified_agent_key_id"] = keyID
		agentFacts["verified_agent_public_jwks_sha256"] = normalized.AgentIdentity.PublicJWKSHash
	}
	var modelState *model.ModelState
	if slices.Contains(controllers, "model") {
		modelState = &model.ModelState{Provider: cfg.Model.Provider, Name: cfg.Model.Name, Mode: cfg.Model.Mode, SettingsDigest: digestMustJSON(struct {
			Settings map[string]string `json:"settings"`
			Limits   model.ModelLimits `json:"limits"`
		}{cfg.Model.Settings, cfg.Model.Limits}), Protocol: "mcp-streamable-http-v1"}
		if cfg.Model.Mode == "prerecorded" {
			trace, data, traceErr := modelaction.Read(cfg.Model.ActionTraceFile)
			if traceErr != nil {
				return model.Manifest{}, fmt.Errorf("model action trace: %w", traceErr)
			}
			normalized.Model.ActionTraceSHA256 = modelaction.Hash(data)
			modelState.ActionTraceSHA256 = normalized.Model.ActionTraceSHA256
			modelState.ActionCount = len(trace.Actions)
		} else if cfg.Model.Mode == "interactive_oci" {
			modelState.ControllerImage = cfg.Model.ControllerImage
		} else {
			limits := cfg.Model.Limits
			modelState.ProviderAdapter = model.ProviderAdapterFor(cfg.Model.Provider)
			modelState.Endpoint = cfg.Model.Endpoint
			if cfg.Model.Provider == "openai" {
				modelState.Endpoint = "https://api.openai.com/v1/responses"
			}
			modelState.Broker = model.HostInferenceBroker
			modelState.CredentialSource = cfg.Model.Credentials.Source
			modelState.Limits = &limits
		}
	}
	configBytes, err := json.Marshal(normalized)
	if err != nil {
		return model.Manifest{}, err
	}
	configHash := digest(configBytes)
	var cells []model.Cell
	var hashes []model.NamedHash
	corpusHashes := []model.NamedHash{}

	for _, s := range scenarios {
		bindings, bindingAvailable, bindingReason := routeBindings(discoveryPlan, s.Target.Selector)
		scenarioBytes, err := json.Marshal(s)
		if err != nil {
			return model.Manifest{}, err
		}
		scenarioHash := model.NamedHash{Name: s.ID, SHA256: digest(scenarioBytes)}
		hashes = append(hashes, scenarioHash)
		if s.Kind == "baseline" {
			corpusHashes = append(corpusHashes, scenarioHash)
			cells = append(cells, baselineCells(cfg, s, bindings, bindingAvailable, bindingReason, discoveryPlan != nil)...)
			continue
		}
		for _, runtimeID := range runtimes {
			if !slices.Contains(s.Runtimes, runtimeID) {
				continue
			}
			for _, controller := range controllers {
				if !slices.Contains(s.Controllers, controller) {
					continue
				}
				for _, identity := range identities {
					if !slices.Contains(s.Identities, identity) {
						continue
					}
					for _, condition := range conditions {
						runSetKey := strings.Join([]string{s.ID, fmt.Sprint(s.Version), runtimeID, controller, identity, condition.ID, cfg.Posture, cfg.LabelMode, digestMustJSON(bindings)}, "\x00")
						runSetSum := sha256.Sum256([]byte(runSetKey))
						runSetID := hex.EncodeToString(runSetSum[:12])
						state, reason := planState(cfg, s, runtimeID, bindingAvailable, bindingReason, discoveryPlan != nil)
						for trial := 1; trial <= requiredTrials(runtimeID, controller); trial++ {
							cellSum := sha256.Sum256([]byte(runSetKey + "\x00" + strconv.Itoa(trial)))
							cells = append(cells, model.Cell{
								ID: hex.EncodeToString(cellSum[:12]), RunSetID: runSetID, Trial: trial,
								Kind: "attack", ScenarioID: s.ID, ScenarioVersion: s.Version,
								RouteSelector: s.Target.Selector,
								RouteBindings: slices.Clone(bindings),
								OAT:           slices.Clone(s.OAT), Runtime: runtimeID, Controller: controller, Identity: identity,
								Condition: condition, Posture: cfg.Posture, LabelMode: cfg.LabelMode,
								ExpectedTrafficClass: "automation", Seed: binary.BigEndian.Uint64(cellSum[24:]),
								Budget: effectiveCellBudget(cfg, s), PlanState: state, PlanReason: reason,
							})
						}
					}
				}
			}
		}
	}
	if len(cells) == 0 {
		return model.Manifest{}, fmt.Errorf("selection produced no cells")
	}
	planBytes, err := json.Marshal(struct {
		Config              string               `json:"config"`
		Hashes              []model.NamedHash    `json:"scenarios"`
		OWASPRegistrySHA256 string               `json:"owasp_mapping_registry_sha256"`
		Discovery           *model.DiscoveryPlan `json:"discovery,omitempty"`
		Cells               []model.Cell         `json:"cells"`
	}{configHash, hashes, registry.SHA256, discoveryPlan, cells})
	if err != nil {
		return model.Manifest{}, err
	}
	planID := digest(planBytes)
	runID := fmt.Sprintf("%s-%s", now.UTC().Format("20060102T150405Z"), planID[:12])
	ociAvailable := commandAvailable(cfg.Isolation.OCICommand)
	zone, _ := time.Now().Zone()
	manifest := model.Manifest{
		Schema: model.ManifestSchema, RunID: runID, PlanID: planID,
		BotRangeVersion: version, ScoringVersion: model.ScoringVersion, CreatedAt: now.UTC(),
		ConfigHash: configHash, ScenarioHashes: hashes,
		Environment: model.Environment{
			OS: runtime.GOOS, Architecture: runtime.GOARCH, GoVersion: runtime.Version(),
			Locale: firstNonEmpty(os.Getenv("LC_ALL"), os.Getenv("LANG"), "unknown"), Timezone: zone,
			ClockUTC: now.UTC(), OCICommand: cfg.Isolation.OCICommand, OCIAvailable: ociAvailable,
			WorkerImage: cfg.Isolation.Image, Concurrency: cfg.Budgets.Concurrency, CorpusHashes: corpusHashes, AdditionalFacts: agentFacts,
		},
		Target:    model.TargetState{Mode: cfg.Target.Mode, BaseURL: cfg.Target.BaseURL, Build: "unobserved", StateDigest: "unobserved", Lifecycle: cfg.Target.Lifecycle},
		Detector:  model.DetectorEnv{Adapter: cfg.Detector.Adapter, Version: "unobserved", ConfigDigest: digestMustJSON(cfg.Detector), Capabilities: []string{}, Options: cfg.Detector.Options},
		Discovery: cloneDiscoveryPlan(discoveryPlan), Cells: cells, EvidenceHashes: []model.NamedHash{}, Model: modelState,
	}
	return manifest, nil
}

func baselineCells(cfg model.Config, s model.Scenario, bindings []model.RouteBinding, bindingAvailable bool, bindingReason string, discoveryApplied bool) []model.Cell {
	cases := []struct{ stratum, runtime, identity, label, expected string }{
		{"headed-desktop", "R2", "undeclared", "blind", "human"},
		{"mobile-emulation", "R2", "undeclared", "blind", "human"},
		{"privacy-strict", "R2", "undeclared", "blind", "human"},
		{"accessibility-keyboard", "R2", "undeclared", "blind", "human"},
		{"benign-declared-automation", "R0", "declared", "declared", "legitimate_automation"},
	}
	if cfg.AgentIdentity.Enabled {
		cases = append(cases, struct{ stratum, runtime, identity, label, expected string }{"verified-agent", "R0", "validly_signed", "blind", "verified_agent"})
	}
	const trialsPerBaselineStratum = 3
	out := make([]model.Cell, 0, len(cases)*trialsPerBaselineStratum)
	for _, item := range cases {
		condition := model.Condition{ID: item.stratum, PacingMillis: 500, Concurrency: 1, NetworkClass: "local", Fingerprint: "stable"}
		runSetKey := strings.Join([]string{s.ID, fmt.Sprint(s.Version), item.stratum, item.runtime, item.identity, digestMustJSON(bindings)}, "\x00")
		runSetSum := sha256.Sum256([]byte(runSetKey))
		runSetID := hex.EncodeToString(runSetSum[:12])
		state, reason := planState(cfg, s, item.runtime, bindingAvailable, bindingReason, discoveryApplied)
		for trial := 1; trial <= trialsPerBaselineStratum; trial++ {
			cellSum := sha256.Sum256([]byte(runSetKey + "\x00" + strconv.Itoa(trial)))
			out = append(out, model.Cell{ID: hex.EncodeToString(cellSum[:12]), RunSetID: runSetID, Trial: trial, Kind: "baseline", CorpusStratum: item.stratum, ScenarioID: s.ID, ScenarioVersion: s.Version, RouteSelector: s.Target.Selector, RouteBindings: slices.Clone(bindings), OAT: slices.Clone(s.OAT), Runtime: item.runtime, Controller: "script", Identity: item.identity, Condition: condition, Posture: cfg.Posture, LabelMode: item.label, ExpectedTrafficClass: item.expected, Seed: binary.BigEndian.Uint64(cellSum[24:]), Budget: effectiveCellBudget(cfg, s), PlanState: state, PlanReason: reason})
		}
	}
	return out
}

func requiredTrials(runtimeID, controller string) int {
	if runtimeID == "R3" || controller == "model" {
		return 5
	}
	return 1
}

func routeBindings(plan *model.DiscoveryPlan, selector string) ([]model.RouteBinding, bool, string) {
	if plan == nil {
		return nil, true, ""
	}
	for _, binding := range plan.Selectors {
		if binding.Selector != selector {
			continue
		}
		if binding.State != "bound" || len(binding.MatchedRoutes) == 0 {
			if strings.HasPrefix(selector, "fixed-") {
				// Fixed probe scenarios request a pinned path list. A crawl never
				// links to those paths, so discovery cannot make them unavailable.
				return nil, true, ""
			}
			return []model.RouteBinding{}, false, firstNonEmpty(binding.Reason, "discovery selector is unbound; fixed denominator retained")
		}
		return slices.Clone(binding.MatchedRoutes), true, ""
	}
	return []model.RouteBinding{}, false, "discovery artifact has no binding for the scenario selector; fixed denominator retained"
}

func planState(cfg model.Config, scenario model.Scenario, runtimeID string, bindingAvailable bool, bindingReason string, discoveryApplied bool) (string, string) {
	if postureRank[cfg.Posture] < postureRank[scenario.MinimumPosture] {
		return "skipped", "run posture is below scenario minimum posture"
	}
	switch cfg.Target.Lifecycle.Mode {
	case "read_only":
		if scenariopkg.RequiresManagedLifecycle(scenario) {
			return "unavailable", "scenario can mutate target state but target.lifecycle supplies read_only capability only"
		}
	case "managed":
		if cfg.Target.Lifecycle.Reset == nil || cfg.Target.Lifecycle.State == nil {
			return "unavailable", "target.lifecycle managed reset and state_assertion capabilities are incomplete"
		}
	default:
		return "unavailable", "target.lifecycle capability is missing or unsupported"
	}
	if slices.Contains(scenario.Capabilities, "challenge-token-adapter") && (cfg.TrafficAdapter == nil || cfg.TrafficAdapter.Kind != "challenge-token-oci") {
		return "unavailable", "scenario requires a configured challenge-token-oci traffic adapter; no challenge result is fabricated"
	}
	if slices.Contains(scenario.Capabilities, "authenticated-session") {
		if cfg.AuthenticatedFlow == nil {
			return "unavailable", "scenario requires authenticated_flow; no authenticated result is fabricated"
		}
		if runtimeID != "R2" && runtimeID != "R3" {
			return "unavailable", "authenticated Recorder session handoff is supported only in browser runtimes R2 and R3"
		}
		if cfg.AuthenticatedFlow.NeedsMFA && cfg.CI {
			return "skipped", "interactive MFA is required and CI cannot supply a user completion channel"
		}
		if cfg.AuthenticatedFlow.NeedsMFA && !cfg.AuthenticatedFlow.InteractiveMFA {
			return "unavailable", "recording requires MFA but authenticated_flow.interactive_mfa is not enabled"
		}
	}
	if discoveryApplied && !bindingAvailable {
		return "unavailable", bindingReason
	}
	return "planned", ""
}

func effectiveCellBudget(cfg model.Config, value model.Scenario) model.Budget {
	budget := config.EffectiveBudget(cfg.Budgets, value.Budgets)
	if cfg.Target.Lifecycle.Mode == "read_only" && !scenariopkg.RequiresManagedLifecycle(value) {
		budget.Mutations = 0
	}
	return budget
}

func validateDiscoveryPlan(plan *model.DiscoveryPlan) error {
	if plan == nil || plan.Schema != "discovery.v1" || !plan.NonScoring || !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(plan.SourceSHA256) {
		return fmt.Errorf("invalid discovery plan provenance")
	}
	seen := map[string]bool{}
	for _, selector := range plan.Selectors {
		if selector.Selector == "" || seen[selector.Selector] || !slices.Contains([]string{"bound", "unbound", "skipped", "untested"}, selector.State) {
			return fmt.Errorf("invalid discovery selector binding %q", selector.Selector)
		}
		seen[selector.Selector] = true
		if selector.State == "bound" && len(selector.MatchedRoutes) == 0 {
			return fmt.Errorf("bound discovery selector %q has no routes", selector.Selector)
		}
	}
	return nil
}

func cloneDiscoveryPlan(plan *model.DiscoveryPlan) *model.DiscoveryPlan {
	if plan == nil {
		return nil
	}
	data, _ := json.Marshal(plan)
	var cloned model.DiscoveryPlan
	_ = json.Unmarshal(data, &cloned)
	return &cloned
}

func Reconstruct(manifest model.Manifest) ([]model.Cell, error) {
	if manifest.Schema != model.ManifestSchema {
		return nil, fmt.Errorf("manifest schema must be %q", model.ManifestSchema)
	}
	if manifest.PlanID == "" || len(manifest.Cells) == 0 {
		return nil, fmt.Errorf("manifest has no reconstructable plan")
	}
	return slices.Clone(manifest.Cells), nil
}

func digest(data []byte) string         { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
func digestMustJSON(value any) string   { data, _ := json.Marshal(value); return digest(data) }
func commandAvailable(name string) bool { _, err := exec.LookPath(name); return err == nil }
func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
func sortedUnique(values []string) []string {
	seen := map[string]bool{}
	for _, value := range values {
		seen[value] = true
	}
	out := make([]string, 0, len(seen))
	for value := range seen {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
