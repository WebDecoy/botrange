package planner

import (
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/scenario"
	"github.com/webdecoy/botrange/internal/webbotauth"
)

func TestPlanDeterministicAcrossDimensionOrder(t *testing.T) {
	all, err := scenario.LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := scenario.Select(all, []string{"oat-011-catalog-scraping", "oat-018-footprinting"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.Selection.Scenarios = []string{"oat-018-footprinting", "oat-011-catalog-scraping"}
	first, err := Build(cfg, selected, "test", time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Dimensions.Runtimes = []string{"R2", "R0", "R1"}
	cfg.Dimensions.Identities = []string{"declared", "undeclared"}
	second, err := Build(cfg, selected, "test", time.Unix(200, 0))
	if err != nil {
		t.Fatal(err)
	}
	if first.PlanID != second.PlanID {
		t.Fatalf("plan IDs differ: %s != %s", first.PlanID, second.PlanID)
	}
	if !reflect.DeepEqual(first.Cells, second.Cells) {
		t.Fatal("cells differ")
	}
	if first.RunID == second.RunID {
		t.Fatal("run IDs should retain execution time while plan stays stable")
	}
}

func TestR3AndModelStrataExpandToFiveDistinctDeterministicTrials(t *testing.T) {
	all, err := scenario.LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := scenario.Select(all, []string{"oat-011-catalog-scraping"})
	if err != nil {
		t.Fatal(err)
	}
	assertFive := func(t *testing.T, cfg model.Config) {
		t.Helper()
		first, err := Build(cfg, selected, "test", time.Unix(100, 0))
		if err != nil {
			t.Fatal(err)
		}
		second, err := Build(cfg, selected, "test", time.Unix(200, 0))
		if err != nil {
			t.Fatal(err)
		}
		if first.PlanID != second.PlanID || !reflect.DeepEqual(first.Cells, second.Cells) {
			t.Fatal("repeated-trial expansion was not deterministic")
		}
		if len(first.Cells) != 5 {
			t.Fatalf("cells=%d want=5", len(first.Cells))
		}
		runSet := first.Cells[0].RunSetID
		ids, seeds := map[string]bool{}, map[uint64]bool{}
		for index, cell := range first.Cells {
			if cell.RunSetID != runSet || len(runSet) != 24 || cell.Trial != index+1 {
				t.Fatalf("invalid run-set identity: %+v", cell)
			}
			ids[cell.ID] = true
			seeds[cell.Seed] = true
		}
		if len(ids) != 5 || len(seeds) != 5 {
			t.Fatalf("trials reused cell IDs or seeds: ids=%d seeds=%d", len(ids), len(seeds))
		}
	}
	t.Run("R3", func(t *testing.T) {
		cfg := testConfig()
		cfg.Dimensions.Runtimes = []string{"R3"}
		cfg.Dimensions.Controllers = []string{"script"}
		cfg.Dimensions.Identities = []string{"undeclared"}
		assertFive(t, cfg)
	})
	t.Run("model", func(t *testing.T) {
		cfg := testConfig()
		cfg.Dimensions.Runtimes = []string{"R0"}
		cfg.Dimensions.Controllers = []string{"model"}
		cfg.Dimensions.Identities = []string{"undeclared"}
		cfg.Model = model.ModelConfig{Provider: "fixture", Name: "local-mcp-fixture", Mode: "prerecorded", ActionTraceFile: filepath.Join("..", "..", "testdata", "model-actions-oat011.json")}
		assertFive(t, cfg)
	})
	t.Run("interactive-model", func(t *testing.T) {
		cfg := testConfig()
		cfg.Dimensions.Runtimes = []string{"R0"}
		cfg.Dimensions.Controllers = []string{"model"}
		cfg.Dimensions.Identities = []string{"undeclared"}
		cfg.Model = model.ModelConfig{Provider: "fixture", Name: "feedback-controller", Mode: "interactive_oci", ControllerImage: "sha256:" + strings.Repeat("a", 64)}
		assertFive(t, cfg)
		manifest, err := Build(cfg, selected, "test", time.Unix(100, 0))
		if err != nil {
			t.Fatal(err)
		}
		if manifest.Model == nil || manifest.Model.Mode != "interactive_oci" || manifest.Model.ControllerImage != cfg.Model.ControllerImage || manifest.Model.Protocol != "mcp-streamable-http-v1" || manifest.Model.ActionTraceSHA256 != "" || manifest.Model.ActionCount != 0 {
			t.Fatalf("interactive model provenance is incomplete or misleading: %+v", manifest.Model)
		}
	})
	t.Run("interactive-host", func(t *testing.T) {
		cfg := testConfig()
		cfg.Dimensions.Runtimes = []string{"R0"}
		cfg.Dimensions.Controllers = []string{"model"}
		cfg.Dimensions.Identities = []string{"undeclared"}
		limits := model.ModelLimits{MaxTurns: 5, MaxInputTokens: 4000, MaxOutputTokens: 500, TimeoutSeconds: 30}
		cfg.Model = model.ModelConfig{Provider: "openai", Name: "gpt-fixture", Mode: "interactive_host", Credentials: model.ModelCredentials{Source: "environment", EnvironmentVariable: "FIRST_PRIVATE_REFERENCE"}, Limits: limits}
		assertFive(t, cfg)
		first, err := Build(cfg, selected, "test", time.Unix(100, 0))
		if err != nil {
			t.Fatal(err)
		}
		cfg.Model.Credentials.EnvironmentVariable = "SECOND_PRIVATE_REFERENCE"
		second, err := Build(cfg, selected, "test", time.Unix(100, 0))
		if err != nil {
			t.Fatal(err)
		}
		if first.ConfigHash != second.ConfigHash || first.PlanID != second.PlanID {
			t.Fatal("local credential lookup metadata changed the deterministic plan")
		}
		if first.Model == nil || first.Model.Mode != "interactive_host" || first.Model.ProviderAdapter != model.OpenAIResponsesAdapter || first.Model.Broker != model.HostInferenceBroker || first.Model.CredentialSource != "environment" || first.Model.Limits == nil || *first.Model.Limits != limits {
			t.Fatalf("host inference provenance is incomplete: %+v", first.Model)
		}
	})
}

func TestBaselineStrataExpandToThreeIndependentSessions(t *testing.T) {
	all, err := scenario.LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := scenario.Select(all, []string{"oat-011-catalog-scraping"})
	if err != nil {
		t.Fatal(err)
	}
	selected, err = scenario.WithBaseline(all, selected)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.Dimensions.Runtimes = []string{"R0"}
	cfg.Dimensions.Identities = []string{"undeclared"}
	manifest, err := Build(cfg, selected, "test", time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	strata := map[string][]model.Cell{}
	for _, cell := range manifest.Cells {
		if cell.Kind == "baseline" {
			strata[cell.CorpusStratum] = append(strata[cell.CorpusStratum], cell)
		}
	}
	if len(strata) != 5 {
		t.Fatalf("baseline strata=%d want=5", len(strata))
	}
	for name, cells := range strata {
		if len(cells) != 3 {
			t.Fatalf("stratum %s sessions=%d want=3", name, len(cells))
		}
		ids, seeds := map[string]bool{}, map[uint64]bool{}
		for index, cell := range cells {
			if cell.Trial != index+1 || cell.RunSetID != cells[0].RunSetID {
				t.Fatalf("stratum %s invalid trial identity: %+v", name, cell)
			}
			ids[cell.ID] = true
			seeds[cell.Seed] = true
		}
		if len(ids) != 3 || len(seeds) != 3 {
			t.Fatalf("stratum %s reused session identity: ids=%d seeds=%d", name, len(ids), len(seeds))
		}
	}
}

func TestPlanPinsApprovedUpstreamProxyProvenance(t *testing.T) {
	all, _ := scenario.LoadCatalog()
	selected, _ := scenario.Select(all, []string{"oat-011-catalog-scraping"})
	cfg := testConfig()
	cfg.Egress = &model.EgressConfig{UpstreamProxy: &model.UpstreamProxyConfig{URL: "http://proxyfixture:8084", Approved: true}}
	manifest, err := Build(cfg, selected, "test", time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Environment.AdditionalFacts["upstream_proxy_enabled"] != "true" || manifest.Environment.AdditionalFacts["upstream_proxy_url"] != "http://proxyfixture:8084" || manifest.Environment.AdditionalFacts["upstream_proxy_transport_evidence"] != "may-be-altered" {
		t.Fatalf("upstream proxy provenance was not pinned: %+v", manifest.Environment.AdditionalFacts)
	}
}

func TestPlanPinsOWASPRegistryProvenance(t *testing.T) {
	all, err := scenario.LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := scenario.Select(all, []string{"oat-011-catalog-scraping"})
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := Build(testConfig(), selected, "test", time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	facts := manifest.Environment.AdditionalFacts
	if facts["owasp_mapping_registry_schema"] != "owasp-mapping-registry.v1" || facts["owasp_asvs_version"] != "5.0.0" || facts["owasp_mapping_registry_sha256"] == "" || facts["owasp_mapping_independent_review"] != "pending" {
		t.Fatalf("OWASP mapping provenance was not pinned: %+v", facts)
	}
}

func TestVerifiedAgentPlanPinsPublicKeyAndSeparatesBaseline(t *testing.T) {
	dir := t.TempDir()
	privatePath := filepath.Join(dir, "agent-private.pem")
	jwksPath := filepath.Join(dir, "agent-jwks.json")
	keyID, err := webbotauth.GenerateFiles(privatePath, jwksPath)
	if err != nil {
		t.Fatal(err)
	}
	all, err := scenario.LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := scenario.Select(all, []string{"oat-011-catalog-scraping"})
	if err != nil {
		t.Fatal(err)
	}
	selected, err = scenario.WithBaseline(all, selected)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.Dimensions.Runtimes = []string{"R0"}
	cfg.Dimensions.Identities = []string{"validly_signed"}
	cfg.AgentIdentity = model.AgentIdentityConfig{Enabled: true, PrivateKeyFile: privatePath, JWKSFile: jwksPath, AgentURL: "https://agent.botrange.invalid/jwks.json"}
	manifest, err := Build(cfg, selected, "test", time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	signedBaseline, signedAttack := 0, 0
	for _, cell := range manifest.Cells {
		if cell.Identity != "validly_signed" {
			continue
		}
		if cell.Kind == "baseline" {
			signedBaseline++
		} else if cell.Kind == "attack" {
			signedAttack++
		}
	}
	if signedBaseline != 3 || signedAttack != 1 {
		t.Fatalf("unexpected signed matrix: baseline=%d attack=%d", signedBaseline, signedAttack)
	}
	if manifest.Environment.AdditionalFacts["verified_agent_key_id"] != keyID || manifest.Environment.AdditionalFacts["verified_agent_public_jwks_sha256"] == "" {
		t.Fatalf("agent provenance was not pinned: %+v", manifest.Environment.AdditionalFacts)
	}
}

func TestPostureProducesExplicitSkippedCells(t *testing.T) {
	all, _ := scenario.LoadCatalog()
	selected, _ := scenario.Select(all, []string{"oat-008-credential-stuffing"})
	cfg := testConfig()
	cfg.Posture = "observe"
	cfg.Dimensions.Identities = []string{"undeclared"}
	manifest, err := Build(cfg, selected, "test", time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	for _, cell := range manifest.Cells {
		if cell.PlanState != "skipped" || cell.PlanReason == "" {
			t.Fatalf("cell not explicitly skipped: %#v", cell)
		}
	}
}

func TestAttackOnlyPlanSerializesEmptyCorpusHashArray(t *testing.T) {
	all, _ := scenario.LoadCatalog()
	selected, _ := scenario.Select(all, []string{"oat-011-catalog-scraping"})
	manifest, err := Build(testConfig(), selected, "test", time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Environment.CorpusHashes == nil || len(manifest.Environment.CorpusHashes) != 0 {
		t.Fatalf("attack-only corpus hashes must be an empty array: %#v", manifest.Environment.CorpusHashes)
	}
}

func TestChallengeScenarioRetainsUnavailableDenominatorWithoutAdapter(t *testing.T) {
	all, _ := scenario.LoadCatalog()
	selected, err := scenario.Select(all, []string{"oat-009-challenge-token-replay"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.Selection.Scenarios = []string{"oat-009-challenge-token-replay"}
	cfg.Posture = "standard"
	cfg.Dimensions.Runtimes = []string{"R0"}
	cfg.Dimensions.Identities = []string{"undeclared"}
	manifest, err := Build(cfg, selected, "test", time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Cells) != 1 || manifest.Cells[0].PlanState != "unavailable" || !strings.Contains(manifest.Cells[0].PlanReason, "no challenge result is fabricated") {
		t.Fatalf("challenge denominator was not retained as unavailable: %+v", manifest.Cells)
	}
	cfg.TrafficAdapter = &model.TrafficAdapterConfig{Kind: "challenge-token-oci", Image: "sha256:" + strings.Repeat("a", 64)}
	manifest, err = Build(cfg, selected, "test", time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Cells) != 1 || manifest.Cells[0].PlanState != "planned" {
		t.Fatalf("configured challenge adapter did not enable the cell: %+v", manifest.Cells)
	}
}

func TestAuthenticatedScenarioRequiresPinnedR2SessionAndSkipsMFAInCI(t *testing.T) {
	all, _ := scenario.LoadCatalog()
	selected, err := scenario.Select(all, []string{"oat-006-expediting"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.Selection.Scenarios = []string{"oat-006-expediting"}
	cfg.Posture = "standard"
	cfg.Dimensions.Runtimes = []string{"R2"}
	cfg.Dimensions.Identities = []string{"undeclared"}
	manifest, err := Build(cfg, selected, "test", time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Cells) != 1 || manifest.Cells[0].PlanState != "unavailable" {
		t.Fatalf("missing authenticated flow did not retain an unavailable cell: %+v", manifest.Cells)
	}
	cfg.AuthenticatedFlow = &model.AuthenticatedFlowConfig{
		RecordingFile: "/one/recording.json", RecordingSHA256: strings.Repeat("a", 64), SuccessSelector: "#auth-success",
		SecretNames:   []string{"BOTRANGE_PASSWORD", "BOTRANGE_USERNAME"},
		SecretSources: map[string]model.SecretSourceConfig{"BOTRANGE_PASSWORD": {Provider: "macos-keychain", Service: "dev.botrange.fixture", Account: "password", Keychain: "/one/fixture.keychain-db"}},
	}
	first, err := Build(cfg, selected, "test", time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	if first.Cells[0].PlanState != "planned" || first.Environment.AdditionalFacts["authenticated_flow_recording_sha256"] != strings.Repeat("a", 64) {
		t.Fatalf("authenticated flow was not planned and pinned: %+v %+v", first.Cells, first.Environment.AdditionalFacts)
	}
	if first.Environment.AdditionalFacts["authenticated_flow_secret_providers"] != "environment,macos-keychain" || first.Environment.AdditionalFacts["authenticated_flow_secret_count"] != "2" || strings.Contains(fmt.Sprint(first.Environment.AdditionalFacts), "dev.botrange.fixture") {
		t.Fatalf("secret provider provenance was missing or exposed metadata: %+v", first.Environment.AdditionalFacts)
	}
	cfg.AuthenticatedFlow.RecordingFile = "/different/host/path.json"
	cfg.AuthenticatedFlow.SecretSources["BOTRANGE_PASSWORD"] = model.SecretSourceConfig{Provider: "macos-keychain", Service: "dev.botrange.fixture", Account: "password", Keychain: "/different/fixture.keychain-db"}
	second, err := Build(cfg, selected, "test", time.Unix(200, 0))
	if err != nil {
		t.Fatal(err)
	}
	if first.PlanID != second.PlanID {
		t.Fatal("host recording path affected deterministic plan identity")
	}
	cfg.AuthenticatedFlow.SecretSources["BOTRANGE_PASSWORD"] = model.SecretSourceConfig{Provider: "macos-keychain", Service: "dev.botrange.fixture", Account: "different-account", Keychain: "/different/fixture.keychain-db"}
	changedSource, err := Build(cfg, selected, "test", time.Unix(250, 0))
	if err != nil {
		t.Fatal(err)
	}
	if changedSource.PlanID == first.PlanID {
		t.Fatal("keychain source metadata did not affect deterministic plan identity")
	}
	cfg.AuthenticatedFlow.SecretSources["BOTRANGE_PASSWORD"] = model.SecretSourceConfig{Provider: "macos-keychain", Service: "dev.botrange.fixture", Account: "password", Keychain: "/one/fixture.keychain-db"}
	cfg.AuthenticatedFlow.NeedsMFA = true
	cfg.AuthenticatedFlow.InteractiveMFA = true
	cfg.CI = true
	ciManifest, err := Build(cfg, selected, "test", time.Unix(300, 0))
	if err != nil {
		t.Fatal(err)
	}
	if ciManifest.Cells[0].PlanState != "skipped" || !strings.Contains(ciManifest.Cells[0].PlanReason, "CI") {
		t.Fatalf("interactive MFA was not explicitly skipped in CI: %+v", ciManifest.Cells[0])
	}
}

func TestDiscoveryBindingsAreDeterministicAndUnboundCellsRemainInDenominator(t *testing.T) {
	all, _ := scenario.LoadCatalog()
	selected, _ := scenario.Select(all, []string{"oat-011-catalog-scraping", "oat-018-footprinting"})
	plan := &model.DiscoveryPlan{
		Schema: "discovery.v1", SourceSHA256: strings.Repeat("a", 64), TargetOrigin: "http://127.0.0.1:8787", NonScoring: true,
		Selectors: []model.SelectorBinding{
			{Selector: "public-catalog", State: "bound", MatchedRoutes: []model.RouteBinding{{Path: "/catalog", Method: "GET", EndpointType: "document", Provenance: "unit", Confidence: "high", Parameters: []string{}}}},
			{Selector: "fixed-footprinting-paths", State: "unbound", MatchedRoutes: []model.RouteBinding{}, Reason: "blocked during discovery; fixed denominator retained"},
		}, Failures: []string{"/.env blocked"}, Limitations: []string{},
	}
	first, err := Build(testConfig(), selected, "test", time.Unix(100, 0), plan)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Build(testConfig(), selected, "test", time.Unix(200, 0), plan)
	if err != nil {
		t.Fatal(err)
	}
	if first.PlanID != second.PlanID || first.Discovery == nil || first.Discovery.SourceSHA256 != plan.SourceSHA256 {
		t.Fatalf("discovery plan was not deterministic or pinned: %+v", first.Discovery)
	}
	changedSource := *plan
	changedSource.SourceSHA256 = strings.Repeat("b", 64)
	third, err := Build(testConfig(), selected, "test", time.Unix(300, 0), &changedSource)
	if err != nil {
		t.Fatal(err)
	}
	if third.PlanID == first.PlanID {
		t.Fatal("discovery source hash did not affect the plan ID")
	}
	states := map[string]string{}
	for _, cell := range first.Cells {
		states[cell.ScenarioID] = cell.PlanState
		if cell.ScenarioID == "oat-011-catalog-scraping" && len(cell.RouteBindings) != 1 {
			t.Fatalf("bound route missing from cell: %+v", cell)
		}
	}
	// Fixed probe scenarios carry their own path list, so an unbound selector
	// must not remove them from a run that supplies a discovery map.
	if states["oat-011-catalog-scraping"] != "planned" || states["oat-018-footprinting"] != "planned" || len(first.Cells) != len(second.Cells) {
		t.Fatalf("fixed denominator states are wrong: %+v", states)
	}
	unbound := *plan
	unbound.Selectors = []model.SelectorBinding{
		{Selector: "public-catalog", State: "unbound", MatchedRoutes: []model.RouteBinding{}, Reason: "no discovered route matched; the scoring denominator must remain unchanged"},
		{Selector: "fixed-footprinting-paths", State: "unbound", MatchedRoutes: []model.RouteBinding{}},
	}
	fourth, err := Build(testConfig(), selected, "test", time.Unix(400, 0), &unbound)
	if err != nil {
		t.Fatal(err)
	}
	if len(fourth.Cells) != len(first.Cells) {
		t.Fatalf("unbound selector changed the denominator: %d != %d", len(fourth.Cells), len(first.Cells))
	}
	for _, cell := range fourth.Cells {
		if cell.ScenarioID == "oat-011-catalog-scraping" && (cell.PlanState != "unavailable" || !strings.Contains(cell.PlanReason, "no discovered route matched")) {
			t.Fatalf("route-bound scenario with no discovered route was not unavailable: %+v", cell)
		}
	}
}

func TestReadOnlyLifecyclePlansReadsWithZeroMutationsAndRetainsWritesUnavailable(t *testing.T) {
	cfg := testConfig()
	cfg.Target.Lifecycle = model.TargetLifecycleConfig{Mode: "read_only"}
	cfg.Dimensions.Runtimes = []string{"R0"}
	cfg.Dimensions.Identities = []string{"undeclared"}
	read := model.Scenario{Schema: model.ScenarioSchema, Kind: "attack", ID: "read", Version: 1, OAT: []string{"OAT-011"}, MinimumPosture: "observe", Runtimes: []string{"R0"}, Controllers: []string{"script"}, Identities: []string{"undeclared"}, Setup: []model.Step{{Action: "reset-reference"}}, Steps: []model.Step{{Action: "fetch-catalog"}}, Budgets: model.Budget{Requests: 10, Bytes: 1024, Mutations: 1, Concurrency: 1, RatePerSec: 1, TimeoutSec: 10}}
	write := read
	write.ID = "write"
	write.OAT = []string{"OAT-017"}
	write.Steps = []model.Step{{Action: "synthetic-contact"}}
	manifest, err := Build(cfg, []model.Scenario{read, write}, "test", time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]model.Cell{}
	for _, cell := range manifest.Cells {
		states[cell.ScenarioID] = cell
	}
	if states["read"].PlanState != "planned" || states["read"].Budget.Mutations != 0 {
		t.Fatalf("read-only cell was not safely planned: %+v", states["read"])
	}
	if states["write"].PlanState != "unavailable" || !strings.Contains(states["write"].PlanReason, "can mutate target state") {
		t.Fatalf("stateful cell did not remain unavailable: %+v", states["write"])
	}
	if manifest.Target.Lifecycle.Mode != "read_only" || manifest.Environment.AdditionalFacts["target_lifecycle_mode"] != "read_only" {
		t.Fatalf("lifecycle provenance missing: %+v %+v", manifest.Target, manifest.Environment.AdditionalFacts)
	}
}

func testConfig() model.Config {
	lifecycle := model.TargetLifecycleConfig{Mode: "managed", Reset: &model.TargetLifecycleRequest{Method: "POST", Path: "/_botrange/reset", ExpectedStatuses: []int{200}}, State: &model.TargetStateAssertion{Method: "GET", Path: "/_botrange/state", DigestHeader: "X-BotRange-State-Digest", ExpectedStatuses: []int{200}}}
	return model.Config{Schema: model.ConfigSchema, Target: model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:8787", Lifecycle: lifecycle}, Detector: model.DetectorConfig{Adapter: "reference-response"}, Selection: model.Selection{Scenarios: []string{"oat-011-catalog-scraping"}}, Dimensions: model.Dimensions{Runtimes: []string{"R0", "R1", "R2"}, Controllers: []string{"script"}, Identities: []string{"undeclared", "declared"}, Conditions: []model.Condition{{ID: "stable", Concurrency: 1, NetworkClass: "local", Fingerprint: "stable"}}}, Posture: "observe", LabelMode: "blind", Budgets: model.Budget{Requests: 100, Bytes: 1000000, Mutations: 10, Concurrency: 4, RatePerSec: 10, TimeoutSec: 100}, Evidence: model.EvidenceConfig{PrivateKeyFile: "key", MaxCapturedBodyByte: 1000}, Isolation: model.Isolation{Mode: "oci", OCICommand: "docker", Image: "test"}}
}
