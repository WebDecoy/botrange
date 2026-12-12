package investigationrun

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/investigation"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/planner"
)

func testProfile() investigation.Profile {
	return investigation.Profile{
		Schema: investigation.ProfileSchema, ID: "shared-engine", Objective: "Test one bounded route.", Target: investigation.Target{Origin: "http://127.0.0.1:8787", Revision: "reference.v1", Source: "owned fixture"},
		SyntheticAccounts: []investigation.SyntheticAccount{{Alias: "primary", Description: "synthetic primary"}},
		Routes:            []investigation.Route{{ID: "summary", Method: "GET", Path: "/investigation/{account}/summary", Effect: "read", Purpose: "Read summary.", Source: "owned fixture", BoundedImpact: "Synthetic data only.", Severity: "informational", Remediation: "Retain authorization.", RetestGuidance: "Repeat.", Accounts: []string{"primary"}, Variants: []investigation.Variant{{ID: "default"}}, ExpectedBehavior: investigation.ExpectedBehavior{Outcome: "allowed", Statuses: []int{200}, JSONField: "business_state", Equals: "visible"}}},
		InitialScript:     []investigation.ActionSelection{{ActionID: "summary", AccountAlias: "primary", VariantID: "default"}}, Lifecycle: investigation.Lifecycle{Mode: "read_only"},
		Budget: investigation.InvestigationBudget{Traffic: model.Budget{Requests: 4, Bytes: 1 << 20, Mutations: 0, Concurrency: 1, RatePerSec: 2, TimeoutSec: 30}, MaxTurns: 3, MaxFollowups: 1},
	}
}

func testConfig() model.Config {
	return model.Config{Schema: model.ConfigSchema, Target: model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:8787", InternalBaseURL: "http://reference:8080", Lifecycle: model.TargetLifecycleConfig{Mode: "read_only"}}, Detector: model.DetectorConfig{Adapter: "generic-response"}, Selection: model.Selection{Scenarios: []string{"oat-011-catalog-scraping"}}, Dimensions: model.Dimensions{Runtimes: []string{"R0"}, Controllers: []string{"script"}, Identities: []string{"undeclared"}, Conditions: []model.Condition{{ID: "local", Concurrency: 1}}}, Posture: "observe", LabelMode: "blind", Budgets: model.Budget{Requests: 10, Bytes: 2 << 20, Mutations: 0, Concurrency: 1, RatePerSec: 3, TimeoutSec: 60}, Health: model.HealthGuard{MaxServerErrors: 2, MaxRateLimits: 2, MaxLatencyMs: 3000}, Evidence: model.EvidenceConfig{PrivateKeyFile: "key", RetentionHours: 1, RedactBodyFields: []string{"token"}, MaxCapturedBodyByte: 4096}, Isolation: model.Isolation{Mode: "oci", OCICommand: "docker", Image: "botrange:dev"}, OutputDir: "runs"}
}

func TestExecutorRequiresExactOriginRevisionLifecycleAndTighterBudget(t *testing.T) {
	cfg := testConfig()
	profile := testProfile()
	options := Options{ConfigPath: filepath.Join(t.TempDir(), "config.yaml"), OutputRoot: t.TempDir(), Profile: profile, Version: "test", TargetBuild: profile.Target.Revision, TargetState: "fixture"}
	if _, err := NewExecutor(cfg, options); err != nil {
		t.Fatal(err)
	}
	probe := options
	probe.TargetBuild = "reference.v2"
	if _, err := NewExecutor(cfg, probe); err == nil || !strings.Contains(err.Error(), "revision") {
		t.Fatalf("revision mismatch accepted: %v", err)
	}
	probe = options
	probe.Profile.Target.Origin = "http://127.0.0.1:9999"
	if _, err := NewExecutor(cfg, probe); err == nil || !strings.Contains(err.Error(), "origin") {
		t.Fatalf("origin mismatch accepted: %v", err)
	}
	probe = options
	probe.Profile.Budget.Traffic.Requests = cfg.Budgets.Requests + 1
	if _, err := NewExecutor(cfg, probe); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatalf("budget escalation accepted: %v", err)
	}
}

func TestCompileScenarioContainsOnlyResolvedTypedAction(t *testing.T) {
	profile := testProfile()
	resolved, err := investigation.Resolve(profile, profile.InitialScript[0])
	if err != nil {
		t.Fatal(err)
	}
	scenario, err := compileScenario(profile, resolved)
	if err != nil {
		t.Fatal(err)
	}
	if len(scenario.Steps) != 1 || scenario.Steps[0].Action != "investigation-route" || scenario.Steps[0].Params["path"] != "/investigation/primary/summary" || scenario.Steps[0].Params["method"] != "GET" || scenario.Controllers[0] != "script" || !scenario.CaptureBodies || scenario.OutcomeAssertions[0].Action != "investigation:summary" {
		t.Fatalf("unexpected compiled scenario: %+v", scenario)
	}
	for _, value := range scenario.Steps[0].Params {
		if strings.Contains(value, "http://") || strings.Contains(value, "credential") || strings.Contains(value, "password") {
			t.Fatalf("compiled action contains expanded authority or secret input: %+v", scenario.Steps[0].Params)
		}
	}
}

func TestCompileScenarioHonorsManagedResetAfterEach(t *testing.T) {
	profile := testProfile()
	profile.Lifecycle = investigation.Lifecycle{Mode: "managed", ResetAfterEach: true}
	profile.Budget.Traffic.Mutations = 4
	resolved, err := investigation.Resolve(profile, profile.InitialScript[0])
	if err != nil {
		t.Fatal(err)
	}
	scenario, err := compileScenario(profile, resolved)
	if err != nil {
		t.Fatal(err)
	}
	if len(scenario.Setup) != 1 || scenario.Setup[0].Action != "reset-reference" || len(scenario.Cleanup) != 1 || scenario.Cleanup[0].Action != "reset-reference" {
		t.Fatalf("managed reset policy was not compiled: setup=%+v cleanup=%+v", scenario.Setup, scenario.Cleanup)
	}
}

func TestExecutorCarriesAggregateTrafficBudgetAcrossActions(t *testing.T) {
	executor := &Executor{profile: testProfile()}
	executor.used = model.Budget{Requests: 3, Bytes: (1 << 20) - 32, Mutations: 0}
	remaining, err := executor.remainingBudget(1)
	if err != nil {
		t.Fatal(err)
	}
	if remaining.Requests != 1 || remaining.Bytes != 32 || remaining.Mutations != 0 || remaining.Concurrency != 1 {
		t.Fatalf("unexpected remaining aggregate budget: %+v", remaining)
	}
	executor.used.Requests++
	if _, err := executor.remainingBudget(1); err == nil || !strings.Contains(err.Error(), "exhausted") {
		t.Fatalf("exhausted aggregate budget accepted: %v", err)
	}
}

func TestManagedActionRefusesToStartWithoutLifecycleRequestAllowance(t *testing.T) {
	profile := testProfile()
	profile.Lifecycle = investigation.Lifecycle{Mode: "managed", ResetAfterEach: true}
	profile.Budget.Traffic.Requests = 10
	profile.Budget.Traffic.Mutations = 4
	resolved, err := investigation.Resolve(profile, profile.InitialScript[0])
	if err != nil {
		t.Fatal(err)
	}
	scenario, err := compileScenario(profile, resolved)
	if err != nil {
		t.Fatal(err)
	}
	if required := minimumRequests(scenario); required != 6 {
		t.Fatalf("managed action minimum requests=%d, want 6", required)
	}
	executor := &Executor{profile: profile, used: model.Budget{Requests: 5}}
	if _, err := executor.remainingBudget(minimumRequests(scenario)); err == nil || !strings.Contains(err.Error(), "exhausted") {
		t.Fatalf("managed action started without complete lifecycle allowance: %v", err)
	}
}

func TestReadOnlyInvestigationCompilesToPlannedCell(t *testing.T) {
	profile := testProfile()
	for _, method := range []string{"GET", "HEAD", "POST"} {
		t.Run(method, func(t *testing.T) {
			resolved, err := investigation.Resolve(profile, profile.InitialScript[0])
			if err != nil {
				t.Fatal(err)
			}
			resolved.Route.Method = method
			compiled, err := compileScenario(profile, resolved)
			if err != nil {
				t.Fatal(err)
			}
			executor := &Executor{cfg: testConfig()}
			manifest, err := planner.Build(executor.executionConfig(compiled), []model.Scenario{compiled}, "test", time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if len(manifest.Cells) != 1 {
				t.Fatalf("cells = %d", len(manifest.Cells))
			}
			wanted := "planned"
			if method == "POST" {
				wanted = "unavailable"
			}
			if manifest.Cells[0].PlanState != wanted {
				t.Fatalf("cell=%+v", manifest.Cells[0])
			}
		})
	}
}

func TestBrowserScenarioUsesIsolatedR2AndFCaptchaAdapter(t *testing.T) {
	profile := testProfile()
	profile.Lifecycle = investigation.Lifecycle{Mode: "managed", ResetAfterEach: true}
	route := &profile.Routes[0]
	route.Method = "POST"
	route.Path = "/api/verify"
	route.Effect = "mutation"
	route.Accounts = nil
	route.Browser = &investigation.BrowserWorkflow{PagePath: "/demo", ResponseAdapter: "fcaptcha-v1", Steps: []investigation.BrowserStep{{Action: "click", Selector: "#verify"}}}
	selection := investigation.ActionSelection{ActionID: route.ID, AccountAlias: "none", VariantID: "default"}
	resolved, err := investigation.Resolve(profile, selection)
	if err != nil {
		t.Fatal(err)
	}
	scenario, err := compileScenario(profile, resolved)
	if err != nil {
		t.Fatal(err)
	}
	if scenario.Runtimes[0] != "R2" || scenario.Steps[0].Action != "investigation-browser" || scenario.MinimumPosture != "standard" {
		t.Fatal(scenario)
	}
	e := Executor{cfg: testConfig()}
	cfg := e.executionConfig(scenario)
	if cfg.Dimensions.Runtimes[0] != "R2" || cfg.Detector.Adapter != "fcaptcha-response" {
		t.Fatal(cfg)
	}
}
