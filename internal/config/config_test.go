package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/model"
)

func testManagedLifecycle() model.TargetLifecycleConfig {
	return model.TargetLifecycleConfig{
		Mode:  "managed",
		Reset: &model.TargetLifecycleRequest{Method: "POST", Path: "/_botrange/reset", ExpectedStatuses: []int{200}},
		State: &model.TargetStateAssertion{Method: "GET", Path: "/_botrange/state", DigestHeader: "X-BotRange-State-Digest", ExpectedStatuses: []int{200}},
	}
}

func TestBodyCaptureRequiresRedactionFields(t *testing.T) {
	cfg := model.Config{
		Schema:     model.ConfigSchema,
		Target:     model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:8787", InternalBaseURL: "http://reference:8080", Lifecycle: testManagedLifecycle()},
		Detector:   model.DetectorConfig{Adapter: "reference-response"},
		Selection:  model.Selection{Scenarios: []string{"oat-011-catalog-scraping"}},
		Dimensions: model.Dimensions{Runtimes: []string{"R0"}},
		Posture:    "observe", LabelMode: "blind",
		Budgets:   model.Budget{Requests: 10, Bytes: 1024, Mutations: 1, Concurrency: 1, RatePerSec: 1, TimeoutSec: 10},
		Health:    model.HealthGuard{MaxServerErrors: 1, MaxRateLimits: 1, MaxLatencyMs: 1000},
		Evidence:  model.EvidenceConfig{PrivateKeyFile: "key", CaptureBodies: true, RetentionHours: 1, MaxCapturedBodyByte: 1024},
		Isolation: model.Isolation{Mode: "oci", OCICommand: "docker", Image: "botrange:dev"},
	}
	err := Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "requires evidence.redact_body_fields") {
		t.Fatalf("expected body redaction field error, got %v", err)
	}
}

func TestTargetRedactionRuleMustMatchAndIsApplied(t *testing.T) {
	configText := `schema: config.v1
target:
  mode: local_reference
  base_url: http://127.0.0.1:8787
  internal_base_url: http://reference:8080
  lifecycle: {mode: managed, reset: {method: POST, path: /_botrange/reset, expected_statuses: [200]}, state_assertion: {method: GET, path: /_botrange/state, digest_header: X-BotRange-State-Digest, expected_statuses: [200]}}
detector: {adapter: reference-response}
selection: {scenarios: [oat-011-catalog-scraping]}
dimensions: {runtimes: [R0], controllers: [script], identities: [undeclared], conditions: [{id: local, concurrency: 1}]}
posture: observe
label_mode: blind
budgets: {requests: 10, bytes: 1024, mutations: 1, concurrency: 1, rate_per_second: 1, timeout_seconds: 10}
health: {max_server_errors: 1, max_rate_limits: 1, max_latency_ms: 1000}
evidence:
  private_key_file: key
  retention_hours: 1
  capture_bodies: true
  redact_headers: [authorization]
  redact_query: []
  redact_body_fields: []
  redact_selectors: []
  target_rules:
    - origin: http://127.0.0.1:8787
      redact_body_fields: [fixture_secret]
      redact_selectors: ['[data-private-fixture]']
  max_captured_body_bytes: 1024
isolation: {mode: oci, oci_command: docker, image: 'botrange:dev'}
output_dir: runs
`
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(cfg.Evidence.RedactBodyFields, "fixture_secret") || !slices.Contains(cfg.Evidence.RedactSelectors, "[data-private-fixture]") {
		t.Fatalf("target redaction rule was not applied: %+v", cfg.Evidence)
	}
	cfg.Evidence.TargetRules[0].Origin = "https://example.invalid"
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "origin must exactly match") {
		t.Fatalf("mismatched target rule accepted: %v", err)
	}
}

func TestBodyCaptureAcceptsBoundedRedactionConfiguration(t *testing.T) {
	cfg := model.Config{
		Schema:     model.ConfigSchema,
		Target:     model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:8787", InternalBaseURL: "http://reference:8080", Lifecycle: testManagedLifecycle()},
		Detector:   model.DetectorConfig{Adapter: "reference-response"},
		Selection:  model.Selection{Scenarios: []string{"oat-011-catalog-scraping"}},
		Dimensions: model.Dimensions{Runtimes: []string{"R0"}},
		Posture:    "observe", LabelMode: "blind",
		Budgets:   model.Budget{Requests: 10, Bytes: 1024, Mutations: 1, Concurrency: 1, RatePerSec: 1, TimeoutSec: 10},
		Health:    model.HealthGuard{MaxServerErrors: 1, MaxRateLimits: 1, MaxLatencyMs: 1000},
		Evidence:  model.EvidenceConfig{PrivateKeyFile: "key", CaptureBodies: true, RedactBodyFields: []string{"password", "token"}, RetentionHours: 1, MaxCapturedBodyByte: 1024},
		Isolation: model.Isolation{Mode: "oci", OCICommand: "docker", Image: "botrange:dev"},
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("valid bounded body capture rejected: %v", err)
	}
}

func TestTargetLifecycleConfigurationFailsClosed(t *testing.T) {
	cfg := model.Config{
		Schema:   model.ConfigSchema,
		Target:   model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:8787", InternalBaseURL: "http://reference:8080", Lifecycle: model.TargetLifecycleConfig{Mode: "read_only"}},
		Detector: model.DetectorConfig{Adapter: "generic-response"}, Selection: model.Selection{Scenarios: []string{"oat-011-catalog-scraping"}},
		Dimensions: model.Dimensions{Runtimes: []string{"R0"}, Controllers: []string{"script"}, Identities: []string{"undeclared"}, Conditions: []model.Condition{{ID: "local", Concurrency: 1, NetworkClass: "local", Fingerprint: "stable"}}},
		Posture:    "observe", LabelMode: "blind", Budgets: model.Budget{Requests: 10, Bytes: 1024, Mutations: 1, Concurrency: 1, RatePerSec: 1, TimeoutSec: 10},
		Health: model.HealthGuard{MaxServerErrors: 1, MaxRateLimits: 1, MaxLatencyMs: 1000}, Evidence: model.EvidenceConfig{PrivateKeyFile: "key", RetentionHours: 1, MaxCapturedBodyByte: 1024}, Isolation: model.Isolation{Mode: "oci", OCICommand: "docker", Image: "botrange:dev"},
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("read-only lifecycle rejected: %v", err)
	}
	cfg.Target.Lifecycle = model.TargetLifecycleConfig{Mode: "managed"}
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "requires reset") || !strings.Contains(err.Error(), "requires state_assertion") {
		t.Fatalf("incomplete managed lifecycle accepted: %v", err)
	}
	cfg.Target.Lifecycle = testManagedLifecycle()
	cfg.Target.Lifecycle.Reset.Path = "https://outside.invalid/reset"
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "absolute path") {
		t.Fatalf("absolute lifecycle URL accepted: %v", err)
	}
	cfg.Target.Lifecycle = testManagedLifecycle()
	cfg.Target.Lifecycle.State.DigestHeader = "bad header"
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "header name") {
		t.Fatalf("invalid state digest header accepted: %v", err)
	}
}

func TestGRPCOCIAdapterRequiresImmutableImageAndRejectsRuntimeOptions(t *testing.T) {
	cfg := model.Config{
		Schema:    model.ConfigSchema,
		Target:    model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:8787", InternalBaseURL: "http://reference:8080", Lifecycle: testManagedLifecycle()},
		Detector:  model.DetectorConfig{Adapter: "grpc-oci", Options: map[string]string{"image": "sha256:" + strings.Repeat("a", 64)}},
		Selection: model.Selection{Scenarios: []string{"oat-011-catalog-scraping"}},
		Dimensions: model.Dimensions{Runtimes: []string{"R0"}, Controllers: []string{"script"}, Identities: []string{"undeclared"}, Conditions: []model.Condition{{
			ID: "local", Concurrency: 1,
		}}},
		Posture: "observe", LabelMode: "blind",
		Budgets:   model.Budget{Requests: 10, Bytes: 1024, Mutations: 1, Concurrency: 1, RatePerSec: 1, TimeoutSec: 10},
		Health:    model.HealthGuard{MaxServerErrors: 1, MaxRateLimits: 1, MaxLatencyMs: 1000},
		Evidence:  model.EvidenceConfig{PrivateKeyFile: "key", RetentionHours: 1, MaxCapturedBodyByte: 1024},
		Isolation: model.Isolation{Mode: "oci", OCICommand: "docker", Image: "botrange:dev"},
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("digest-pinned adapter rejected: %v", err)
	}
	cfg.Detector.Options["image"] = "adapter:latest"
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("mutable adapter image accepted: %v", err)
	}
	cfg.Detector.Options["image"] = "sha256:" + strings.Repeat("b", 64)
	cfg.Detector.Options["address"] = "example.invalid:8082"
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "not operator-configurable") {
		t.Fatalf("operator-controlled adapter address accepted: %v", err)
	}
}

func TestLogAdaptersRequireBoundedScopedContractsAndSecretNames(t *testing.T) {
	cfg := model.Config{
		Schema: model.ConfigSchema,
		Target: model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:8787", InternalBaseURL: "http://reference:8080", Lifecycle: testManagedLifecycle()},
		Detector: model.DetectorConfig{Adapter: "webdecoy-log", Options: map[string]string{
			"endpoint": "http://reference:8080/api/organizations/00000000-0000-0000-0000-000000000001/detections", "token_env": "BOTRANGE_WEBDECOY_TOKEN", "max_polls": "3", "poll_interval_ms": "100",
		}},
		Selection:  model.Selection{Scenarios: []string{"oat-011-catalog-scraping"}},
		Dimensions: model.Dimensions{Runtimes: []string{"R0"}, Controllers: []string{"script"}, Identities: []string{"undeclared"}, Conditions: []model.Condition{{ID: "local", Concurrency: 1}}},
		Posture:    "observe", LabelMode: "blind", Budgets: model.Budget{Requests: 20, Bytes: 1 << 20, Mutations: 2, Concurrency: 1, RatePerSec: 2, TimeoutSec: 30},
		Health: model.HealthGuard{MaxServerErrors: 1, MaxRateLimits: 1, MaxLatencyMs: 1000}, Evidence: model.EvidenceConfig{PrivateKeyFile: "key", RetentionHours: 1, MaxCapturedBodyByte: 1024}, Isolation: model.Isolation{Mode: "oci", OCICommand: "docker", Image: "botrange:dev"},
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("valid local WebDecoy contract rejected: %v", err)
	}
	cfg.Detector.Options["proxy_url"] = "http://operator-controlled.invalid"
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "not operator-configurable") {
		t.Fatalf("runtime-only proxy option accepted: %v", err)
	}
	delete(cfg.Detector.Options, "proxy_url")
	cfg.Detector.Options["endpoint"] = "http://api.example.invalid/api/organizations/00000000-0000-0000-0000-000000000001/detections"
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "must use HTTPS") {
		t.Fatalf("external cleartext detector endpoint accepted: %v", err)
	}
	cfg.Detector.Options["endpoint"] = "https://api.example.invalid/api/organizations/00000000-0000-0000-0000-000000000001/detections"
	delete(cfg.Detector.Options, "token_env")
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "token_env") {
		t.Fatalf("WebDecoy contract without a secret name accepted: %v", err)
	}
	cfg.Detector.Adapter = "generic-log"
	if err := Validate(cfg); err != nil {
		t.Fatalf("generic log contract should permit an unauthenticated endpoint: %v", err)
	}
}

func TestChallengeTrafficAdapterRequiresKnownKindAndImmutableImage(t *testing.T) {
	cfg := model.Config{
		Schema:         model.ConfigSchema,
		Target:         model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:8787", InternalBaseURL: "http://reference:8080", Lifecycle: testManagedLifecycle()},
		Detector:       model.DetectorConfig{Adapter: "reference-response"},
		TrafficAdapter: &model.TrafficAdapterConfig{Kind: "challenge-token-oci", Image: "sha256:" + strings.Repeat("a", 64)},
		Selection:      model.Selection{Scenarios: []string{"oat-009-challenge-token-replay"}},
		Dimensions:     model.Dimensions{Runtimes: []string{"R0"}, Controllers: []string{"script"}, Identities: []string{"undeclared"}, Conditions: []model.Condition{{ID: "local", Concurrency: 1}}},
		Posture:        "standard", LabelMode: "blind",
		Budgets:   model.Budget{Requests: 10, Bytes: 1 << 20, Mutations: 6, Concurrency: 1, RatePerSec: 2, TimeoutSec: 30},
		Health:    model.HealthGuard{MaxServerErrors: 1, MaxRateLimits: 1, MaxLatencyMs: 1000},
		Evidence:  model.EvidenceConfig{PrivateKeyFile: "key", RetentionHours: 1, MaxCapturedBodyByte: 1024},
		Isolation: model.Isolation{Mode: "oci", OCICommand: "docker", Image: "botrange:dev"},
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("digest-pinned challenge adapter rejected: %v", err)
	}
	cfg.TrafficAdapter.Image = "challenge-adapter:latest"
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("mutable challenge adapter image accepted: %v", err)
	}
	cfg.TrafficAdapter.Image = "sha256:" + strings.Repeat("b", 64)
	cfg.TrafficAdapter.Kind = "remote-solver"
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "must be challenge-token-oci") {
		t.Fatalf("unknown challenge adapter kind accepted: %v", err)
	}
}

func TestModelModesSeparatePrerecordedReplayFromDigestPinnedInteractiveExecution(t *testing.T) {
	cfg := model.Config{
		Schema:    model.ConfigSchema,
		Target:    model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:8787", InternalBaseURL: "http://reference:8080", Lifecycle: testManagedLifecycle()},
		Detector:  model.DetectorConfig{Adapter: "reference-response"},
		Selection: model.Selection{Scenarios: []string{"oat-011-catalog-scraping"}},
		Dimensions: model.Dimensions{Runtimes: []string{"R0"}, Controllers: []string{"model"}, Identities: []string{"undeclared"}, Conditions: []model.Condition{{
			ID: "local", Concurrency: 1, NetworkClass: "local", Fingerprint: "stable",
		}}},
		Posture: "observe", LabelMode: "blind",
		Budgets:   model.Budget{Requests: 20, Bytes: 1 << 20, Mutations: 2, Concurrency: 1, RatePerSec: 2, TimeoutSec: 30},
		Health:    model.HealthGuard{MaxServerErrors: 1, MaxRateLimits: 1, MaxLatencyMs: 1000},
		Evidence:  model.EvidenceConfig{PrivateKeyFile: "key", RetentionHours: 1, MaxCapturedBodyByte: 1024},
		Isolation: model.Isolation{Mode: "oci", OCICommand: "docker", Image: "botrange:dev"},
		Model:     model.ModelConfig{Provider: "fixture", Name: "feedback-controller", Mode: "interactive_oci", ControllerImage: "sha256:" + strings.Repeat("a", 64)},
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("digest-pinned interactive model rejected: %v", err)
	}
	cfg.Model.Settings = map[string]string{"max_tokens": "128", "api_key": "must-not-be-here"}
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "public manifest inputs") {
		t.Fatalf("secret-bearing model setting accepted: %v", err)
	}
	cfg.Model.Settings = map[string]string{"max_tokens": "128"}
	cfg.Model.ControllerImage = "controller:latest"
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("mutable controller image accepted: %v", err)
	}
	cfg.Model.ControllerImage = "sha256:" + strings.Repeat("b", 64)
	cfg.Model.ActionTraceFile = "trace.json"
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "forbids action_trace_file") {
		t.Fatalf("interactive model accepted prerecorded trace: %v", err)
	}
	cfg.Model = model.ModelConfig{Provider: "fixture", Name: "replay", Mode: "prerecorded", ActionTraceFile: "trace.json"}
	if err := Validate(cfg); err != nil {
		t.Fatalf("prerecorded mode rejected: %v", err)
	}
	cfg.Model.Mode = ""
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "model.mode") {
		t.Fatalf("ambiguous model mode accepted: %v", err)
	}
	cfg.Dimensions.Controllers = []string{"script"}
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "requires the model controller dimension") {
		t.Fatalf("unused model configuration accepted: %v", err)
	}
}

func TestInteractiveHostModelRequiresSupportedProviderSecureCredentialReferenceAndBounds(t *testing.T) {
	cfg := model.Config{
		Schema:    model.ConfigSchema,
		Target:    model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:8787", InternalBaseURL: "http://reference:8080", Lifecycle: testManagedLifecycle()},
		Detector:  model.DetectorConfig{Adapter: "reference-response"},
		Selection: model.Selection{Scenarios: []string{"oat-011-catalog-scraping"}},
		Dimensions: model.Dimensions{Runtimes: []string{"R0"}, Controllers: []string{"model"}, Identities: []string{"undeclared"}, Conditions: []model.Condition{{
			ID: "local", Concurrency: 1, NetworkClass: "local", Fingerprint: "stable",
		}}},
		Posture: "observe", LabelMode: "blind",
		Budgets:   model.Budget{Requests: 20, Bytes: 1 << 20, Mutations: 2, Concurrency: 1, RatePerSec: 2, TimeoutSec: 30},
		Health:    model.HealthGuard{MaxServerErrors: 1, MaxRateLimits: 1, MaxLatencyMs: 1000},
		Evidence:  model.EvidenceConfig{PrivateKeyFile: "key", RetentionHours: 1, MaxCapturedBodyByte: 1024},
		Isolation: model.Isolation{Mode: "oci", OCICommand: "docker", Image: "botrange:dev"},
		Model: model.ModelConfig{
			Provider: "openai", Name: "gpt-test", Mode: "interactive_host",
			Credentials: model.ModelCredentials{Source: "environment", EnvironmentVariable: "OPENAI_API_KEY"},
			Limits:      model.ModelLimits{MaxTurns: 8, MaxInputTokens: 4096, MaxOutputTokens: 1024, TimeoutSeconds: 20},
		},
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("bounded host model rejected: %v", err)
	}
	cfg.Model.Provider = "invented"
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "provider=openai") {
		t.Fatalf("unsupported host provider accepted: %v", err)
	}
	cfg.Model.Provider = "openai"
	cfg.Model.Name = "sk-forbidden"
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "never a credential") {
		t.Fatalf("credential-shaped model identifier accepted: %v", err)
	}
	cfg.Model.Name = "gpt-test"
	cfg.Model.Credentials.EnvironmentVariable = "literal-secret-value"
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "environment_variable") {
		t.Fatalf("literal credential accepted as environment name: %v", err)
	}
	cfg.Model.Credentials = model.ModelCredentials{Source: "macos-keychain", Service: "dev.botrange.openai", Account: "fixture"}
	if err := Validate(cfg); err != nil {
		t.Fatalf("keychain credential metadata rejected: %v", err)
	}
	cfg.Model.Limits.MaxTurns = MaxModelTurns + 1
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "max_turns") {
		t.Fatalf("unbounded model turns accepted: %v", err)
	}
	cfg.Model.Limits.MaxTurns = 8
	cfg.Model.Settings = map[string]string{"temperature": "0"}
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "typed limits") {
		t.Fatalf("unversioned host settings accepted: %v", err)
	}
}

func TestHostModelYAMLFixtureSelectsProviderWithoutContainingCredential(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "host-model-config.yaml")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Model.Mode != "interactive_host" || cfg.Model.Provider != "openai" || cfg.Model.Name != "gpt-5-mini" || cfg.Model.Credentials.Source != "environment" || cfg.Model.Credentials.EnvironmentVariable != "BOTRANGE_OPENAI_API_KEY" {
		t.Fatalf("unexpected host model fixture: %+v", cfg.Model)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "sk-") || strings.Contains(string(data), "api_key:") {
		t.Fatal("host model fixture contains a provider credential value")
	}
}

func TestLMStudioYAMLFixtureUsesExactLoopbackWithoutCredential(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "lmstudio-model-config.yaml")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Model.Provider != "lmstudio" || cfg.Model.Name != "qwen/qwen3-coder-fixture" || cfg.Model.Endpoint != model.DefaultLMStudioEndpoint || cfg.Model.Credentials.Source != "none" {
		t.Fatalf("unexpected LM Studio fixture: %+v", cfg.Model)
	}
	for _, endpoint := range []string{"http://localhost:1234/v1/responses", "http://0.0.0.0:1234/v1/responses", "http://192.168.1.10:1234/v1/responses", "https://127.0.0.1:1234/v1/responses"} {
		probe := cfg
		probe.Model.Endpoint = endpoint
		if err := Validate(probe); err == nil {
			t.Errorf("unsafe LM Studio endpoint accepted: %s", endpoint)
		}
	}
	probe := cfg
	probe.Model.Provider = "openai"
	probe.Model.Endpoint = ""
	if err := Validate(probe); err == nil || !strings.Contains(err.Error(), "requires environment") {
		t.Fatalf("credential-free OpenAI configuration accepted: %v", err)
	}
}

func TestApprovedUpstreamProxyRequiresExplicitSafeHTTPOrigin(t *testing.T) {
	cfg := model.Config{
		Schema:    model.ConfigSchema,
		Target:    model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:8787", InternalBaseURL: "http://reference:8080", Lifecycle: testManagedLifecycle()},
		Detector:  model.DetectorConfig{Adapter: "reference-response"},
		Egress:    &model.EgressConfig{UpstreamProxy: &model.UpstreamProxyConfig{URL: "http://proxyfixture:8084", Approved: true}},
		Selection: model.Selection{Scenarios: []string{"oat-011-catalog-scraping"}},
		Dimensions: model.Dimensions{Runtimes: []string{"R0"}, Controllers: []string{"script"}, Identities: []string{"undeclared"}, Conditions: []model.Condition{{
			ID: "local", Concurrency: 1,
		}}},
		Posture: "observe", LabelMode: "blind",
		Budgets:   model.Budget{Requests: 10, Bytes: 1024, Mutations: 1, Concurrency: 1, RatePerSec: 1, TimeoutSec: 10},
		Health:    model.HealthGuard{MaxServerErrors: 1, MaxRateLimits: 1, MaxLatencyMs: 1000},
		Evidence:  model.EvidenceConfig{PrivateKeyFile: "key", RetentionHours: 1, MaxCapturedBodyByte: 1024},
		Isolation: model.Isolation{Mode: "oci", OCICommand: "docker", Image: "botrange:dev"},
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("approved proxy rejected: %v", err)
	}
	facts := UpstreamProxyFacts(cfg)
	if facts["upstream_proxy_enabled"] != "true" || facts["upstream_proxy_url"] != "http://proxyfixture:8084" || facts["upstream_proxy_transport_evidence"] != "may-be-altered" {
		t.Fatalf("proxy facts=%v", facts)
	}
	cases := []struct {
		name     string
		url      string
		approved bool
	}{
		{"not-approved", "http://proxyfixture:8084", false},
		{"credentials", "http://user:secret@proxyfixture:8084", true},
		{"https", "https://proxyfixture:8084", true},
		{"path", "http://proxyfixture:8084/proxy", true},
		{"target-origin", "http://127.0.0.1:8787", true},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			candidate := cfg
			candidate.Egress = &model.EgressConfig{UpstreamProxy: &model.UpstreamProxyConfig{URL: item.url, Approved: item.approved}}
			if err := Validate(candidate); err == nil {
				t.Fatalf("unsafe upstream proxy accepted: %+v", item)
			}
		})
	}
}

func TestLoadAuthenticatedFlowPinsSanitizedRecording(t *testing.T) {
	dir := t.TempDir()
	recording := `{"title":"mfa","steps":[{"type":"navigate","url":"http://127.0.0.1:8787/mfa-login"},{"type":"change","selectors":[["#username"]],"value":"{{secret:BOTRANGE_AUTH_USERNAME}}"},{"type":"botrangeMFA","selectors":[["#mfa-code"]]}]}`
	if err := os.WriteFile(filepath.Join(dir, "recording.json"), []byte(recording), 0o600); err != nil {
		t.Fatal(err)
	}
	configText := `schema: config.v1
target: {mode: local_reference, base_url: 'http://127.0.0.1:8787', internal_base_url: 'http://reference:8080', allow_subdomains: false, lifecycle: {mode: managed, reset: {method: POST, path: /_botrange/reset, expected_statuses: [200]}, state_assertion: {method: GET, path: /_botrange/state, digest_header: X-BotRange-State-Digest, expected_statuses: [200]}}}
detector: {adapter: reference-response}
authenticated_flow:
  recording_file: recording.json
  success_selector: '#auth-success'
  interactive_mfa: true
  secret_sources:
    BOTRANGE_AUTH_USERNAME: {provider: macos-keychain, service: dev.botrange.fixture, account: username, keychain: fixture.keychain-db}
selection: {scenarios: [oat-006-expediting]}
dimensions: {runtimes: [R2], controllers: [script], identities: [undeclared], conditions: [{id: local, pacing_millis: 0, concurrency: 1, network_class: local, fingerprint: stable}]}
posture: standard
label_mode: blind
budgets: {requests: 20, bytes: 1048576, mutations: 12, concurrency: 1, rate_per_second: 2, timeout_seconds: 30}
health: {max_server_errors: 3, max_rate_limits: 3, max_latency_ms: 5000}
evidence: {private_key_env: '', private_key_file: key, retention_hours: 1, capture_bodies: false, redact_headers: [], redact_query: [], redact_body_fields: [], redact_selectors: [], max_captured_body_bytes: 1024}
isolation: {mode: oci, oci_command: docker, image: 'botrange:dev'}
output_dir: runs
`
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AuthenticatedFlow == nil || !cfg.AuthenticatedFlow.NeedsMFA || len(cfg.AuthenticatedFlow.SecretNames) != 1 || cfg.AuthenticatedFlow.RecordingSHA256 == "" || !filepath.IsAbs(cfg.AuthenticatedFlow.RecordingFile) {
		t.Fatalf("authenticated recording was not fully pinned: %+v", cfg.AuthenticatedFlow)
	}
	if source := cfg.AuthenticatedFlow.SecretSources["BOTRANGE_AUTH_USERNAME"]; source.Provider != "macos-keychain" || source.Service != "dev.botrange.fixture" || source.Account != "username" || !filepath.IsAbs(source.Keychain) {
		t.Fatalf("keychain source was not validated: %+v", source)
	}
	invalidSource := cfg
	invalidSource.AuthenticatedFlow = &model.AuthenticatedFlowConfig{
		RecordingFile: cfg.AuthenticatedFlow.RecordingFile, SuccessSelector: cfg.AuthenticatedFlow.SuccessSelector,
		RecordingSHA256: cfg.AuthenticatedFlow.RecordingSHA256, SecretNames: cfg.AuthenticatedFlow.SecretNames,
		SecretSources: map[string]model.SecretSourceConfig{"NOT_REFERENCED": {Provider: "macos-keychain", Service: "bad\nservice", Account: "account"}},
	}
	if err := Validate(invalidSource); err == nil || !strings.Contains(err.Error(), "not referenced") || !strings.Contains(err.Error(), "bounded service") {
		t.Fatalf("invalid keychain source was accepted: %v", err)
	}
	unsafe := strings.Replace(recording, "{{secret:BOTRANGE_AUTH_USERNAME}}", "literal-user", 1)
	if err := os.WriteFile(filepath.Join(dir, "recording.json"), []byte(unsafe), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "never a literal") {
		t.Fatalf("literal credential recording was accepted: %v", err)
	}
}

func TestCodexInvestigationConfigurationRequiresExplicitEffortAndSavedLogin(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "testdata", "lmstudio-model-config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Model.Provider = "codex"
	cfg.Model.Name = "gpt-daybreak-blue-latest"
	cfg.Model.Endpoint = ""
	cfg.Model.ReasoningEffort = "medium"
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	for _, effort := range []string{"", "invented"} {
		bad := cfg
		bad.Model.ReasoningEffort = effort
		if err := Validate(bad); err == nil {
			t.Fatalf("effort accepted: %q", effort)
		}
	}
	bad := cfg
	bad.Model.Endpoint = "http://127.0.0.1:1234/v1/responses"
	if err := Validate(bad); err == nil {
		t.Fatal("Codex accepted an arbitrary endpoint")
	}
	bad = cfg
	bad.Model.Credentials = model.ModelCredentials{Source: "environment", EnvironmentVariable: "OPENAI_API_KEY"}
	if err := Validate(bad); err == nil {
		t.Fatal("Codex accepted a credential handoff")
	}
}
