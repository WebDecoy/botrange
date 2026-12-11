package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	manifestio "github.com/webdecoy/botrange/internal/manifest"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/schemaio"
)

func TestModelFlagsSelectHostProviderWithoutAcceptingCredentialValues(t *testing.T) {
	lifecycle := model.TargetLifecycleConfig{Mode: "managed", Reset: &model.TargetLifecycleRequest{Method: "POST", Path: "/_botrange/reset", ExpectedStatuses: []int{200}}, State: &model.TargetStateAssertion{Method: "GET", Path: "/_botrange/state", DigestHeader: "X-BotRange-State-Digest", ExpectedStatuses: []int{200}}}
	cfg := model.Config{
		Schema:     model.ConfigSchema,
		Target:     model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:8787", InternalBaseURL: "http://reference:8080", Lifecycle: lifecycle},
		Detector:   model.DetectorConfig{Adapter: "reference-response"},
		Selection:  model.Selection{Scenarios: []string{"oat-011-catalog-scraping"}},
		Dimensions: model.Dimensions{Runtimes: []string{"R0"}, Controllers: []string{"model"}, Identities: []string{"undeclared"}, Conditions: []model.Condition{{ID: "local", Concurrency: 1}}},
		Posture:    "observe", LabelMode: "blind",
		Budgets:   model.Budget{Requests: 10, Bytes: 4096, Mutations: 1, Concurrency: 1, RatePerSec: 1, TimeoutSec: 30},
		Health:    model.HealthGuard{MaxServerErrors: 1, MaxRateLimits: 1, MaxLatencyMs: 1000},
		Evidence:  model.EvidenceConfig{PrivateKeyFile: "key", RetentionHours: 1, MaxCapturedBodyByte: 1024},
		Isolation: model.Isolation{Mode: "oci", OCICommand: "docker", Image: "botrange:dev"},
	}
	cmd := &cobra.Command{Use: "test"}
	var flags modelFlags
	flags.bind(cmd)
	if err := cmd.ParseFlags([]string{"--model-mode=interactive_host", "--model-provider=openai", "--model=gpt-fixture", "--model-credential-env=BOTRANGE_TEST_OPENAI_API_KEY", "--model-max-turns=4", "--model-max-input-tokens=2000", "--model-max-output-tokens=500", "--model-timeout-seconds=20"}); err != nil {
		t.Fatal(err)
	}
	if err := flags.apply(cmd, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Model.Mode != "interactive_host" || cfg.Model.Provider != "openai" || cfg.Model.Name != "gpt-fixture" || cfg.Model.Credentials.EnvironmentVariable != "BOTRANGE_TEST_OPENAI_API_KEY" || cfg.Model.Limits.MaxTurns != 4 {
		t.Fatalf("model overrides were not applied: %+v", cfg.Model)
	}
	for _, forbidden := range []string{"api-key", "credential-value", "model-api-key"} {
		if cmd.Flags().Lookup(forbidden) != nil {
			t.Fatalf("credential value flag %q must not exist", forbidden)
		}
	}
}

func TestPlanCLIOverridesHostProviderModelWithoutPersistingCredentialReference(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "manifest.json")
	cmd := newPlan()
	var stdout bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stdout)
	cmd.SetArgs([]string{
		"--config", filepath.Join("..", "..", "testdata", "host-model-config.yaml"),
		"--model-provider", "openai",
		"--model", "gpt-cli-fixture",
		"--model-max-turns", "5",
		"--model-max-input-tokens", "12000",
		"--model-max-output-tokens", "2000",
		"--model-timeout-seconds", "60",
		"--output", outputPath,
	})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("plan command failed: %v\n%s", err, stdout.String())
	}
	manifest, err := manifestio.Read(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Model == nil || manifest.Model.Mode != "interactive_host" || manifest.Model.Provider != "openai" || manifest.Model.Name != "gpt-cli-fixture" || manifest.Model.ProviderAdapter != model.OpenAIResponsesAdapter || manifest.Model.Broker != model.HostInferenceBroker || manifest.Model.Limits == nil || manifest.Model.Limits.MaxTurns != 5 {
		t.Fatalf("CLI model selection missing from manifest: %+v", manifest.Model)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("BOTRANGE_OPENAI_API_KEY")) || bytes.Contains(data, []byte("credentials")) || bytes.Contains(data, []byte("keychain")) {
		t.Fatalf("credential reference leaked into manifest: %s", data)
	}
	if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "manifest.v1.schema.json"), outputPath); err != nil {
		t.Fatal(err)
	}
}

func TestModelFlagsRejectMixedCredentialSources(t *testing.T) {
	cmd := &cobra.Command{Use: "test"}
	var flags modelFlags
	flags.bind(cmd)
	if err := cmd.ParseFlags([]string{"--model-credential-env=MODEL_KEY", "--model-keychain-service=dev.botrange"}); err != nil {
		t.Fatal(err)
	}
	err := flags.apply(cmd, &model.Config{})
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("mixed credential sources accepted: %v", err)
	}
}

func TestPlanCLISelectsCredentialFreeLMStudioWithExactProvenance(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "manifest.json")
	cmd := newPlan()
	cmd.SetArgs([]string{
		"--config", filepath.Join("..", "..", "testdata", "host-model-config.yaml"),
		"--model-provider", "lmstudio",
		"--model", "publisher/local-fixture",
		"--model-endpoint", "http://127.0.0.1:1234/v1/responses",
		"--output", outputPath,
	})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	manifest, err := manifestio.Read(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Model == nil || manifest.Model.Provider != "lmstudio" || manifest.Model.ProviderAdapter != model.LMStudioResponsesAdapter || manifest.Model.Endpoint != model.DefaultLMStudioEndpoint || manifest.Model.CredentialSource != "none" {
		t.Fatalf("LM Studio provenance missing from manifest: %+v", manifest.Model)
	}
	if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "manifest.v1.schema.json"), outputPath); err != nil {
		t.Fatal(err)
	}
}
