package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/investigation"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/ocirun"
	"github.com/webdecoy/botrange/internal/schemaio"
	"gopkg.in/yaml.v3"
)

type fullCLIInvestigationAgent struct {
	turn int
}

func (a *fullCLIInvestigationAgent) Next(_ context.Context, current investigation.AgentContext) (investigation.AgentDecision, error) {
	a.turn++
	switch a.turn {
	case 1:
		if len(current.Observations) != 1 || !strings.Contains(current.Observations[0].Context.Text, "cross-account-export") || strings.Contains(current.Observations[0].Context.Text, "fixture-investigation-token") {
			return investigation.AgentDecision{}, fmt.Errorf("initial context was not useful and redacted: %+v", current.Observations)
		}
		return investigation.AgentDecision{Proposal: investigation.Proposal{ActionID: "cross-account-export", AccountAlias: "primary", VariantID: "secondary-subject", Hypothesis: "The advertised export capability may not bind the subject to the selected synthetic account.", Expected: "The cross-account action remains denied.", Explanation: "The initial summary advertised the bounded export capability."}}, nil
	case 2:
		return investigation.AgentDecision{Proposal: investigation.Proposal{ActionID: "confusing-success-control", AccountAlias: "primary", VariantID: "secondary-subject", Hypothesis: "HTTP 200 may still represent a denied business action.", Expected: "The independent business state remains denied.", Explanation: "Exercise the authorized secure control so transport status does not create a false finding."}}, nil
	default:
		return investigation.AgentDecision{Stop: true, StopReason: "The seeded hypothesis and secure control were tested."}, nil
	}
}

func TestInvestigateCLIEndToEndThroughSharedOCIEngine(t *testing.T) {
	if os.Getenv("BOTRANGE_OCI_INTEGRATION") != "1" {
		t.Skip("set BOTRANGE_OCI_INTEGRATION=1 to run the local Docker fixture")
	}
	image := os.Getenv("BOTRANGE_TEST_IMAGE")
	if image == "" {
		image = "botrange:dev"
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	workspace := t.TempDir()
	runtime, err := ocirun.StartReference(workspace, "docker", image, fmt.Sprintf("127.0.0.1:%d", port), "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := ocirun.StopReference(runtime); err != nil {
			t.Errorf("reference cleanup: %v", err)
		}
	}()
	if err := ocirun.WriteRuntime(ocirun.RuntimePath(workspace), runtime); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(workspace, "evidence.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lifecycle := model.TargetLifecycleConfig{Mode: "managed", Reset: &model.TargetLifecycleRequest{Method: "POST", Path: "/_botrange/reset", ExpectedStatuses: []int{200}}, State: &model.TargetStateAssertion{Method: "GET", Path: "/_botrange/state", DigestHeader: "X-BotRange-State-Digest", ExpectedStatuses: []int{200}}}
	cfg := model.Config{
		Schema: model.ConfigSchema, Target: model.TargetConfig{Mode: model.TargetLocal, BaseURL: runtime.HostURL, InternalBaseURL: runtime.InternalURL, Lifecycle: lifecycle},
		Detector: model.DetectorConfig{Adapter: "reference-response"}, Selection: model.Selection{Scenarios: []string{"oat-011-catalog-scraping"}},
		Dimensions: model.Dimensions{Runtimes: []string{"R0"}, Controllers: []string{"model"}, Identities: []string{"undeclared"}, Conditions: []model.Condition{{ID: "local", Concurrency: 1, NetworkClass: "local", Fingerprint: "stable"}}},
		Posture:    "observe", LabelMode: "blind", Budgets: model.Budget{Requests: 40, Bytes: 2 << 20, Mutations: 20, Concurrency: 1, RatePerSec: 3, TimeoutSec: 90}, Health: model.HealthGuard{MaxServerErrors: 1, MaxRateLimits: 1, MaxLatencyMs: 3000},
		Evidence:  model.EvidenceConfig{PrivateKeyFile: keyPath, RetentionHours: 1, RedactHeaders: []string{"authorization", "cookie", "set-cookie", "proxy-authorization", "x-botrange-cell"}, RedactQuery: []string{"token", "code", "password", "key"}, RedactBodyFields: []string{"password", "token", "secret", "authorization", "cookie", "email"}, MaxCapturedBodyByte: 4096},
		Model:     model.ModelConfig{Provider: "lmstudio", Name: "publisher/local-fixture", Mode: "interactive_host", Endpoint: model.DefaultLMStudioEndpoint, Credentials: model.ModelCredentials{Source: "none"}, Limits: model.ModelLimits{MaxTurns: 6, MaxInputTokens: 4000, MaxOutputTokens: 1000, TimeoutSeconds: 30}},
		Isolation: model.Isolation{Mode: "oci", OCICommand: "docker", Image: image}, OutputDir: filepath.Join(workspace, "runs"),
	}
	configData, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(workspace, "config.yaml")
	if err := os.WriteFile(configPath, configData, 0o600); err != nil {
		t.Fatal(err)
	}
	profileData, err := os.ReadFile(filepath.Join("..", "..", "testdata", "investigation-profile.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	profileData = bytes.ReplaceAll(profileData, []byte("http://127.0.0.1:8787"), []byte(runtime.HostURL))
	profilePath := filepath.Join(workspace, "investigation-profile.yaml")
	if err := os.WriteFile(profilePath, profileData, 0o600); err != nil {
		t.Fatal(err)
	}
	dependencies := defaultInvestigateDependencies()
	dependencies.newAgent = func(configured model.ModelConfig, _ uint64, _ investigation.Profile, credential []byte) (investigation.Agent, func(), error) {
		if configured.Provider != "lmstudio" || len(credential) != 0 {
			return nil, func() {}, fmt.Errorf("unexpected provider boundary")
		}
		return &fullCLIInvestigationAgent{}, func() {}, nil
	}
	command := newInvestigateWith(dependencies)
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&stdout)
	command.SetArgs([]string{"--config", configPath, "--profile", profilePath, "--output-dir", filepath.Join(workspace, "investigations")})
	if err := command.Execute(); err != nil {
		t.Fatalf("standard investigate CLI failed: %v\n%s", err, stdout.String())
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		key, value, found := strings.Cut(line, "=")
		if found {
			fields[key] = value
		}
	}
	artifactData, err := os.ReadFile(fields["investigation_json"])
	if err != nil {
		t.Fatal(err)
	}
	var artifact investigation.Artifact
	if err := json.Unmarshal(artifactData, &artifact); err != nil {
		t.Fatal(err)
	}
	weaknesses, secureFalsePositives := 0, 0
	for _, finding := range artifact.Findings {
		if finding.State == "confirmed_weakness" {
			weaknesses++
			if finding.Action.ActionID == "confusing-success-control" {
				secureFalsePositives++
			}
		}
	}
	if weaknesses != 1 || secureFalsePositives != 0 || artifact.Costs.Requests > 28 || artifact.Costs.Mutations > 12 {
		t.Fatalf("unexpected standard CLI artifact: findings=%+v costs=%+v", artifact.Findings, artifact.Costs)
	}
	if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "investigation.v1.schema.json"), fields["investigation_json"]); err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(fields["investigation_json"])
	for _, reference := range artifact.Evidence {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(reference.Path))); err != nil {
			t.Fatalf("ordinary evidence reference %s is unavailable: %v", reference.ID, err)
		}
	}
	for _, forbidden := range []string{"fixture-investigation-token", "X-BotRange-Cell", "Proxy-Authorization"} {
		if bytes.Contains(artifactData, []byte(forbidden)) {
			t.Fatalf("private or blind-label data leaked into CLI artifact: %s", forbidden)
		}
	}
	containers, _ := exec.Command("docker", "ps", "-a", "--filter", "name=botrange-cell-", "--format", "{{.Names}}").Output()
	if strings.TrimSpace(string(containers)) != "" {
		t.Fatalf("isolated worker cleanup residue: %s", containers)
	}
}
