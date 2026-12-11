package investigationrun

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/investigation"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/ocirun"
)

type integrationAgent struct {
	decisions []investigation.AgentDecision
}

func (a *integrationAgent) Next(_ context.Context, _ investigation.AgentContext) (investigation.AgentDecision, error) {
	if len(a.decisions) == 0 {
		return investigation.AgentDecision{Stop: true, StopReason: "The seeded hypothesis and secure control were tested."}, nil
	}
	decision := a.decisions[0]
	a.decisions = a.decisions[1:]
	return decision, nil
}

func TestSharedOCIExecutorInvestigatesOwnedReferenceFixture(t *testing.T) {
	if os.Getenv("BOTRANGE_OCI_INTEGRATION") != "1" {
		t.Skip("set BOTRANGE_OCI_INTEGRATION=1 to run the local Docker fixture")
	}
	image := os.Getenv("BOTRANGE_TEST_IMAGE")
	if image == "" {
		image = "botrange:dev"
	}
	if err := exec.Command("docker", "image", "inspect", image).Run(); err != nil {
		t.Fatal(err)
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
	build, state := observeIntegrationTarget(t, runtime.HostURL)
	if build != "reference.v11" || state == "" {
		t.Fatalf("unexpected owned fixture provenance: build=%q state=%q", build, state)
	}
	keyPath := filepath.Join(workspace, "evidence.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	profile, _, err := investigation.ReadProfile(filepath.Join("..", "..", "testdata", "investigation-profile.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	profile.Target.Origin = runtime.HostURL
	profile.SourceSHA256 = ""
	lifecycle := model.TargetLifecycleConfig{Mode: "managed", Reset: &model.TargetLifecycleRequest{Method: "POST", Path: "/_botrange/reset", ExpectedStatuses: []int{200}}, State: &model.TargetStateAssertion{Method: "GET", Path: "/_botrange/state", DigestHeader: "X-BotRange-State-Digest", ExpectedStatuses: []int{200}}}
	cfg := model.Config{
		Schema:     model.ConfigSchema,
		Target:     model.TargetConfig{Mode: model.TargetLocal, BaseURL: runtime.HostURL, InternalBaseURL: runtime.InternalURL, Lifecycle: lifecycle},
		Detector:   model.DetectorConfig{Adapter: "reference-response"},
		Selection:  model.Selection{Scenarios: []string{"oat-011-catalog-scraping"}},
		Dimensions: model.Dimensions{Runtimes: []string{"R0"}, Controllers: []string{"script"}, Identities: []string{"undeclared"}, Conditions: []model.Condition{{ID: "local", Concurrency: 1, NetworkClass: "local", Fingerprint: "stable"}}},
		Posture:    "observe", LabelMode: "blind", Budgets: model.Budget{Requests: 30, Bytes: 2 << 20, Mutations: 20, Concurrency: 1, RatePerSec: 3, TimeoutSec: 90},
		Health:    model.HealthGuard{MaxServerErrors: 1, MaxRateLimits: 1, MaxLatencyMs: 3000},
		Evidence:  model.EvidenceConfig{PrivateKeyFile: keyPath, RetentionHours: 1, CaptureBodies: false, RedactHeaders: []string{"authorization", "cookie", "set-cookie", "proxy-authorization", "x-botrange-cell"}, RedactQuery: []string{"token", "code", "password", "key"}, RedactBodyFields: []string{"password", "token", "secret", "authorization", "cookie", "email"}, MaxCapturedBodyByte: 4096},
		Isolation: model.Isolation{Mode: "oci", OCICommand: "docker", Image: image}, OutputDir: filepath.Join(workspace, "runs"),
	}
	configPath := filepath.Join(workspace, "config.yaml")
	if err := os.WriteFile(configPath, []byte("owned integration fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(workspace, "investigation")
	executor, err := NewExecutor(cfg, Options{ConfigPath: configPath, OutputRoot: root, Profile: profile, Version: "integration", TargetBuild: build, TargetState: state})
	if err != nil {
		t.Fatal(err)
	}
	agent := &integrationAgent{decisions: []investigation.AgentDecision{
		{Proposal: investigation.Proposal{ActionID: "cross-account-export", AccountAlias: "primary", VariantID: "secondary-subject", Hypothesis: "The advertised export capability may not bind the subject to the selected account.", Expected: "The cross-account export remains denied.", Explanation: "The summary observation advertised a bounded export capability."}},
		{Proposal: investigation.Proposal{ActionID: "confusing-success-control", AccountAlias: "primary", VariantID: "secondary-subject", Hypothesis: "HTTP 200 may still represent a denied business action.", Expected: "The business state remains denied.", Explanation: "Test the fixed secure control to avoid treating HTTP 200 as business success."}},
	}}
	artifact, err := investigation.Run(context.Background(), investigation.EngineInput{InvestigationID: "oci-investigation", Profile: profile, Provider: investigation.ProviderProvenance{Provider: "fixture", Model: "deterministic", Adapter: "fake-provider-v1", Mode: "deterministic_test"}, Agent: agent, Executor: executor})
	if err != nil {
		t.Fatalf("investigation failed: %v; executor aggregate usage=%+v", err, executor.used)
	}
	weaknesses, falseControls := 0, 0
	for _, finding := range artifact.Findings {
		if finding.State == "confirmed_weakness" {
			weaknesses++
			if finding.Action.ActionID == "confusing-success-control" {
				falseControls++
			}
		}
	}
	if weaknesses != 1 || falseControls != 0 || artifact.Costs.Requests > profile.Budget.Traffic.Requests || artifact.Costs.Mutations > profile.Budget.Traffic.Mutations {
		t.Fatalf("unexpected shared execution result: findings=%+v costs=%+v", artifact.Findings, artifact.Costs)
	}
	data, err := json.Marshal(artifact)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"fixture-investigation-token", "X-BotRange-Cell", "Proxy-Authorization"} {
		if strings.Contains(string(data), forbidden) {
			t.Fatalf("private or blind-label data leaked into investigation artifact: %s", forbidden)
		}
	}
	containers, _ := exec.Command("docker", "ps", "-a", "--filter", "name=botrange-cell-", "--format", "{{.Names}}").Output()
	if strings.TrimSpace(string(containers)) != "" {
		t.Fatalf("isolated worker cleanup residue: %s", containers)
	}
}

func observeIntegrationTarget(t *testing.T, origin string) (string, string) {
	t.Helper()
	client := http.Client{Timeout: 2 * time.Second}
	health, err := client.Get(origin + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer health.Body.Close()
	var document struct {
		Build string `json:"build"`
	}
	if err := json.NewDecoder(health.Body).Decode(&document); err != nil {
		t.Fatal(err)
	}
	stateResponse, err := client.Get(origin + "/_botrange/state")
	if err != nil {
		t.Fatal(err)
	}
	defer stateResponse.Body.Close()
	return document.Build, stateResponse.Header.Get("X-BotRange-State-Digest")
}
