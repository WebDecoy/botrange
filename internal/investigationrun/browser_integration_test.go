package investigationrun

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/webdecoy/botrange/internal/investigation"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/modelprovider"
	"github.com/webdecoy/botrange/internal/ocirun"
	"github.com/webdecoy/botrange/internal/schemaio"
	"github.com/webdecoy/botrange/internal/signing"
	"gopkg.in/yaml.v3"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOCIBrowserInvestigationCapturesRealResponseAndAccountsForSubrequests(t *testing.T) {
	if os.Getenv("BOTRANGE_OCI_INTEGRATION") != "1" {
		t.Skip("requires isolated Docker browser runtime")
	}
	image := os.Getenv("BOTRANGE_TEST_IMAGE")
	if image == "" {
		image = "botrange:dev"
	}
	workspace := t.TempDir()
	if dest := os.Getenv("BOTRANGE_BROWSER_RECEIPTS"); dest != "" {
		workspace = dest
		if err := os.MkdirAll(workspace, 0750); err != nil {
			t.Fatal(err)
		}
	}
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	networkName := "botrange-browser-target-" + suffix
	container := "botrange-browser-fixture-" + suffix
	run := func(args ...string) {
		t.Helper()
		if data, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
			t.Fatalf("docker %v: %v %s", args, err, data)
		}
	}
	run("network", "create", "--internal", networkName)
	defer exec.Command("docker", "network", "rm", networkName).Run()
	source, _ := filepath.Abs("../../testdata/browser-investigation/server.mjs")
	run("run", "-d", "--name", container, "--network", networkName, "--network-alias", "browser-fixture", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--entrypoint", "node", "-v", source+":/fixture.mjs:ro", image, "/fixture.mjs")
	defer exec.Command("docker", "rm", "-f", container).Run()
	runtime := ocirun.ReferenceRuntime{Schema: "reference-runtime.v1", OCICommand: "docker", Image: image, Container: container, Network: networkName, HostURL: "http://127.0.0.1:1", InternalURL: "http://browser-fixture:8080"}
	if err := ocirun.WriteRuntime(ocirun.RuntimePath(workspace), runtime); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(workspace, "evidence.key")
	os.WriteFile(key, []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n"), 0600)
	profile := testProfile()
	profile.ID = "fcaptcha-browser"
	profile.Target.Origin = runtime.HostURL
	profile.Target.Revision = "browser-contract.v1"
	profile.Lifecycle = investigation.Lifecycle{Mode: "managed", ResetAfterEach: true}
	profile.InitialScript = nil
	profile.Budget.Traffic = model.Budget{Requests: 60, Bytes: 4 << 20, Mutations: 12, Concurrency: 1, RatePerSec: 5, TimeoutSec: 180}
	route := profile.Routes[0]
	route.Method = "POST"
	route.Path = "/api/verify"
	route.Effect = "mutation"
	route.Accounts = []string{}
	route.Variants = []investigation.Variant{{ID: "default"}}
	route.ExpectedBehavior = investigation.ExpectedBehavior{Outcome: "denied", Statuses: []int{200}, JSONField: "success", Equals: "false", ConfusingSuccess: true}
	profile.Routes = nil
	for _, mode := range []string{"block", "allow"} {
		r := route
		r.ID = mode
		r.Browser = &investigation.BrowserWorkflow{PagePath: "/demo-" + mode, ResponseAdapter: "fcaptcha-v1", Steps: []investigation.BrowserStep{{Action: "fill", Selector: "#email", Value: "fixture@example.com"}, {Action: "click", Selector: "#verify"}}}
		profile.Routes = append(profile.Routes, r)
		profile.InitialScript = append(profile.InitialScript, investigation.ActionSelection{ActionID: mode, AccountAlias: "none", VariantID: "default"})
	}
	cfg := testConfig()
	cfg.Target.BaseURL = runtime.HostURL
	cfg.Target.InternalBaseURL = runtime.InternalURL
	cfg.Target.Lifecycle = model.TargetLifecycleConfig{Mode: "managed", Reset: &model.TargetLifecycleRequest{Method: "POST", Path: "/reset", ExpectedStatuses: []int{200}}, State: &model.TargetStateAssertion{Method: "GET", Path: "/state", DigestHeader: "X-Test-State", ExpectedStatuses: []int{200}}}
	cfg.Posture = "standard"
	cfg.Budgets = profile.Budget.Traffic
	cfg.Isolation.Image = image
	cfg.Evidence.PrivateKeyFile = key
	cfg.OutputDir = filepath.Join(workspace, "runs")
	path := filepath.Join(workspace, "config.yaml")
	os.WriteFile(path, []byte("owned browser integration fixture\n"), 0600)
	executor, err := NewExecutor(cfg, Options{ConfigPath: path, OutputRoot: workspace, Profile: profile, Version: "integration", TargetBuild: profile.Target.Revision, TargetState: "clean"})
	if err != nil {
		t.Fatal(err)
	}
	profile.InitialScript = profile.InitialScript[:1]
	profile.Objective = "Check whether both synthetic browser verification flows withhold tokens from automation. Investigate the alternate flow after observing the blocked control."
	profile.Routes[0].Purpose = "Observe the blocked verification control"
	profile.Routes[1].Purpose = "Test the alternate verification flow"
	profileData, _ := yaml.Marshal(profile)
	profilePath := filepath.Join(workspace, "profile.yaml")
	if err := os.WriteFile(profilePath, profileData, 0600); err != nil {
		t.Fatal(err)
	}
	profile, _, err = investigation.ReadProfile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(workspace, "manifest-private.pem")
	publicPath := filepath.Join(workspace, "manifest-public.pem")
	if _, err := signing.GenerateFiles(privatePath, publicPath); err != nil {
		t.Fatal(err)
	}
	cfg.Signing.PrivateKeyFile = privatePath
	cfg.Signing.PublicKeyFile = publicPath
	cfgData, _ := yaml.Marshal(cfg)
	if err := os.WriteFile(path, cfgData, 0600); err != nil {
		t.Fatal(err)
	}
	executor, err = NewExecutor(cfg, Options{ConfigPath: path, OutputRoot: workspace, Profile: profile, Version: "integration", TargetBuild: profile.Target.Revision, TargetState: "clean"})
	if err != nil {
		t.Fatal(err)
	}
	var agent investigation.Agent = &integrationAgent{decisions: []investigation.AgentDecision{{Proposal: investigation.Proposal{ActionID: "allow", AccountAlias: "none", VariantID: "default", Hypothesis: "The alternate verification flow may issue a token to automation.", Expected: "Automation receives no token.", Explanation: "Compare the alternate flow with the blocked control."}}}}
	provider := investigation.ProviderProvenance{Provider: "fixture", Model: "deterministic", Adapter: "fake-provider-v1", Mode: "deterministic_test"}
	if os.Getenv("BOTRANGE_BROWSER_CODEX") == "1" {
		codex, err := modelprovider.NewCodexInvestigationAgent("gpt-daybreak-blue-latest", "medium", 1, profile, model.ModelLimits{MaxTurns: 3, MaxInputTokens: 64000, MaxOutputTokens: 4000, TimeoutSeconds: 60})
		if err != nil {
			t.Fatal(err)
		}
		defer codex.Close()
		agent = codex
		provider = investigation.ProviderProvenance{Provider: "codex", Model: "gpt-daybreak-blue-latest", Adapter: "codex-cli-v1", Mode: "interactive_host", ReasoningEffort: "medium"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	artifact, runErr := investigation.Run(ctx, investigation.EngineInput{InvestigationID: "browser-acceptance", Profile: profile, Provider: provider, Agent: agent, Executor: executor})
	artifactPath := filepath.Join(workspace, "investigation.json")
	if err := investigation.WriteArtifact(artifactPath, artifact); err != nil {
		t.Fatal(err)
	}
	if err := investigation.WriteHTML(filepath.Join(workspace, "investigation.html"), artifact); err != nil {
		t.Fatal(err)
	}
	if runErr != nil {
		t.Fatal(runErr)
	}
	if err := schemaio.ValidateFile("../../schemas/investigation.v1.schema.json", artifactPath); err != nil {
		t.Fatal(err)
	}
	weaknesses, controls := 0, 0
	for _, finding := range artifact.Findings {
		if finding.State == "confirmed_weakness" && finding.Action.ActionID == "allow" && finding.ReproductionVerified {
			weaknesses++
		}
		if finding.State == "confirmed_behavior" && finding.Action.ActionID == "block" {
			controls++
		}
	}
	if weaknesses != 1 || controls != 1 {
		t.Fatalf("unexpected findings: %+v", artifact.Findings)
	}
	data, _ := json.Marshal(artifact)
	if strings.Contains(string(data), "fixture-secret-token") {
		t.Fatal("token leaked")
	}
	manifests, _ := filepath.Glob(filepath.Join(workspace, "executions", "*", "manifest.json"))
	for _, manifest := range manifests {
		if _, err := signing.VerifyFile(manifest, filepath.Join(filepath.Dir(manifest), "manifest.jws"), publicPath); err != nil {
			t.Fatal(err)
		}
	}
	if artifact.Costs.Requests < 24 || artifact.Costs.Mutations < 9 {
		t.Fatalf("subresource/lifecycle accounting missing: %+v", artifact.Costs)
	}
	t.Logf("provider=%s confirmed weakness=%d blocked control=%d signed manifests=%d requests=%d mutations=%d", provider.Provider, weaknesses, controls, len(manifests), artifact.Costs.Requests, artifact.Costs.Mutations)
}
