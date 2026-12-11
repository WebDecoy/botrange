package ocirun

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/modelaction"
	"github.com/webdecoy/botrange/internal/modelprovider"
	"github.com/webdecoy/botrange/internal/schemaio"
)

type feedbackDrivenProvider struct {
	turn     int
	feedback []modelaction.Feedback
}

type blockingIntegrationProvider struct{}

func (blockingIntegrationProvider) Next(ctx context.Context, _ *modelaction.Feedback, _ int) (modelprovider.Decision, error) {
	<-ctx.Done()
	return modelprovider.Decision{}, ctx.Err()
}

func (p *feedbackDrivenProvider) Next(_ context.Context, feedback *modelaction.Feedback, remaining int) (modelprovider.Decision, error) {
	if remaining < 2 {
		return modelprovider.Decision{}, errors.New("output allowance was not propagated")
	}
	if feedback != nil {
		p.feedback = append(p.feedback, *feedback)
	}
	p.turn++
	usage := modelprovider.Usage{InputTokens: 10, OutputTokens: 2, TotalTokens: 12}
	switch p.turn {
	case 1:
		if feedback != nil {
			return modelprovider.Decision{}, errors.New("initial turn unexpectedly received feedback")
		}
		return modelprovider.Decision{ResponseID: "sensitive-fixture-response-one", Action: modelaction.Action{Name: "catalog"}, Usage: usage}, nil
	case 2:
		if feedback == nil || feedback.State != "executed" || len(feedback.ResponseStatuses) == 0 || feedback.ResponseStatuses[0] != 200 {
			return modelprovider.Decision{}, errors.New("catalog feedback was not the real successful worker outcome")
		}
		return modelprovider.Decision{ResponseID: "sensitive-fixture-response-two", Action: modelaction.Action{Name: "search", Params: map[string]string{"query": "private-provider-query"}}, Usage: usage}, nil
	case 3:
		if feedback == nil || feedback.State != "executed" || len(feedback.ResponseStatuses) == 0 || feedback.ResponseStatuses[0] != 404 {
			return modelprovider.Decision{}, errors.New("search feedback was not the real owned-fixture outcome")
		}
		return modelprovider.Decision{ResponseID: "sensitive-fixture-response-three", Action: modelaction.Action{Name: "finish", Params: map[string]string{"reason": "bounded fixture complete"}}, Usage: usage}, nil
	default:
		return modelprovider.Decision{}, errors.New("provider received an unexpected turn")
	}
}

func TestOCIHostInferenceBrokerEndToEndWithDeterministicProvider(t *testing.T) {
	if os.Getenv("BOTRANGE_OCI_INTEGRATION") != "1" {
		t.Skip("set BOTRANGE_OCI_INTEGRATION=1 to run the local OCI fixture")
	}
	ociCommand := os.Getenv("BOTRANGE_TEST_OCI_COMMAND")
	if ociCommand == "" {
		ociCommand = "docker"
	}
	if ociCommand != "docker" && ociCommand != "podman" {
		t.Fatalf("BOTRANGE_TEST_OCI_COMMAND must be docker or podman, got %q", ociCommand)
	}
	image := os.Getenv("BOTRANGE_TEST_IMAGE")
	if image == "" {
		image = "botrange:dev"
	}
	if err := command(ociCommand, "image", "inspect", image); err != nil {
		t.Fatal(err)
	}
	suffix := strings.ToLower(time.Now().UTC().Format("150405"))
	targetNetwork := "botrange-target-provider-" + suffix
	targetContainer := "botrange-provider-target-" + suffix
	_ = command(ociCommand, "rm", "-f", targetContainer)
	_ = command(ociCommand, "network", "rm", targetNetwork)
	if err := command(ociCommand, "network", "create", targetNetwork); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = command(ociCommand, "rm", "-f", targetContainer)
		_ = command(ociCommand, "network", "rm", targetNetwork)
	}()
	if err := command(ociCommand, "run", "-d", "--name", targetContainer, "--network", targetNetwork, "--network-alias", "owned-target", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=32", "--memory=128m", "--cpus=0.5", "--user", "65532:65532", image, "internal", "owned-target-fixture", "--listen", "0.0.0.0:8080"); err != nil {
		t.Fatal(err)
	}
	if err := waitContainer(context.Background(), ociCommand, targetContainer); err != nil {
		t.Fatal(err)
	}

	workspace := t.TempDir()
	if err := WriteRuntime(RuntimePath(workspace), ReferenceRuntime{Schema: "reference-runtime.v1", OCICommand: ociCommand, Image: image, Container: targetContainer, Network: targetNetwork, HostURL: "http://127.0.0.1:1", InternalURL: "http://owned-target:8080"}); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(workspace, "evidence.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const credentialEnvironment = "BOTRANGE_HOST_PROVIDER_E2E_KEY"
	const credentialValue = "local-provider-fixture-secret-never-sent-live"
	t.Setenv(credentialEnvironment, credentialValue)
	lifecycle := model.TargetLifecycleConfig{Mode: "read_only"}
	budget := model.Budget{Requests: 12, Bytes: 1 << 20, Mutations: 0, Concurrency: 1, RatePerSec: 3, TimeoutSec: 30}
	cell := model.Cell{ID: "0000000000000000000000aa", RunSetID: "1111111111111111111111aa", Trial: 1, Seed: 42, Kind: "attack", ScenarioID: "oat-011-catalog-scraping", ScenarioVersion: 1, RouteSelector: "public-catalog", RouteBindings: []model.RouteBinding{{Path: "/catalog", Method: "GET", EndpointType: "document", Provenance: "owned provider integration fixture", Confidence: "high", Parameters: []string{}}}, OAT: []string{"OAT-011"}, Runtime: "R0", Controller: "model", Identity: "undeclared", Condition: model.Condition{ID: "owned-local", Concurrency: 1, NetworkClass: "local", Fingerprint: "stable"}, Posture: "observe", LabelMode: "blind", ExpectedTrafficClass: "automation", Budget: budget, PlanState: "planned"}
	limits := model.ModelLimits{MaxTurns: 4, MaxInputTokens: 100, MaxOutputTokens: 16, TimeoutSeconds: 20}
	cfg := model.Config{Schema: model.ConfigSchema, Target: model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:1", InternalBaseURL: "http://owned-target:8080", Lifecycle: lifecycle}, Detector: model.DetectorConfig{Adapter: "generic-response"}, Budgets: model.Budget{Requests: 20, Bytes: 2 << 20, Mutations: 0, Concurrency: 1, RatePerSec: 3, TimeoutSec: 60}, Health: model.HealthGuard{MaxServerErrors: 2, MaxRateLimits: 2, MaxLatencyMs: 3000}, Evidence: model.EvidenceConfig{PrivateKeyFile: keyPath, RetentionHours: 1, RedactHeaders: []string{"proxy-authorization", "x-botrange-cell"}, RedactQuery: []string{"q"}, MaxCapturedBodyByte: 1024}, Model: model.ModelConfig{Provider: "openai", Name: "gpt-fixture", Mode: "interactive_host", Credentials: model.ModelCredentials{Source: "environment", EnvironmentVariable: credentialEnvironment}, Limits: limits}, Isolation: model.Isolation{Mode: "oci", OCICommand: ociCommand, Image: image}}
	manifest := model.Manifest{Schema: model.ManifestSchema, RunID: "20261211T120000Z-000000000000", PlanID: strings.Repeat("0", 64), BotRangeVersion: "integration", ScoringVersion: model.ScoringVersion, CreatedAt: time.Now().UTC(), ConfigHash: strings.Repeat("0", 64), Target: model.TargetState{Mode: model.TargetLocal, BaseURL: cfg.Target.BaseURL, Build: "owned-fixture", StateDigest: "not_applicable", Lifecycle: lifecycle}, Detector: model.DetectorEnv{Adapter: "generic-response", Version: "1", ConfigDigest: strings.Repeat("0", 64), Capabilities: []string{"action"}}, Model: &model.ModelState{Provider: "openai", Name: "gpt-fixture", Mode: "interactive_host", SettingsDigest: strings.Repeat("1", 64), Protocol: "mcp-streamable-http-v1", ProviderAdapter: model.OpenAIResponsesAdapter, Endpoint: "https://api.openai.com/v1/responses", Broker: model.HostInferenceBroker, CredentialSource: "environment", Limits: &limits}, Cells: []model.Cell{cell}, EvidenceHashes: []model.NamedHash{}}
	configPath := filepath.Join(workspace, "config.yaml")
	if err := os.WriteFile(configPath, []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider := &feedbackDrivenProvider{}
	factory := func(_ context.Context, configured model.ModelConfig, actualCell model.Cell, credential []byte) (modelprovider.Provider, error) {
		if configured.Provider != "openai" || configured.Name != "gpt-fixture" || actualCell.ID != cell.ID || !bytes.Equal(credential, []byte(credentialValue)) {
			return nil, errors.New("provider factory did not receive exact host-only configuration and credential")
		}
		inspectData, inspectErr := outputCommandContext(context.Background(), ociCommand, "inspect", "botrange-cell-"+cell.ID)
		if inspectErr != nil {
			return nil, inspectErr
		}
		if strings.Contains(inspectData, credentialValue) || strings.Contains(inspectData, credentialEnvironment) || strings.Contains(inspectData, "8090/tcp") {
			return nil, errors.New("worker received provider credentials or a published control port")
		}
		var inspected []struct {
			HostConfig struct {
				PortBindings map[string]any `json:"PortBindings"`
			} `json:"HostConfig"`
			NetworkSettings struct {
				Networks map[string]any `json:"Networks"`
			} `json:"NetworkSettings"`
		}
		if err := json.Unmarshal([]byte(inspectData), &inspected); err != nil || len(inspected) != 1 || len(inspected[0].HostConfig.PortBindings) != 0 || len(inspected[0].NetworkSettings.Networks) != 1 {
			return nil, errors.New("worker isolation inspection was unexpected")
		}
		for network := range inspected[0].NetworkSettings.Networks {
			internal, err := outputCommandContext(context.Background(), ociCommand, "network", "inspect", "--format", "{{.Internal}}", network)
			if err != nil || strings.TrimSpace(internal) != "true" {
				return nil, errors.New("worker network was not internal")
			}
		}
		return provider, nil
	}
	runDir := filepath.Join(workspace, "run")
	output, err := Execute(context.Background(), cfg, manifest, configPath, runDir, RunOptions{ProviderFactory: factory})
	if err != nil {
		t.Fatal(err)
	}
	if len(output.Errors) != 0 || len(output.Results) != 1 || len(provider.feedback) != 2 {
		t.Fatalf("result=%+v errors=%v feedback=%+v", output.Results, output.Errors, provider.feedback)
	}
	var transcriptPath, sessionPath string
	providerEvidence := 0
	for _, item := range output.Results[0].Evidence {
		switch item.Kind {
		case "model-action-transcript":
			transcriptPath = item.Path
		case "model-provider-session":
			providerEvidence++
			sessionPath = item.Path
			if item.Provenance.Observer != model.PlaneHarness || item.Provenance.Implementation != model.HostInferenceBroker {
				t.Fatalf("provider evidence has incorrect provenance: %+v", item.Provenance)
			}
		}
	}
	if transcriptPath == "" || sessionPath == "" || providerEvidence != 1 {
		t.Fatalf("provider evidence missing: %+v", output.Results[0].Evidence)
	}
	if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "model-action-transcript.v1.schema.json"), transcriptPath); err != nil {
		t.Fatal(err)
	}
	if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "model-provider-session.v1.schema.json"), sessionPath); err != nil {
		t.Fatal(err)
	}
	var transcript modelaction.Transcript
	transcriptData, _ := os.ReadFile(transcriptPath)
	if err := json.Unmarshal(transcriptData, &transcript); err != nil {
		t.Fatal(err)
	}
	if len(transcript.Entries) != 3 || transcript.Entries[0].Action != "catalog" || transcript.Entries[1].Action != "search" || transcript.Entries[2].Action != "finish" || transcript.ProviderAdapter != model.OpenAIResponsesAdapter || transcript.Broker != model.HostInferenceBroker {
		t.Fatalf("unexpected host transcript: %+v", transcript)
	}
	err = filepath.Walk(runDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil || info.IsDir() {
			return walkErr
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		for _, forbidden := range []string{credentialValue, credentialEnvironment, "private-provider-query", "sensitive-fixture-response"} {
			if bytes.Contains(data, []byte(forbidden)) {
				return errors.New("private model-provider material leaked into " + path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if containers, _ := outputCommandContext(context.Background(), ociCommand, "ps", "-a", "--filter", "name=botrange-cell-"+cell.ID, "--format", "{{.Names}}"); strings.TrimSpace(containers) != "" {
		t.Fatalf("worker cleanup residue: %s", containers)
	}
	if controllers, _ := outputCommandContext(context.Background(), ociCommand, "ps", "-a", "--filter", "name=botrange-model-controller-"+cell.ID, "--format", "{{.Names}}"); strings.TrimSpace(controllers) != "" {
		t.Fatalf("unexpected controller-image residue: %s", controllers)
	}

	localCell := cell
	localCell.ID = "0000000000000000000000cc"
	localCell.RunSetID = "1111111111111111111111cc"
	localCell.Seed = 44
	localConfig := cfg
	localConfig.Model = model.ModelConfig{Provider: "lmstudio", Name: "publisher/local-fixture", Mode: "interactive_host", Endpoint: model.DefaultLMStudioEndpoint, Credentials: model.ModelCredentials{Source: "none"}, Limits: limits}
	localManifest := manifest
	localManifest.RunID = "20261211T120002Z-000000000000"
	localManifest.Cells = []model.Cell{localCell}
	localManifest.Model = &model.ModelState{Provider: "lmstudio", Name: "publisher/local-fixture", Mode: "interactive_host", SettingsDigest: strings.Repeat("3", 64), Protocol: "mcp-streamable-http-v1", ProviderAdapter: model.LMStudioResponsesAdapter, Endpoint: model.DefaultLMStudioEndpoint, Broker: model.HostInferenceBroker, CredentialSource: "none", Limits: &limits}
	localProvider := &feedbackDrivenProvider{}
	localFactory := func(_ context.Context, configured model.ModelConfig, actualCell model.Cell, credential []byte) (modelprovider.Provider, error) {
		if configured.Provider != "lmstudio" || configured.Endpoint != model.DefaultLMStudioEndpoint || actualCell.ID != localCell.ID || len(credential) != 0 {
			return nil, errors.New("LM Studio factory received incorrect configuration or credential material")
		}
		return localProvider, nil
	}
	localRunDir := filepath.Join(workspace, "lmstudio-run")
	localOutput, err := Execute(context.Background(), localConfig, localManifest, configPath, localRunDir, RunOptions{ProviderFactory: localFactory})
	if err != nil || len(localOutput.Errors) != 0 || len(localOutput.Results) != 1 {
		t.Fatalf("LM Studio ordinary execution failed: err=%v errors=%v results=%d", err, localOutput.Errors, len(localOutput.Results))
	}
	localTranscriptPath := filepath.Join(localRunDir, "cells", localCell.ID, "evidence", "model-action-transcript.json")
	localSessionPath := filepath.Join(localRunDir, "cells", localCell.ID, "evidence", "model-provider-session.json")
	if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "model-action-transcript.v1.schema.json"), localTranscriptPath); err != nil {
		t.Fatal(err)
	}
	if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "model-provider-session.v1.schema.json"), localSessionPath); err != nil {
		t.Fatal(err)
	}
	var localSession modelprovider.Session
	localSessionData, _ := os.ReadFile(localSessionPath)
	if err := json.Unmarshal(localSessionData, &localSession); err != nil || localSession.ProviderAdapter != model.LMStudioResponsesAdapter || localSession.Endpoint != model.DefaultLMStudioEndpoint || localSession.CredentialSource != "none" {
		t.Fatalf("LM Studio provenance is inaccurate: session=%+v err=%v", localSession, err)
	}
	if containers, _ := outputCommandContext(context.Background(), ociCommand, "ps", "-a", "--filter", "name=botrange-cell-"+localCell.ID, "--format", "{{.Names}}"); strings.TrimSpace(containers) != "" {
		t.Fatalf("LM Studio worker cleanup residue: %s", containers)
	}

	timeoutCell := cell
	timeoutCell.ID = "0000000000000000000000bb"
	timeoutCell.RunSetID = "1111111111111111111111bb"
	timeoutCell.Seed = 43
	timeoutLimits := limits
	timeoutLimits.TimeoutSeconds = 1
	timeoutConfig := cfg
	timeoutConfig.Model.Limits = timeoutLimits
	timeoutManifest := manifest
	timeoutManifest.RunID = "20261211T120001Z-000000000000"
	timeoutManifest.Cells = []model.Cell{timeoutCell}
	timeoutManifest.Model = &model.ModelState{Provider: "openai", Name: "gpt-fixture", Mode: "interactive_host", SettingsDigest: strings.Repeat("2", 64), Protocol: "mcp-streamable-http-v1", ProviderAdapter: model.OpenAIResponsesAdapter, Endpoint: "https://api.openai.com/v1/responses", Broker: model.HostInferenceBroker, CredentialSource: "environment", Limits: &timeoutLimits}
	timeoutFactory := func(_ context.Context, _ model.ModelConfig, _ model.Cell, credential []byte) (modelprovider.Provider, error) {
		if !bytes.Equal(credential, []byte(credentialValue)) {
			return nil, errors.New("timeout provider did not receive the exact host-only credential")
		}
		return blockingIntegrationProvider{}, nil
	}
	timeoutRunDir := filepath.Join(workspace, "timeout-run")
	timeoutOutput, err := Execute(context.Background(), timeoutConfig, timeoutManifest, configPath, timeoutRunDir, RunOptions{ProviderFactory: timeoutFactory})
	if err != nil {
		t.Fatal(err)
	}
	if len(timeoutOutput.Results) != 1 || len(timeoutOutput.Errors) == 0 {
		t.Fatalf("timeout run did not preserve both result and failure: results=%d errors=%v", len(timeoutOutput.Results), timeoutOutput.Errors)
	}
	timeoutSessionPath := ""
	for _, item := range timeoutOutput.Results[0].Evidence {
		if item.Kind == "model-provider-session" {
			timeoutSessionPath = item.Path
		}
	}
	if timeoutSessionPath == "" {
		t.Fatalf("timeout run omitted provider provenance: %+v", timeoutOutput.Results[0].Evidence)
	}
	if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "model-provider-session.v1.schema.json"), timeoutSessionPath); err != nil {
		t.Fatal(err)
	}
	var timeoutSession modelprovider.Session
	timeoutSessionData, err := os.ReadFile(timeoutSessionPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(timeoutSessionData, &timeoutSession); err != nil {
		t.Fatal(err)
	}
	if timeoutSession.Outcome != "timeout" || len(timeoutSession.Turns) != 0 {
		t.Fatalf("timeout provenance is inaccurate: %+v", timeoutSession)
	}
	timeoutTranscript := filepath.Join(timeoutRunDir, "cells", timeoutCell.ID, "evidence", "model-action-transcript.json")
	if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "model-action-transcript.v1.schema.json"), timeoutTranscript); err != nil {
		t.Fatal(err)
	}
	if containers, _ := outputCommandContext(context.Background(), ociCommand, "ps", "-a", "--filter", "name=botrange-cell-"+timeoutCell.ID, "--format", "{{.Names}}"); strings.TrimSpace(containers) != "" {
		t.Fatalf("timeout worker cleanup residue: %s", containers)
	}
}
