package ocirun

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/authflow"
	"github.com/webdecoy/botrange/internal/egress"
	"github.com/webdecoy/botrange/internal/evidence"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/modelaction"
	"github.com/webdecoy/botrange/internal/modelcontroller"
	"github.com/webdecoy/botrange/internal/modelprovider"
	"github.com/webdecoy/botrange/internal/scenario"
	"github.com/webdecoy/botrange/internal/secretprovider"
	"github.com/webdecoy/botrange/internal/tlsboundary"
	"github.com/webdecoy/botrange/internal/worker"
)

type GatewayInput struct {
	Config                  model.Config       `json:"config"`
	Manifest                model.Manifest     `json:"manifest"`
	Target                  model.TargetConfig `json:"target"`
	TargetPinnedAddresses   []string           `json:"target_pinned_addresses,omitempty"`
	TLSCACertificateFile    string             `json:"tls_ca_certificate_file"`
	TLSCAPrivateKeyFile     string             `json:"tls_ca_private_key_file"`
	TLSServerPrivateKeyFile string             `json:"tls_server_private_key_file"`
}

type RunOutput struct {
	Results          []model.CellResult `json:"results"`
	Errors           []string           `json:"errors"`
	EnvironmentFacts map[string]string  `json:"environment_facts,omitempty"`
}

type RunOptions struct {
	MFAProvider         authflow.MFAProvider
	ProviderFactory     ModelProviderFactory
	AdditionalScenarios []model.Scenario
}

type ModelProviderFactory func(context.Context, model.ModelConfig, model.Cell, []byte) (modelprovider.Provider, error)

func Execute(ctx context.Context, cfg model.Config, manifest model.Manifest, configPath, runDir string, options ...RunOptions) (output RunOutput, err error) {
	var runOptions RunOptions
	if len(options) > 1 {
		return output, errors.New("at most one run options value is accepted")
	}
	if len(options) == 1 {
		runOptions = options[0]
	}
	if cfg.Isolation.Mode != "oci" {
		return output, errors.New("OCI isolation is required")
	}
	detectorTokenEnv := ""
	if cfg.Detector.Adapter == "webdecoy-log" || cfg.Detector.Adapter == "generic-log" {
		detectorTokenEnv = strings.TrimSpace(cfg.Detector.Options["token_env"])
		if cfg.Detector.Adapter == "webdecoy-log" && detectorTokenEnv == "" {
			return output, errors.New("webdecoy-log token environment name is unavailable")
		}
		if detectorTokenEnv != "" {
			value, available := os.LookupEnv(detectorTokenEnv)
			if !available || strings.TrimSpace(value) == "" {
				return output, fmt.Errorf("detector authorization environment variable %s is unavailable", detectorTokenEnv)
			}
		}
	}
	if err := command(cfg.Isolation.OCICommand, "image", "inspect", cfg.Isolation.Image); err != nil {
		return output, err
	}
	if cfg.Model.Mode == "interactive_oci" {
		if err := command(cfg.Isolation.OCICommand, "image", "inspect", cfg.Model.ControllerImage); err != nil {
			return output, fmt.Errorf("interactive model controller image unavailable: %w", err)
		}
	}
	providerFactory := runOptions.ProviderFactory
	if providerFactory == nil {
		providerFactory = func(_ context.Context, configured model.ModelConfig, cell model.Cell, credential []byte) (modelprovider.Provider, error) {
			switch configured.Provider {
			case "openai":
				return modelprovider.NewOpenAI(configured.Name, credential, cell.Seed)
			case "lmstudio":
				return modelprovider.NewLMStudio(configured.Name, credential, cell.Seed, configured.Endpoint)
			default:
				return nil, errors.New("unsupported host model provider")
			}
		}
	}
	var providerCredential []byte
	var providerCredentialValues map[string][]byte
	if cfg.Model.Mode == "interactive_host" {
		if cfg.Model.Credentials.Source != "none" {
			credentialName, sources := modelCredentialSources(cfg.Model.Credentials)
			providerCredentialValues, err = secretprovider.Resolve(ctx, []string{credentialName}, sources)
			if err != nil {
				return output, fmt.Errorf("resolve model provider credential: %w", err)
			}
			defer secretprovider.Zero(providerCredentialValues)
			providerCredential = providerCredentialValues[credentialName]
		}
	}
	masterEvidenceKey, err := evidence.LoadKey(cfg.Evidence)
	if err != nil {
		return output, fmt.Errorf("load master evidence key: %w", err)
	}
	var modelTrace modelaction.Trace
	if cfg.Model.ActionTraceFile != "" {
		modelTrace, _, err = modelaction.Read(cfg.Model.ActionTraceFile)
		if err != nil {
			return output, fmt.Errorf("read model action trace: %w", err)
		}
	}
	secretDir, err := os.MkdirTemp("", "botrange-cell-secrets-")
	if err != nil {
		return output, fmt.Errorf("create cell secret directory: %w", err)
	}
	if err := os.Chmod(secretDir, 0o700); err != nil {
		_ = os.RemoveAll(secretDir)
		return output, err
	}
	defer os.RemoveAll(secretDir)
	all, err := scenario.LoadCatalog()
	if err != nil {
		return output, err
	}
	byID := map[string]model.Scenario{}
	for _, value := range all {
		byID[value.ID] = value
	}
	for _, value := range runOptions.AdditionalScenarios {
		if value.ID == "" {
			return output, errors.New("additional scenario id is required")
		}
		if _, exists := byID[value.ID]; exists {
			return output, fmt.Errorf("additional scenario %q collides with the compiled catalog", value.ID)
		}
		byID[value.ID] = value
	}
	suffix := sanitize(manifest.RunID)
	if len(suffix) > 32 {
		suffix = suffix[len(suffix)-32:]
	}
	workerNetwork := "botrange-workers-" + suffix
	modelNetwork := ""
	if cfg.Model.Mode == "interactive_oci" {
		modelNetwork = "botrange-model-" + suffix
	}
	gatewayContainer := "botrange-egress-" + suffix
	workerContainers := make([]string, 0, len(manifest.Cells))
	for _, cell := range manifest.Cells {
		workerContainers = append(workerContainers, "botrange-cell-"+cell.ID)
		if cell.Controller == "model" && cfg.Model.Mode == "interactive_oci" {
			workerContainers = append(workerContainers, "botrange-model-controller-"+cell.ID)
		}
	}
	var targetNetwork string
	var targetPinnedAddresses []string
	removeTargetNetwork := false
	target := cfg.Target
	if cfg.Target.Mode == model.TargetLocal {
		runtime, readErr := ReadRuntime(RuntimePath(filepath.Dir(configPath)))
		if readErr != nil {
			return output, fmt.Errorf("local reference runtime unavailable; run botrange init: %w", readErr)
		}
		if runtimeErr := validateReferenceRuntime(runtime, cfg.Isolation.OCICommand); runtimeErr != nil {
			return output, runtimeErr
		}
		targetNetwork = runtime.Network
		target.BaseURL = cfg.Target.InternalBaseURL
		targetAddress, inspectErr := inspectNetworkIP(cfg.Isolation.OCICommand, runtime.Container, runtime.Network)
		if inspectErr != nil {
			return output, fmt.Errorf("inspect local target network address: %w", inspectErr)
		}
		targetPinnedAddresses = []string{targetAddress}
	} else {
		targetNetwork = "botrange-target-" + suffix
		removeTargetNetwork = true
		if err := command(cfg.Isolation.OCICommand, "network", "create", targetNetwork); err != nil {
			return output, err
		}
	}
	tlsFiles, err := tlsboundary.Generate(secretDir, target.BaseURL, target.AllowSubdomains)
	if err != nil {
		return output, fmt.Errorf("create ephemeral egress TLS boundary: %w", err)
	}
	if err := command(cfg.Isolation.OCICommand, "network", "create", "--internal", workerNetwork); err != nil {
		if removeTargetNetwork {
			_ = command(cfg.Isolation.OCICommand, "network", "rm", targetNetwork)
		}
		return output, err
	}
	defer func() {
		cleanupErr := cleanupRun(cfg.Isolation.OCICommand, workerContainers, gatewayContainer, workerNetwork, func() string {
			if removeTargetNetwork {
				return targetNetwork
			}
			return ""
		}())
		if modelNetwork != "" {
			cleanupErr = errors.Join(cleanupErr, removeNetwork(cfg.Isolation.OCICommand, modelNetwork))
		}
		if err == nil && cleanupErr != nil {
			err = cleanupErr
		}
	}()
	if modelNetwork != "" {
		if err := command(cfg.Isolation.OCICommand, "network", "create", "--internal", modelNetwork); err != nil {
			return output, fmt.Errorf("create interactive model network: %w", err)
		}
		output.EnvironmentFacts = map[string]string{"model_controller_network": "dedicated-internal-no-gateway"}
	}
	detectorAdapterAddress := ""
	if cfg.Detector.Adapter == "grpc-oci" {
		adapterContainer := "botrange-adapter-" + suffix
		workerContainers = append(workerContainers, adapterContainer)
		if err := command(cfg.Isolation.OCICommand, restrictedAdapterArgs(adapterContainer, workerNetwork, cfg.Detector.Options["image"])...); err != nil {
			return output, fmt.Errorf("start external adapter: %w", err)
		}
		if err := waitContainer(ctx, cfg.Isolation.OCICommand, adapterContainer); err != nil {
			return output, fmt.Errorf("wait for external adapter: %w", err)
		}
		adapterIP, inspectErr := inspectNetworkIP(cfg.Isolation.OCICommand, adapterContainer, workerNetwork)
		if inspectErr != nil {
			return output, fmt.Errorf("inspect external adapter network address: %w", inspectErr)
		}
		detectorAdapterAddress, err = networkHostPort(adapterIP, adapterPort)
		if err != nil {
			return output, err
		}
	}
	trafficAdapterAddress := ""
	if cfg.TrafficAdapter != nil && cfg.TrafficAdapter.Kind == "challenge-token-oci" {
		trafficAdapterContainer := "botrange-traffic-adapter-" + suffix
		workerContainers = append(workerContainers, trafficAdapterContainer)
		if err := command(cfg.Isolation.OCICommand, restrictedTrafficAdapterArgs(trafficAdapterContainer, workerNetwork, cfg.TrafficAdapter.Image)...); err != nil {
			return output, fmt.Errorf("start traffic adapter: %w", err)
		}
		if err := waitContainer(ctx, cfg.Isolation.OCICommand, trafficAdapterContainer); err != nil {
			return output, fmt.Errorf("wait for traffic adapter: %w", err)
		}
		adapterIP, inspectErr := inspectNetworkIP(cfg.Isolation.OCICommand, trafficAdapterContainer, workerNetwork)
		if inspectErr != nil {
			return output, fmt.Errorf("inspect traffic adapter network address: %w", inspectErr)
		}
		trafficAdapterAddress, err = networkHostPort(adapterIP, "8084")
		if err != nil {
			return output, err
		}
	}
	if err := os.MkdirAll(runDir, 0o750); err != nil {
		return output, err
	}
	gatewayConfig := cfg
	gatewayConfig.AgentIdentity.PrivateKeyFile = ""
	gatewayConfig.AuthenticatedFlow = nil
	gatewayConfig.Model.Credentials = model.ModelCredentials{}
	gatewayConfig.CI = false
	gatewayInput := GatewayInput{Config: gatewayConfig, Manifest: manifest, Target: target, TargetPinnedAddresses: targetPinnedAddresses, TLSCACertificateFile: "/run/secrets/egress-ca.pem", TLSCAPrivateKeyFile: "/run/secrets/egress-ca-key.pem", TLSServerPrivateKeyFile: "/run/secrets/egress-server-key.pem"}
	gatewayPath := filepath.Join(runDir, "gateway-input.json")
	if err := writeJSON(gatewayPath, gatewayInput, 0o640); err != nil {
		return output, err
	}
	uidgid := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	args := []string{"run", "-d", "--name", gatewayContainer, "--network", targetNetwork, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=256m", "--cpus=1", "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m"}
	args = append(args, hostUserArgs(cfg.Isolation.OCICommand, uidgid)...)
	args = append(args, "-v", gatewayPath+":/input/gateway.json:ro", "-v", tlsFiles.CACertificatePath+":/run/secrets/egress-ca.pem:ro", "-v", tlsFiles.CAPrivateKeyPath+":/run/secrets/egress-ca-key.pem:ro", "-v", tlsFiles.ServerPrivateKeyPath+":/run/secrets/egress-server-key.pem:ro", cfg.Isolation.Image, "internal", "gateway", "--input", "/input/gateway.json", "--listen", "0.0.0.0:8081")
	if err := command(cfg.Isolation.OCICommand, args...); err != nil {
		return output, err
	}
	if err := command(cfg.Isolation.OCICommand, "network", "connect", "--alias", "egress", workerNetwork, gatewayContainer); err != nil {
		return output, err
	}
	if err := waitContainer(ctx, cfg.Isolation.OCICommand, gatewayContainer); err != nil {
		return output, err
	}
	workerGatewayAddress, err := inspectNetworkIP(cfg.Isolation.OCICommand, gatewayContainer, workerNetwork)
	if err != nil {
		return output, fmt.Errorf("inspect egress worker network address: %w", err)
	}
	workerProxyURL, err := proxyURLForAddress(workerGatewayAddress)
	if err != nil {
		return output, err
	}
	if output.EnvironmentFacts == nil {
		output.EnvironmentFacts = map[string]string{}
	}
	output.EnvironmentFacts["https_inspection"] = "ephemeral-target-scoped-ca"
	output.EnvironmentFacts["worker_tls_terminated_by"] = "egress-boundary"
	output.EnvironmentFacts["target_connection_origin"] = "egress-boundary"
	output.EnvironmentFacts["worker_transport_fingerprint_attribution"] = "unavailable-after-egress-termination"
	if len(targetPinnedAddresses) == 1 {
		output.EnvironmentFacts["local_target_network_ip"] = targetPinnedAddresses[0]
		output.EnvironmentFacts["local_target_address_source"] = "oci-runtime-inspection"
	}
	if cfg.Model.Mode == "interactive_oci" || cfg.Model.Mode == "interactive_host" {
		output.EnvironmentFacts["interactive_model_parameter_evidence"] = "transcript-digests-only; search query redacted before durable evidence"
	}
	if cfg.Model.Mode == "interactive_host" {
		output.EnvironmentFacts["model_provider_adapter"] = model.ProviderAdapterFor(cfg.Model.Provider)
		output.EnvironmentFacts["model_provider_endpoint"] = cfg.Model.Endpoint
		if cfg.Model.Provider == "openai" {
			output.EnvironmentFacts["model_provider_endpoint"] = "https://api.openai.com/v1/responses"
		}
		output.EnvironmentFacts["model_inference_broker"] = model.HostInferenceBroker
		output.EnvironmentFacts["model_host_broker_transport"] = "oci-exec-stdio-to-worker-loopback"
		output.EnvironmentFacts["model_provider_credential_source"] = cfg.Model.Credentials.Source
		output.EnvironmentFacts["model_worker_provider_egress"] = "none; provider access terminates at host broker"
	}
	for _, cell := range manifest.Cells {
		switch cell.Runtime {
		case "R1":
			subject, profile, implementation, version := egress.R1TransportProvenance()
			output.EnvironmentFacts["r1_target_connection_subject"] = subject
			output.EnvironmentFacts["r1_transport_profile"] = profile
			output.EnvironmentFacts["r1_transport_implementation"] = implementation + "@" + version
			output.EnvironmentFacts["r1_worker_transport_fingerprint"] = "unavailable"
		case "R3":
			output.EnvironmentFacts["r3_runtime_profile"] = worker.R3BrowserProfile
			output.EnvironmentFacts["r3_runtime_evidence"] = "worker-observed-browser-state-per-request"
		}
	}
	if address, inspectErr := inspectNetworkIP(cfg.Isolation.OCICommand, gatewayContainer, targetNetwork); inspectErr == nil && address != "" {
		output.EnvironmentFacts["egress_target_network_ip"] = address
	}
	output.EnvironmentFacts["egress_worker_network_ip"] = workerGatewayAddress
	for cellIndex, cell := range manifest.Cells {
		if ctx.Err() != nil {
			output.Errors = append(output.Errors, "operator kill: "+ctx.Err().Error())
			return output, ctx.Err()
		}
		if cellIndex > 0 {
			timer := time.NewTimer(time.Second + 10*time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				output.Errors = append(output.Errors, "operator kill while pacing aggregate rate window: "+ctx.Err().Error())
				return output, ctx.Err()
			case <-timer.C:
			}
		}
		s, ok := byID[cell.ScenarioID]
		if !ok {
			output.Errors = append(output.Errors, "scenario missing for cell "+cell.ID)
			continue
		}
		cellDir := filepath.Join(runDir, "cells", cell.ID)
		if err := os.MkdirAll(cellDir, 0o750); err != nil {
			return output, err
		}
		workerConfig := cfg
		workerConfig.Evidence.PrivateKeyEnv = ""
		workerConfig.Evidence.PrivateKeyFile = "/run/secrets/evidence.key"
		workerConfig.AgentIdentity.JWKSFile = ""
		workerConfig.AuthenticatedFlow = nil
		workerConfig.CI = false
		workerConfig.Model.Credentials = model.ModelCredentials{}
		if cell.Controller == "model" && (cfg.Model.Mode == "interactive_oci" || cfg.Model.Mode == "interactive_host") {
			workerConfig.Evidence.RedactQuery = append([]string(nil), cfg.Evidence.RedactQuery...)
			if !slices.Contains(workerConfig.Evidence.RedactQuery, "q") {
				workerConfig.Evidence.RedactQuery = append(workerConfig.Evidence.RedactQuery, "q")
			}
		}
		if cfg.Detector.Adapter == "grpc-oci" {
			workerConfig.Detector.Options = cloneStrings(cfg.Detector.Options)
			workerConfig.Detector.Options["address"] = detectorAdapterAddress
			workerConfig.Detector.Options["expected_name"] = manifest.Environment.AdditionalFacts["detector_adapter_name"]
			workerConfig.Detector.Options["expected_version"] = manifest.Detector.Version
			redactHeaders, _ := json.Marshal(cfg.Evidence.RedactHeaders)
			workerConfig.Detector.Options["redact_headers_json"] = string(redactHeaders)
		}
		if cfg.Detector.Adapter == "webdecoy-log" || cfg.Detector.Adapter == "generic-log" {
			workerConfig.Detector.Options = cloneStrings(cfg.Detector.Options)
			workerConfig.Detector.Options["proxy_url"] = workerProxyURL
			workerConfig.Detector.Options["ca_file"] = "/run/secrets/egress-ca.pem"
		}
		if cell.Identity == "validly_signed" {
			workerConfig.AgentIdentity.PrivateKeyFile = "/run/secrets/agent-private.pem"
		} else {
			workerConfig.AgentIdentity.PrivateKeyFile = ""
		}
		input := worker.Input{Config: workerConfig, Cell: cell, Scenario: s, TargetURL: target.BaseURL, ProxyURL: workerProxyURL, EgressCACertFile: "/run/secrets/egress-ca.pem", EgressCertificateSPKIPin: tlsFiles.ServerSPKIPin, OutputDir: "/output/evidence", EvidenceKeyDerivation: evidence.CellKeyDerivation}
		authenticatedCell := cell.PlanState == "planned" && slices.Contains(s.Capabilities, "authenticated-session")
		if authenticatedCell {
			if cfg.AuthenticatedFlow == nil {
				return output, fmt.Errorf("planned authenticated cell %s has no authenticated_flow", cell.ID)
			}
			input.AuthenticatedSession = &worker.AuthenticatedSessionInput{RecordingPath: "/input/auth-recording.json", RecordingSHA256: cfg.AuthenticatedFlow.RecordingSHA256, SuccessSelector: cfg.AuthenticatedFlow.SuccessSelector, InteractiveMFA: cfg.AuthenticatedFlow.NeedsMFA}
		}
		if cfg.TrafficAdapter != nil && cfg.TrafficAdapter.Kind == "challenge-token-oci" {
			input.TrafficAdapterAddress = trafficAdapterAddress
			input.TrafficAdapterName = manifest.Environment.AdditionalFacts["traffic_adapter_name"]
			input.TrafficAdapterVersion = manifest.Environment.AdditionalFacts["traffic_adapter_version"]
		}
		if cell.Controller == "model" {
			if cfg.Model.Mode == "prerecorded" {
				if modelTrace.ScenarioID != cell.ScenarioID || modelTrace.Model != cfg.Model.Name {
					return output, fmt.Errorf("model trace identity does not match cell %s", cell.ID)
				}
				input.ModelActions = modelTrace.Actions
			}
		}
		inputPath := filepath.Join(cellDir, "input.json")
		if err := writeJSON(inputPath, input, 0o640); err != nil {
			return output, err
		}
		containerName := "botrange-cell-" + cell.ID
		cellKeyPath := filepath.Join(secretDir, cell.ID+".key")
		cellKey := evidence.DeriveCellKey(masterEvidenceKey, cell.ID)
		if err := os.WriteFile(cellKeyPath, []byte(base64.StdEncoding.EncodeToString(cellKey)+"\n"), 0o600); err != nil {
			return output, err
		}
		interactiveCell := cell.Controller == "model" && (cfg.Model.Mode == "interactive_oci" || cfg.Model.Mode == "interactive_host")
		workerArgs := []string{"run"}
		if interactiveCell {
			workerArgs = append(workerArgs, "-d")
		} else {
			workerArgs = append(workerArgs, "--rm")
		}
		workerArgs = append(workerArgs, "--name", containerName, "--network", workerNetwork, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=256", "--memory=768m", "--cpus=1")
		workerArgs = append(workerArgs, browserTmpfsArgs(cfg.Isolation.OCICommand)...)
		workerArgs = append(workerArgs, hostUserArgs(cfg.Isolation.OCICommand, uidgid)...)
		workerArgs = append(workerArgs, "-e", "HOME=/tmp", "-v", cellDir+":/output", "-v", inputPath+":/input/input.json:ro")
		workerArgs = append(workerArgs, "-e", "BOTRANGE_EVIDENCE_KEY_FILE=/run/secrets/evidence.key", "-v", cellKeyPath+":/run/secrets/evidence.key:ro", "-v", tlsFiles.CACertificatePath+":/run/secrets/egress-ca.pem:ro")
		if detectorTokenEnv != "" {
			workerArgs = append(workerArgs, "-e", detectorTokenEnv)
		}
		if cell.Identity == "validly_signed" {
			workerArgs = append(workerArgs, "-v", cfg.AgentIdentity.PrivateKeyFile+":/run/secrets/agent-private.pem:ro")
		}
		if authenticatedCell {
			workerArgs = append(workerArgs, "-v", cfg.AuthenticatedFlow.RecordingFile+":/input/auth-recording.json:ro")
			for _, name := range cfg.AuthenticatedFlow.SecretNames {
				workerArgs = append(workerArgs, "-e", name)
			}
			if cfg.AuthenticatedFlow.NeedsMFA {
				workerArgs = append(workerArgs, "-i")
			}
		}
		workerImageIndex := len(workerArgs)
		workerArgs = append(workerArgs, cfg.Isolation.Image, "internal", "worker", "--input", "/input/input.json", "--output", "/output/result.json")
		var data string
		var runErr error
		var secretValues map[string][]byte
		if authenticatedCell {
			secretValues, runErr = secretprovider.Resolve(ctx, cfg.AuthenticatedFlow.SecretNames, cfg.AuthenticatedFlow.SecretSources)
			if runErr != nil {
				return output, fmt.Errorf("resolve authenticated cell %s secrets: %w", cell.ID, runErr)
			}
		}
		modelTokenPath := ""
		var modelSessionSecret []byte
		var providerSessionData []byte
		var providerSessionPath string
		if interactiveCell {
			var secretErr error
			modelSessionSecret, secretErr = newModelSessionSecret()
			runErr = secretErr
			if runErr != nil {
				return output, runErr
			}
			modelTokenPath = filepath.Join(secretDir, cell.ID+".model-token")
			if runErr = os.WriteFile(modelTokenPath, append(modelSessionSecret, '\n'), 0o600); runErr != nil {
				secretprovider.Zero(map[string][]byte{"token": modelSessionSecret})
				return output, runErr
			}
			injected := []string{"--sysctl", "net.ipv4.ip_forward=0", "--sysctl", "net.ipv6.conf.all.forwarding=0", "-e", "BOTRANGE_MODEL_SESSION_TOKEN_FILE=/run/secrets/model-session-token", "-v", modelTokenPath + ":/run/secrets/model-session-token:ro"}
			workerArgs = append(workerArgs[:workerImageIndex], append(injected, workerArgs[workerImageIndex:]...)...)
		}
		if interactiveCell {
			data, runErr = outputCommandContextWithEnv(ctx, secretValues, cfg.Isolation.OCICommand, workerArgs...)
			if runErr == nil {
				data = ""
			}
			if runErr == nil && cfg.Model.Mode == "interactive_oci" {
				runErr = command(cfg.Isolation.OCICommand, "network", "connect", "--alias", "model-worker", modelNetwork, containerName)
			}
			if runErr == nil {
				runErr = waitContainer(ctx, cfg.Isolation.OCICommand, containerName)
			}
			if runErr == nil && cfg.Model.Mode == "interactive_oci" {
				modelWorkerIP, inspectErr := inspectNetworkIP(cfg.Isolation.OCICommand, containerName, modelNetwork)
				if inspectErr != nil {
					runErr = fmt.Errorf("inspect model worker network address: %w", inspectErr)
				}
				modelEndpoint := ""
				if runErr == nil {
					modelHostPort, addressErr := networkHostPort(modelWorkerIP, "8090")
					if addressErr != nil {
						runErr = addressErr
					} else {
						modelEndpoint = "http://" + modelHostPort + "/mcp"
					}
				}
				if runErr != nil {
					_ = command(cfg.Isolation.OCICommand, "rm", "-f", containerName)
				} else {
					controllerName := "botrange-model-controller-" + cell.ID
					settingsJSON, _ := json.Marshal(cfg.Model.Settings)
					controllerArgs := restrictedModelControllerArgs(cfg.Isolation.OCICommand, controllerName, modelNetwork, cfg.Model.ControllerImage, uidgid, modelTokenPath, modelEndpoint, cell, string(settingsJSON))
					controllerCtx, controllerCancel := context.WithTimeout(ctx, time.Duration(cell.Budget.TimeoutSec)*time.Second)
					_, controllerErr := outputCommandContext(controllerCtx, cfg.Isolation.OCICommand, controllerArgs...)
					controllerCancel()
					if controllerErr != nil {
						runErr = fmt.Errorf("interactive model controller failed")
						_ = command(cfg.Isolation.OCICommand, "rm", "-f", controllerName)
						_ = command(cfg.Isolation.OCICommand, "rm", "-f", containerName)
					} else {
						exitCode, waitErr := outputCommandContext(ctx, cfg.Isolation.OCICommand, "wait", containerName)
						if waitErr != nil || strings.TrimSpace(exitCode) != "0" {
							runErr = fmt.Errorf("interactive worker exited unsuccessfully")
						}
						_ = command(cfg.Isolation.OCICommand, "rm", "-f", containerName)
					}
				}
			} else if runErr == nil {
				workerCanExitCleanly := false
				brokerCtx, brokerCancel := context.WithTimeout(ctx, time.Duration(min(cell.Budget.TimeoutSec, cfg.Model.Limits.TimeoutSeconds))*time.Second)
				actionSession, connectErr := modelcontroller.StartOCIActionBridge(brokerCtx, cfg.Isolation.OCICommand, containerName)
				if connectErr != nil {
					runErr = connectErr
					_ = command(cfg.Isolation.OCICommand, "rm", "-f", containerName)
				} else {
					workerCanExitCleanly = true
					provider, providerErr := providerFactory(brokerCtx, cfg.Model, cell, providerCredential)
					var brokerErr error
					if providerErr != nil {
						runErr = providerErr
						_, _ = actionSession.Call(brokerCtx, modelaction.Action{Name: "finish", Params: map[string]string{"reason": "provider initialization failed"}})
					} else {
						providerSession, runBrokerErr := modelprovider.Run(brokerCtx, provider, actionSession, modelprovider.SessionInput{CellID: cell.ID, Trial: cell.Trial, Seed: cell.Seed, Provider: cfg.Model.Provider, Model: cfg.Model.Name, Endpoint: cfg.Model.Endpoint, CredentialSource: cfg.Model.Credentials.Source, Limits: cfg.Model.Limits})
						brokerErr = runBrokerErr
						if closer, ok := provider.(interface{ Close() }); ok {
							closer.Close()
						}
						providerSessionPath = filepath.Join(cellDir, "evidence", "model-provider-session.json")
						providerSessionData, providerErr = modelprovider.WriteSession(providerSessionPath, providerSession)
						runErr = errors.Join(runErr, brokerErr, providerErr)
					}
					finished := actionSession.Finished()
					_ = actionSession.Close()
					if (brokerErr != nil || providerErr != nil) && !finished {
						finalizeCtx, finalizeCancel := context.WithTimeout(context.Background(), 3*time.Second)
						finalizeSession, finalizeErr := modelcontroller.StartOCIActionBridge(finalizeCtx, cfg.Isolation.OCICommand, containerName)
						if finalizeErr == nil {
							_, finalizeErr = finalizeSession.Call(finalizeCtx, modelaction.Action{Name: "finish", Params: map[string]string{"reason": "host inference broker stopped"}})
							_ = finalizeSession.Close()
						}
						finalizeCancel()
						if finalizeErr != nil {
							runErr = errors.Join(runErr, errors.New("host inference broker could not finalize the isolated worker"))
						}
					}
				}
				brokerCancel()
				if workerCanExitCleanly {
					waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
					exitCode, waitErr := outputCommandContext(waitCtx, cfg.Isolation.OCICommand, "wait", containerName)
					waitCancel()
					if waitErr != nil || strings.TrimSpace(exitCode) != "0" {
						runErr = errors.Join(runErr, errors.New("interactive worker exited unsuccessfully"))
					}
				}
				_ = command(cfg.Isolation.OCICommand, "rm", "-f", containerName)
			}
		} else if authenticatedCell && cfg.AuthenticatedFlow.NeedsMFA {
			data, runErr = outputMFACommandContextWithEnv(ctx, runOptions.MFAProvider, secretValues, cfg.Isolation.OCICommand, workerArgs...)
		} else {
			data, runErr = outputCommandContextWithEnv(ctx, secretValues, cfg.Isolation.OCICommand, workerArgs...)
		}
		secretprovider.Zero(secretValues)
		secretprovider.ZeroBytes(modelSessionSecret)
		if modelTokenPath != "" {
			if removeErr := os.Remove(modelTokenPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				output.Errors = append(output.Errors, fmt.Sprintf("cell %s model token cleanup failed: %v", cell.ID, removeErr))
			}
		}
		if removeErr := os.Remove(cellKeyPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			output.Errors = append(output.Errors, fmt.Sprintf("cell %s secret cleanup failed: %v", cell.ID, removeErr))
		}
		containerFailure := ""
		if runErr != nil {
			containerFailure = fmt.Sprintf("cell %s container failed: %v: %s", cell.ID, runErr, strings.TrimSpace(data))
		}
		resultData, readErr := os.ReadFile(filepath.Join(cellDir, "result.json"))
		if readErr != nil {
			if containerFailure != "" {
				output.Errors = append(output.Errors, containerFailure)
			}
			output.Errors = append(output.Errors, fmt.Sprintf("cell %s result unavailable: %v", cell.ID, readErr))
			continue
		}
		var workerOutput worker.Output
		if decodeErr := json.Unmarshal(resultData, &workerOutput); decodeErr != nil {
			if containerFailure != "" {
				output.Errors = append(output.Errors, containerFailure)
			}
			output.Errors = append(output.Errors, fmt.Sprintf("cell %s result invalid: %v", cell.ID, decodeErr))
			continue
		}
		for index := range workerOutput.Result.Evidence {
			if strings.HasPrefix(workerOutput.Result.Evidence[index].Path, "/output/") {
				workerOutput.Result.Evidence[index].Path = filepath.Join(cellDir, strings.TrimPrefix(workerOutput.Result.Evidence[index].Path, "/output/"))
			}
		}
		if len(providerSessionData) > 0 {
			sum := sha256.Sum256(providerSessionData)
			workerOutput.Result.Evidence = append(workerOutput.Result.Evidence, model.EvidenceSummary{
				Kind: "model-provider-session", Path: providerSessionPath, SHA256: hex.EncodeToString(sum[:]), Shareable: true, Encrypted: false,
				Provenance: model.Provenance{Observer: model.PlaneHarness, Implementation: model.HostInferenceBroker, ImplementationVer: "1", CapturedAt: time.Now().UTC(), TransportAttribution: "provider control-plane metadata only; no target transport observation"},
			})
		}
		output.Results = append(output.Results, workerOutput.Result)
		if workerOutput.Error != "" {
			output.Errors = append(output.Errors, fmt.Sprintf("cell %s: %s", cell.ID, workerOutput.Error))
		} else if containerFailure != "" {
			output.Errors = append(output.Errors, containerFailure)
		}
	}
	browserInvestigation := false
	for _, scenario := range runOptions.AdditionalScenarios {
		for _, step := range scenario.Steps {
			if step.Action == "investigation-browser" {
				browserInvestigation = true
			}
		}
	}
	if browserInvestigation {
		if err := command(cfg.Isolation.OCICommand, "stop", "--time", "5", gatewayContainer); err != nil {
			return output, fmt.Errorf("stop browser accounting gateway: %w", err)
		}
		logs, err := outputCommandContext(ctx, cfg.Isolation.OCICommand, "logs", gatewayContainer)
		if err != nil {
			return output, fmt.Errorf("read browser accounting gateway: %w", err)
		}
		if err := applyGatewayUsage(&output, logs); err != nil {
			return output, err
		}
		for i := range output.Results {
			r := &output.Results[i]
			usagePath := filepath.Join(runDir, "cells", r.Cell.ID, "gateway-usage.json")
			usage := map[string]any{"schema": "gateway-usage.v1", "cell_id": r.Cell.ID, "requests": r.Requests, "bytes": r.Bytes, "mutations": r.Mutations, "source": "egress boundary final counters", "includes": "navigation, assets, challenge and lifecycle traffic"}
			data, err := json.MarshalIndent(usage, "", "  ")
			if err != nil {
				return output, err
			}
			if err := os.WriteFile(usagePath, data, 0600); err != nil {
				return output, err
			}
			hash := sha256.Sum256(data)
			r.Evidence = append(r.Evidence, model.EvidenceSummary{Kind: "gateway-usage", Path: usagePath, SHA256: hex.EncodeToString(hash[:]), Shareable: true, Provenance: model.Provenance{Observer: model.PlaneHarness, Implementation: "egress boundary final accounting", ImplementationVer: "1", CapturedAt: time.Now().UTC(), TransportAttribution: "traffic counters only"}})
		}

	}
	if err := writeJSON(filepath.Join(runDir, "results.json"), output, 0o640); err != nil {
		return output, err
	}
	return output, nil
}

func cleanupRun(oci string, workers []string, gateway, workerNetwork, targetNetwork string) error {
	return cleanupRunWith(command, oci, workers, gateway, workerNetwork, targetNetwork)
}

func cleanupRunWith(run func(string, ...string) error, oci string, workers []string, gateway, workerNetwork, targetNetwork string) error {
	var failures []error
	for _, worker := range workers {
		if safeName(worker) {
			if err := run(oci, "rm", "-f", worker); err != nil && !strings.Contains(err.Error(), "No such container") {
				failures = append(failures, err)
			}
		}
	}
	if safeName(gateway) {
		if err := run(oci, "rm", "-f", gateway); err != nil && !strings.Contains(err.Error(), "No such container") {
			failures = append(failures, err)
		}
	}
	for _, network := range []string{workerNetwork, targetNetwork} {
		if network != "" && safeName(network) {
			if err := removeNetworkWith(run, oci, network, 10, time.Sleep); err != nil {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}
func waitContainer(ctx context.Context, oci, name string) error {
	for i := 0; i < 50; i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		data, err := output(oci, "inspect", "-f", "{{.State.Running}}", name)
		if err == nil && strings.TrimSpace(data) == "true" {
			time.Sleep(250 * time.Millisecond)
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	logs, _ := output(oci, "logs", name)
	return fmt.Errorf("container %s failed to start: %s", name, logs)
}
func writeJSON(path string, value any, mode os.FileMode) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, mode)
}
func outputCommandContext(ctx context.Context, name string, args ...string) (string, error) {
	return outputCommandContextWithEnv(ctx, nil, name, args...)
}

func outputCommandContextWithEnv(ctx context.Context, secrets map[string][]byte, name string, args ...string) (string, error) {
	value := exec.CommandContext(ctx, name, args...)
	value.Env = mergedSecretEnvironment(os.Environ(), secrets)
	data, err := value.CombinedOutput()
	return string(data), err
}

func mergedSecretEnvironment(base []string, secrets map[string][]byte) []string {
	if len(secrets) == 0 {
		return base
	}
	names := make([]string, 0, len(secrets))
	for name := range secrets {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]string, 0, len(base)+len(names))
	for _, item := range base {
		keep := true
		for _, name := range names {
			if strings.HasPrefix(item, name+"=") {
				keep = false
				break
			}
		}
		if keep {
			out = append(out, item)
		}
	}
	for _, name := range names {
		out = append(out, name+"="+string(secrets[name]))
	}
	return out
}

func configuredSecretSources(cfg model.Config, recordingPath string) map[string]model.SecretSourceConfig {
	if cfg.AuthenticatedFlow == nil || recordingPath == "" {
		return nil
	}
	absolute, err := filepath.Abs(recordingPath)
	if err != nil || filepath.Clean(absolute) != filepath.Clean(cfg.AuthenticatedFlow.RecordingFile) {
		return nil
	}
	return cfg.AuthenticatedFlow.SecretSources
}

const modelCredentialSecretName = "BOTRANGE_INTERNAL_MODEL_PROVIDER_CREDENTIAL"

func modelCredentialSources(credentials model.ModelCredentials) (string, map[string]model.SecretSourceConfig) {
	switch credentials.Source {
	case "environment":
		return credentials.EnvironmentVariable, map[string]model.SecretSourceConfig{
			credentials.EnvironmentVariable: {Provider: "environment"},
		}
	case "macos-keychain":
		return modelCredentialSecretName, map[string]model.SecretSourceConfig{
			modelCredentialSecretName: {Provider: "macos-keychain", Service: credentials.Service, Account: credentials.Account, Keychain: credentials.Keychain},
		}
	default:
		return modelCredentialSecretName, map[string]model.SecretSourceConfig{
			modelCredentialSecretName: {Provider: credentials.Source},
		}
	}
}

func inspectNetworkIP(oci, container, network string) (string, error) {
	data, err := output(oci, "inspect", "--format", "{{json .NetworkSettings.Networks}}", container)
	if err != nil {
		return "", err
	}
	return parseNetworkIP([]byte(strings.TrimSpace(data)), network)
}

func parseNetworkIP(data []byte, network string) (string, error) {
	var networks map[string]struct {
		IPAddress string `json:"IPAddress"`
	}
	if err := json.Unmarshal(data, &networks); err != nil {
		return "", err
	}
	value, ok := networks[network]
	if !ok || net.ParseIP(value.IPAddress) == nil {
		return "", fmt.Errorf("network %q has no valid container IP address", network)
	}
	return value.IPAddress, nil
}
func sanitize(value string) string {
	value = strings.ToLower(value)
	var builder strings.Builder
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			builder.WriteRune(r)
		}
	}
	return builder.String()
}

func cloneStrings(values map[string]string) map[string]string {
	out := make(map[string]string, len(values)+3)
	for key, value := range values {
		out[key] = value
	}
	return out
}
