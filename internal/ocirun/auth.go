package ocirun

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/authflow"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/secretprovider"
	"github.com/webdecoy/botrange/internal/tlsboundary"
)

func ReplayAuth(ctx context.Context, cfg model.Config, configPath, recordingPath, outputDir, successSelector string, timeout int, options ...RunOptions) (result authflow.Result, resultErr error) {
	var runOptions RunOptions
	if len(options) > 1 {
		return result, errors.New("at most one run options value is accepted")
	}
	if len(options) == 1 {
		runOptions = options[0]
	}
	_, validation, err := authflow.Read(recordingPath, cfg.Target.BaseURL)
	if err != nil {
		return result, err
	}
	if validation.NeedsMFA && runOptions.MFAProvider == nil {
		return result, errors.New("interactive MFA completion requires an explicitly enabled one-time input provider")
	}
	if cfg.Isolation.Mode != "oci" {
		return result, errors.New("OCI isolation is required")
	}
	if err := command(cfg.Isolation.OCICommand, "image", "inspect", cfg.Isolation.Image); err != nil {
		return result, err
	}
	suffix := time.Now().UTC().Format("20060102t150405")
	workerNetwork := "botrange-auth-workers-" + suffix
	gatewayContainer := "botrange-auth-egress-" + suffix
	workerContainer := "botrange-auth-worker-" + suffix
	target := cfg.Target
	targetNetwork := ""
	var targetPinnedAddresses []string
	removeTargetNetwork := false
	if cfg.Target.Mode == model.TargetLocal {
		runtime, readErr := ReadRuntime(RuntimePath(filepath.Dir(configPath)))
		if readErr != nil {
			return result, fmt.Errorf("local reference runtime unavailable: %w", readErr)
		}
		if runtimeErr := validateReferenceRuntime(runtime, cfg.Isolation.OCICommand); runtimeErr != nil {
			return result, runtimeErr
		}
		targetNetwork, target.BaseURL = runtime.Network, cfg.Target.InternalBaseURL
		targetAddress, inspectErr := inspectNetworkIP(cfg.Isolation.OCICommand, runtime.Container, runtime.Network)
		if inspectErr != nil {
			return result, fmt.Errorf("inspect local target network address: %w", inspectErr)
		}
		targetPinnedAddresses = []string{targetAddress}
	} else {
		targetNetwork = "botrange-auth-target-" + suffix
		removeTargetNetwork = true
		if err := command(cfg.Isolation.OCICommand, "network", "create", targetNetwork); err != nil {
			return result, err
		}
	}
	secretDir, err := os.MkdirTemp("", "botrange-auth-tls-")
	if err != nil {
		return result, err
	}
	if err := os.Chmod(secretDir, 0o700); err != nil {
		_ = os.RemoveAll(secretDir)
		return result, err
	}
	defer os.RemoveAll(secretDir)
	tlsFiles, err := tlsboundary.Generate(secretDir, target.BaseURL, target.AllowSubdomains)
	if err != nil {
		return result, fmt.Errorf("create ephemeral egress TLS boundary: %w", err)
	}
	if err := command(cfg.Isolation.OCICommand, "network", "create", "--internal", workerNetwork); err != nil {
		if removeTargetNetwork {
			_ = command(cfg.Isolation.OCICommand, "network", "rm", targetNetwork)
		}
		return result, err
	}
	defer func() {
		cleanupErr := cleanupRun(cfg.Isolation.OCICommand, []string{workerContainer}, gatewayContainer, workerNetwork, func() string {
			if removeTargetNetwork {
				return targetNetwork
			}
			return ""
		}())
		if resultErr == nil && cleanupErr != nil {
			resultErr = cleanupErr
		}
	}()
	if err := os.MkdirAll(outputDir, 0o750); err != nil {
		return result, err
	}
	cell := model.Cell{ID: "a07c0e3a0000000000000001", Kind: "baseline", ScenarioID: "non-scoring-auth-replay", ScenarioVersion: 1, OAT: []string{"OAT-008"}, Runtime: "R2", Controller: "script", Identity: "undeclared", Condition: model.Condition{ID: "auth-replay", Concurrency: 1, NetworkClass: "configured", Fingerprint: "stable"}, Posture: cfg.Posture, LabelMode: "blind", ExpectedTrafficClass: "human-operated-authentication", Seed: 1, Budget: cfg.Budgets, PlanState: "planned"}
	manifest := model.Manifest{Schema: model.ManifestSchema, RunID: "auth-" + suffix, PlanID: strings.Repeat("0", 64), BotRangeVersion: "auth-replay", ScoringVersion: model.ScoringVersion, CreatedAt: time.Now().UTC(), ConfigHash: strings.Repeat("0", 64), Target: model.TargetState{Mode: cfg.Target.Mode, BaseURL: cfg.Target.BaseURL, Build: "non-scoring", StateDigest: "non-scoring", Lifecycle: cfg.Target.Lifecycle}, Detector: model.DetectorEnv{Adapter: cfg.Detector.Adapter, Version: "non-scoring", ConfigDigest: strings.Repeat("0", 64), Capabilities: []string{}}, Cells: []model.Cell{cell}, EvidenceHashes: []model.NamedHash{}}
	gatewayPath := filepath.Join(outputDir, "gateway-input.json")
	gatewayConfig := cfg
	gatewayConfig.AuthenticatedFlow = nil
	gatewayConfig.CI = false
	if err := writeJSON(gatewayPath, GatewayInput{Config: gatewayConfig, Manifest: manifest, Target: target, TargetPinnedAddresses: targetPinnedAddresses, TLSCACertificateFile: "/run/secrets/egress-ca.pem", TLSCAPrivateKeyFile: "/run/secrets/egress-ca-key.pem", TLSServerPrivateKeyFile: "/run/secrets/egress-server-key.pem"}, 0o640); err != nil {
		return result, err
	}
	uidgid := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	gatewayArgs := []string{"run", "-d", "--name", gatewayContainer, "--network", targetNetwork, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=256m", "--cpus=1", "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m"}
	gatewayArgs = append(gatewayArgs, hostUserArgs(cfg.Isolation.OCICommand, uidgid)...)
	gatewayArgs = append(gatewayArgs, "-v", gatewayPath+":/input/gateway.json:ro", "-v", tlsFiles.CACertificatePath+":/run/secrets/egress-ca.pem:ro", "-v", tlsFiles.CAPrivateKeyPath+":/run/secrets/egress-ca-key.pem:ro", "-v", tlsFiles.ServerPrivateKeyPath+":/run/secrets/egress-server-key.pem:ro", cfg.Isolation.Image, "internal", "gateway", "--input", "/input/gateway.json", "--listen", "0.0.0.0:8081")
	if err := command(cfg.Isolation.OCICommand, gatewayArgs...); err != nil {
		return result, err
	}
	if err := command(cfg.Isolation.OCICommand, "network", "connect", "--alias", "egress", workerNetwork, gatewayContainer); err != nil {
		return result, err
	}
	if err := waitContainer(ctx, cfg.Isolation.OCICommand, gatewayContainer); err != nil {
		return result, err
	}
	workerGatewayAddress, err := inspectNetworkIP(cfg.Isolation.OCICommand, gatewayContainer, workerNetwork)
	if err != nil {
		return result, fmt.Errorf("inspect egress worker network address: %w", err)
	}
	workerProxyURL, err := proxyURLForAddress(workerGatewayAddress)
	if err != nil {
		return result, err
	}
	workerInput := authflow.Input{PublicOrigin: cfg.Target.BaseURL, InternalOrigin: target.BaseURL, ProxyURL: workerProxyURL, EgressCertificateSPKIPin: tlsFiles.ServerSPKIPin, CellID: cell.ID, SuccessSelector: successSelector, Timeout: timeout, InteractiveMFA: validation.NeedsMFA}
	inputPath := filepath.Join(outputDir, "auth-input.json")
	if err := writeJSON(inputPath, workerInput, 0o640); err != nil {
		return result, err
	}
	absoluteRecording, err := filepath.Abs(recordingPath)
	if err != nil {
		return result, err
	}
	workerArgs := []string{"run", "--rm", "--name", workerContainer, "--network", workerNetwork, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=256", "--memory=768m", "--cpus=1"}
	workerArgs = append(workerArgs, browserTmpfsArgs(cfg.Isolation.OCICommand)...)
	workerArgs = append(workerArgs, hostUserArgs(cfg.Isolation.OCICommand, uidgid)...)
	workerArgs = append(workerArgs, "-e", "HOME=/tmp", "-v", outputDir+":/output", "-v", inputPath+":/input/auth.json:ro", "-v", absoluteRecording+":/input/recording.json:ro", "-v", tlsFiles.CACertificatePath+":/run/secrets/egress-ca.pem:ro")
	for _, name := range validation.SecretNames {
		workerArgs = append(workerArgs, "-e", name)
	}
	if validation.NeedsMFA {
		workerArgs = append(workerArgs, "-i")
	}
	workerArgs = append(workerArgs, cfg.Isolation.Image, "internal", "auth-replay", "--input", "/input/auth.json", "--recording", "/input/recording.json", "--output", "/output/auth-result.json")
	var data string
	secretValues, err := secretprovider.Resolve(ctx, validation.SecretNames, configuredSecretSources(cfg, recordingPath))
	if err != nil {
		return result, err
	}
	if validation.NeedsMFA {
		data, err = outputMFACommandContextWithEnv(ctx, runOptions.MFAProvider, secretValues, cfg.Isolation.OCICommand, workerArgs...)
	} else {
		data, err = outputCommandContextWithEnv(ctx, secretValues, cfg.Isolation.OCICommand, workerArgs...)
	}
	secretprovider.Zero(secretValues)
	if err != nil {
		return result, fmt.Errorf("authentication worker failed: %w: %s", err, strings.TrimSpace(data))
	}
	resultData, err := os.ReadFile(filepath.Join(outputDir, "auth-result.json"))
	if err != nil {
		return result, err
	}
	if err := json.Unmarshal(resultData, &result); err != nil {
		return result, err
	}
	if result.Schema != authflow.Schema || !result.Authenticated || result.CookiesPersisted || result.InteractiveMFA != validation.NeedsMFA || result.MFACompleted != validation.NeedsMFA {
		return result, errors.New("authentication worker returned an invalid result")
	}
	return result, nil
}
