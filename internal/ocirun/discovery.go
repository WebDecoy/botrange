package ocirun

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/authflow"
	"github.com/webdecoy/botrange/internal/discovery"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/secretprovider"
	"github.com/webdecoy/botrange/internal/tlsboundary"
)

func Discover(ctx context.Context, cfg model.Config, configPath, outputDir string, options discovery.Options, suppliedRoutes []discovery.Route, suppliedOnly bool, authRecordingPath, authSuccessSelector string) (doc discovery.Document, resultErr error) {
	options.UpstreamProxy = cfg.Egress != nil && cfg.Egress.UpstreamProxy != nil
	var authValidation authflow.Validation
	if options.Authenticated {
		_, validation, err := authflow.Read(authRecordingPath, cfg.Target.BaseURL)
		if err != nil {
			return doc, err
		}
		if validation.NeedsMFA {
			return doc, errors.New("authenticated discovery cannot continue through interactive MFA without a user UI channel")
		}
		if err := authflow.ValidateSuccessSelector(authSuccessSelector); err != nil {
			return doc, err
		}
		data, err := os.ReadFile(authRecordingPath)
		if err != nil {
			return doc, err
		}
		sum := sha256.Sum256(data)
		if fmt.Sprintf("%x", sum[:]) != options.AuthSHA256 {
			return doc, errors.New("authenticated discovery recording digest changed before isolation")
		}
		authValidation = validation
	} else if authRecordingPath != "" || authSuccessSelector != "" || options.AuthWrites {
		return doc, errors.New("authenticated discovery inputs require options.authenticated")
	}
	if cfg.Isolation.Mode != "oci" {
		return doc, errors.New("OCI isolation is required")
	}
	if err := command(cfg.Isolation.OCICommand, "image", "inspect", cfg.Isolation.Image); err != nil {
		return doc, err
	}
	suffix := time.Now().UTC().Format("20060102t150405")
	workerNetwork := "botrange-discovery-workers-" + suffix
	gatewayContainer := "botrange-discovery-egress-" + suffix
	workerContainer := "botrange-discovery-worker-" + suffix
	target := cfg.Target
	targetNetwork := ""
	var targetPinnedAddresses []string
	removeTargetNetwork := false
	if cfg.Target.Mode == model.TargetLocal {
		runtime, err := ReadRuntime(RuntimePath(filepath.Dir(configPath)))
		if err != nil {
			return doc, fmt.Errorf("local reference runtime unavailable: %w", err)
		}
		if runtimeErr := validateReferenceRuntime(runtime, cfg.Isolation.OCICommand); runtimeErr != nil {
			return doc, runtimeErr
		}
		targetNetwork, target.BaseURL = runtime.Network, cfg.Target.InternalBaseURL
		targetAddress, inspectErr := inspectNetworkIP(cfg.Isolation.OCICommand, runtime.Container, runtime.Network)
		if inspectErr != nil {
			return doc, fmt.Errorf("inspect local target network address: %w", inspectErr)
		}
		targetPinnedAddresses = []string{targetAddress}
	} else {
		targetNetwork = "botrange-discovery-target-" + suffix
		removeTargetNetwork = true
		if err := command(cfg.Isolation.OCICommand, "network", "create", targetNetwork); err != nil {
			return doc, err
		}
	}
	secretDir, err := os.MkdirTemp("", "botrange-discovery-tls-")
	if err != nil {
		return doc, err
	}
	if err := os.Chmod(secretDir, 0o700); err != nil {
		_ = os.RemoveAll(secretDir)
		return doc, err
	}
	defer os.RemoveAll(secretDir)
	tlsFiles, err := tlsboundary.Generate(secretDir, target.BaseURL, target.AllowSubdomains)
	if err != nil {
		return doc, fmt.Errorf("create ephemeral egress TLS boundary: %w", err)
	}
	if err := command(cfg.Isolation.OCICommand, "network", "create", "--internal", workerNetwork); err != nil {
		if removeTargetNetwork {
			_ = command(cfg.Isolation.OCICommand, "network", "rm", targetNetwork)
		}
		return doc, err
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
		return doc, err
	}
	cell := model.Cell{ID: "d15c0e3a0000000000000001", Kind: "attack", ScenarioID: "non-scoring-discovery", ScenarioVersion: 1, OAT: []string{"OAT-018"}, Runtime: "R2", Controller: "script", Identity: "undeclared", Condition: model.Condition{ID: "discovery", Concurrency: 1, NetworkClass: "configured", Fingerprint: "stable"}, Posture: cfg.Posture, LabelMode: "blind", ExpectedTrafficClass: "automation", Seed: 1, Budget: cfg.Budgets, PlanState: "planned"}
	manifest := model.Manifest{Schema: model.ManifestSchema, RunID: "discovery-" + suffix, PlanID: strings.Repeat("0", 64), BotRangeVersion: "discovery", ScoringVersion: model.ScoringVersion, CreatedAt: time.Now().UTC(), ConfigHash: strings.Repeat("0", 64), Target: model.TargetState{Mode: cfg.Target.Mode, BaseURL: cfg.Target.BaseURL, Build: "non-scoring", StateDigest: "non-scoring", Lifecycle: cfg.Target.Lifecycle}, Detector: model.DetectorEnv{Adapter: cfg.Detector.Adapter, Version: "non-scoring", ConfigDigest: strings.Repeat("0", 64), Capabilities: []string{}}, Cells: []model.Cell{cell}, EvidenceHashes: []model.NamedHash{}}
	gatewayPath := filepath.Join(outputDir, "gateway-input.json")
	gatewayConfig := cfg
	gatewayConfig.AuthenticatedFlow = nil
	if err := writeJSON(gatewayPath, GatewayInput{Config: gatewayConfig, Manifest: manifest, Target: target, TargetPinnedAddresses: targetPinnedAddresses, TLSCACertificateFile: "/run/secrets/egress-ca.pem", TLSCAPrivateKeyFile: "/run/secrets/egress-ca-key.pem", TLSServerPrivateKeyFile: "/run/secrets/egress-server-key.pem"}, 0o640); err != nil {
		return doc, err
	}
	uidgid := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	args := []string{"run", "-d", "--name", gatewayContainer, "--network", targetNetwork, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=256m", "--cpus=1", "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m"}
	args = append(args, hostUserArgs(cfg.Isolation.OCICommand, uidgid)...)
	args = append(args, "-v", gatewayPath+":/input/gateway.json:ro", "-v", tlsFiles.CACertificatePath+":/run/secrets/egress-ca.pem:ro", "-v", tlsFiles.CAPrivateKeyPath+":/run/secrets/egress-ca-key.pem:ro", "-v", tlsFiles.ServerPrivateKeyPath+":/run/secrets/egress-server-key.pem:ro", cfg.Isolation.Image, "internal", "gateway", "--input", "/input/gateway.json", "--listen", "0.0.0.0:8081")
	if err := command(cfg.Isolation.OCICommand, args...); err != nil {
		return doc, err
	}
	if err := command(cfg.Isolation.OCICommand, "network", "connect", "--alias", "egress", workerNetwork, gatewayContainer); err != nil {
		return doc, err
	}
	if err := waitContainer(ctx, cfg.Isolation.OCICommand, gatewayContainer); err != nil {
		return doc, err
	}
	workerGatewayAddress, err := inspectNetworkIP(cfg.Isolation.OCICommand, gatewayContainer, workerNetwork)
	if err != nil {
		return doc, fmt.Errorf("inspect egress worker network address: %w", err)
	}
	workerProxyURL, err := proxyURLForAddress(workerGatewayAddress)
	if err != nil {
		return doc, err
	}
	input := discovery.Input{
		TargetURL:                target.BaseURL,
		OutputOrigin:             cfg.Target.BaseURL,
		ProxyURL:                 workerProxyURL,
		EgressCertificateSPKIPin: tlsFiles.ServerSPKIPin,
		CellID:                   cell.ID,
		Options:                  options,
		SuppliedRoutes:           suppliedRoutes,
		SuppliedOnly:             suppliedOnly,
	}
	if options.Authenticated {
		input.AuthRecording = "/input/auth-recording.json"
		input.AuthSelector = authSuccessSelector
	}
	inputPath := filepath.Join(outputDir, "discovery-input.json")
	if err := writeJSON(inputPath, input, 0o640); err != nil {
		return doc, err
	}
	outputPath := filepath.Join(outputDir, "discovery.json")
	workerArgs := []string{"run", "--rm", "--name", workerContainer, "--network", workerNetwork, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=256", "--memory=768m", "--cpus=1"}
	workerArgs = append(workerArgs, browserTmpfsArgs(cfg.Isolation.OCICommand)...)
	workerArgs = append(workerArgs, hostUserArgs(cfg.Isolation.OCICommand, uidgid)...)
	workerArgs = append(workerArgs, "-e", "HOME=/tmp", "-v", outputDir+":/output", "-v", inputPath+":/input/discovery.json:ro", "-v", tlsFiles.CACertificatePath+":/run/secrets/egress-ca.pem:ro")
	if options.Authenticated {
		absoluteRecording, err := filepath.Abs(authRecordingPath)
		if err != nil {
			return doc, err
		}
		workerArgs = append(workerArgs, "-v", absoluteRecording+":/input/auth-recording.json:ro")
		for _, name := range authValidation.SecretNames {
			workerArgs = append(workerArgs, "-e", name)
		}
	}
	workerArgs = append(workerArgs, cfg.Isolation.Image, "internal", "discovery", "--input", "/input/discovery.json", "--output", "/output/discovery.json")
	secretValues, err := secretprovider.Resolve(ctx, authValidation.SecretNames, configuredSecretSources(cfg, authRecordingPath))
	if err != nil {
		return doc, err
	}
	data, err := outputCommandContextWithEnv(ctx, secretValues, cfg.Isolation.OCICommand, workerArgs...)
	secretprovider.Zero(secretValues)
	if err != nil {
		return doc, fmt.Errorf("discovery worker failed: %w: %s", err, strings.TrimSpace(data))
	}
	resultData, err := os.ReadFile(outputPath)
	if err != nil {
		return doc, err
	}
	if err := json.Unmarshal(resultData, &doc); err != nil {
		return doc, err
	}
	if doc.Schema != discovery.Schema || !doc.NonScoring {
		return doc, errors.New("discovery worker returned an invalid document")
	}
	return doc, nil
}
