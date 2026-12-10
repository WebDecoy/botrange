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

	"github.com/webdecoy/botrange/internal/discovery"
	"github.com/webdecoy/botrange/internal/model"
)

func Discover(ctx context.Context, cfg model.Config, configPath, outputDir string, options discovery.Options, suppliedRoutes []discovery.Route, suppliedOnly bool) (doc discovery.Document, resultErr error) {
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
	removeTargetNetwork := false
	if cfg.Target.Mode == model.TargetLocal {
		runtime, err := ReadRuntime(RuntimePath(filepath.Dir(configPath)))
		if err != nil {
			return doc, fmt.Errorf("local reference runtime unavailable: %w", err)
		}
		targetNetwork, target.BaseURL = runtime.Network, cfg.Target.InternalBaseURL
	} else {
		targetNetwork = "botrange-discovery-target-" + suffix
		removeTargetNetwork = true
		if err := command(cfg.Isolation.OCICommand, "network", "create", targetNetwork); err != nil {
			return doc, err
		}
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
	manifest := model.Manifest{Schema: model.ManifestSchema, RunID: "discovery-" + suffix, PlanID: strings.Repeat("0", 64), BotRangeVersion: "discovery", ScoringVersion: model.ScoringVersion, CreatedAt: time.Now().UTC(), ConfigHash: strings.Repeat("0", 64), Target: model.TargetState{Mode: cfg.Target.Mode, BaseURL: cfg.Target.BaseURL, Build: "non-scoring", StateDigest: "non-scoring"}, Detector: model.DetectorEnv{Adapter: cfg.Detector.Adapter, Version: "non-scoring", ConfigDigest: strings.Repeat("0", 64), Capabilities: []string{}}, Cells: []model.Cell{cell}, EvidenceHashes: []model.NamedHash{}}
	gatewayPath := filepath.Join(outputDir, "gateway-input.json")
	if err := writeJSON(gatewayPath, GatewayInput{Config: cfg, Manifest: manifest, Target: target}, 0o640); err != nil {
		return doc, err
	}
	uidgid := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	args := []string{"run", "-d", "--name", gatewayContainer, "--network", targetNetwork, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=256m", "--cpus=1", "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m", "--user", uidgid, "-v", gatewayPath + ":/input/gateway.json:ro", cfg.Isolation.Image, "internal", "gateway", "--input", "/input/gateway.json", "--listen", "0.0.0.0:8081"}
	if err := command(cfg.Isolation.OCICommand, args...); err != nil {
		return doc, err
	}
	if err := command(cfg.Isolation.OCICommand, "network", "connect", "--alias", "egress", workerNetwork, gatewayContainer); err != nil {
		return doc, err
	}
	if err := waitContainer(ctx, cfg.Isolation.OCICommand, gatewayContainer); err != nil {
		return doc, err
	}
	input := discovery.Input{
		TargetURL:      target.BaseURL,
		OutputOrigin:   cfg.Target.BaseURL,
		ProxyURL:       "http://egress:8081",
		CellID:         cell.ID,
		Options:        options,
		SuppliedRoutes: suppliedRoutes,
		SuppliedOnly:   suppliedOnly,
	}
	inputPath := filepath.Join(outputDir, "discovery-input.json")
	if err := writeJSON(inputPath, input, 0o640); err != nil {
		return doc, err
	}
	outputPath := filepath.Join(outputDir, "discovery.json")
	workerArgs := []string{"run", "--rm", "--name", workerContainer, "--network", workerNetwork, "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=256", "--memory=768m", "--cpus=1", "--tmpfs", "/tmp:rw,nosuid,size=128m", "--tmpfs", "/tmp/.X11-unix:rw,nosuid,size=1m,mode=1777,uid=0,gid=0", "--user", uidgid, "-e", "HOME=/tmp", "-v", outputDir + ":/output", "-v", inputPath + ":/input/discovery.json:ro", cfg.Isolation.Image, "internal", "discovery", "--input", "/input/discovery.json", "--output", "/output/discovery.json"}
	data, err := outputCommandContext(ctx, cfg.Isolation.OCICommand, workerArgs...)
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
