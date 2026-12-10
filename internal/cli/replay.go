package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/adapter"
	"github.com/webdecoy/botrange/internal/config"
	"github.com/webdecoy/botrange/internal/evidence"
	manifestio "github.com/webdecoy/botrange/internal/manifest"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/ocirun"
	"github.com/webdecoy/botrange/internal/ownership"
	"github.com/webdecoy/botrange/internal/planner"
	"github.com/webdecoy/botrange/internal/report"
	"github.com/webdecoy/botrange/internal/runstore"
	"github.com/webdecoy/botrange/internal/scenario"
	"github.com/webdecoy/botrange/internal/scoring"
)

func newReplay() *cobra.Command {
	var configPath, confirmation string
	cmd := &cobra.Command{Use: "replay <finding-bundle>", Short: "Re-run one stored finding through the isolated worker pipeline", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := config.Load(configPath)
		if err != nil {
			return err
		}
		cell, source, sourceRunDir, err := loadReplayFinding(args[0], cfg)
		if err != nil {
			return err
		}
		if cell.Kind != "attack" || cell.PlanState != "planned" {
			return errors.New("only a planned attack finding can be replayed")
		}
		if cfg.Target.Mode != source.Target.Mode || cfg.Target.BaseURL != source.Target.BaseURL {
			return errors.New("replay target mode and base URL must exactly match the stored manifest")
		}
		if cfg.Detector.Adapter != source.Detector.Adapter {
			return errors.New("replay detector adapter must match the stored manifest")
		}
		if err := requirePostureConfirmation(cmd.InOrStdin(), cmd.ErrOrStderr(), cell.Posture, confirmation, "replay"); err != nil {
			return err
		}
		cfg.Posture, cfg.LabelMode = cell.Posture, cell.LabelMode
		cfg.Selection.Scenarios = []string{cell.ScenarioID}
		cfg.Dimensions.Runtimes = []string{cell.Runtime}
		cfg.Dimensions.Controllers = []string{cell.Controller}
		cfg.Dimensions.Identities = []string{cell.Identity}
		cfg.Dimensions.Conditions = []model.Condition{cell.Condition}
		if err := config.Validate(cfg); err != nil {
			return fmt.Errorf("stored cell exceeds the current safety configuration: %w", err)
		}
		all, err := scenario.LoadCatalog()
		if err != nil {
			return err
		}
		var selected *model.Scenario
		for index := range all {
			if all[index].ID == cell.ScenarioID && all[index].Version == cell.ScenarioVersion {
				selected = &all[index]
				break
			}
		}
		if selected == nil {
			return errors.New("stored scenario version is unavailable in the current catalog")
		}
		now := time.Now().UTC()
		var manifest model.Manifest
		if source.Discovery == nil {
			manifest, err = planner.Build(cfg, []model.Scenario{*selected}, Version, now)
		} else {
			manifest, err = planner.Build(cfg, []model.Scenario{*selected}, Version, now, source.Discovery)
		}
		if err != nil {
			return err
		}
		if len(manifest.Cells) != 1 || !reflect.DeepEqual(manifest.Cells[0], cell) {
			return errors.New("current configuration cannot reconstruct the stored finding cell exactly")
		}
		if !scenarioHashMatches(source, manifest, cell.ScenarioID) {
			return errors.New("current scenario hash differs from the stored manifest")
		}
		if manifest.Detector.ConfigDigest != source.Detector.ConfigDigest {
			return errors.New("current detector configuration differs from the stored manifest")
		}
		proxyFacts := config.UpstreamProxyFacts(cfg)
		sourceUsesProxy := source.Environment.AdditionalFacts["upstream_proxy_enabled"] == "true"
		if sourceUsesProxy != (proxyFacts["upstream_proxy_enabled"] == "true") {
			return errors.New("replay upstream proxy presence differs from the stored manifest")
		}
		for key, value := range proxyFacts {
			if source.Environment.AdditionalFacts[key] != value {
				return fmt.Errorf("replay upstream proxy provenance changed for %s", key)
			}
		}
		manifest.Environment.AdditionalFacts = map[string]string{"replay_source_run": source.RunID, "replay_source_cell": cell.ID, "replay_source_directory": sourceRunDir}
		for key, value := range proxyFacts {
			manifest.Environment.AdditionalFacts[key] = value
		}
		if cfg.Target.Mode == model.TargetExternal {
			record, verifyErr := ownership.Verify(cmd.Context(), cfg.Target, cfg.Posture, now)
			if verifyErr != nil {
				return fmt.Errorf("mandatory replay ownership recheck: %w", verifyErr)
			}
			manifest.Target.VerifiedAt, manifest.Target.VerificationKind = &record.VerifiedAt, record.Method
		} else {
			manifest.Target.Build, manifest.Target.StateDigest, manifest.Target.Topology = observeReference(cfg.Target.BaseURL)
		}
		if cfg.TrafficAdapter != nil && cfg.TrafficAdapter.Kind == "challenge-token-oci" {
			declaration, imageDigest, probeErr := ocirun.ProbeTrafficAdapter(cmd.Context(), cfg.Isolation.OCICommand, cfg.Isolation.Image, cfg.TrafficAdapter.Image)
			if probeErr != nil {
				return fmt.Errorf("traffic adapter replay preflight: %w", probeErr)
			}
			facts := map[string]string{
				"traffic_adapter_name":           declaration.Name,
				"traffic_adapter_version":        declaration.Version,
				"traffic_adapter_image_digest":   imageDigest,
				"traffic_adapter_human_operated": fmt.Sprintf("%t", declaration.HumanOperated),
				"traffic_adapter_fixture_only":   fmt.Sprintf("%t", declaration.FixtureOnly),
			}
			for key, value := range facts {
				if source.Environment.AdditionalFacts[key] != value {
					return fmt.Errorf("traffic adapter replay provenance changed for %s", key)
				}
				manifest.Environment.AdditionalFacts[key] = value
			}
		}
		if cfg.Detector.Adapter == "grpc-oci" {
			decl, imageDigest, probeErr := ocirun.ProbeExternalAdapter(cmd.Context(), cfg.Isolation.OCICommand, cfg.Isolation.Image, cfg.Detector.Options["image"])
			if probeErr != nil {
				return fmt.Errorf("external adapter replay preflight: %w", probeErr)
			}
			applyDetectorDeclaration(&manifest, decl)
			manifest.Environment.AdditionalFacts["detector_adapter_name"] = decl.ID
			manifest.Environment.AdditionalFacts["detector_adapter_image_digest"] = imageDigest
		} else {
			declaration, declarationErr := adapter.New(cfg.Detector.Adapter, cfg.Detector.Options)
			if declarationErr != nil {
				return declarationErr
			}
			applyDetectorDeclaration(&manifest, declaration.Declaration())
		}
		if !reflect.DeepEqual(manifest.Detector, source.Detector) {
			return errors.New("current detector declaration differs from the stored manifest")
		}
		currentDigest, err := ocirun.InspectImage(cfg.Isolation.OCICommand, cfg.Isolation.Image)
		if err != nil {
			return err
		}
		if source.Environment.WorkerDigest != "" && currentDigest != source.Environment.WorkerDigest {
			return fmt.Errorf("worker image digest changed: stored=%s current=%s", source.Environment.WorkerDigest, currentDigest)
		}
		manifest.Environment.WorkerDigest = currentDigest
		manifest.Environment.WorkerOS, manifest.Environment.BrowserVersion, manifest.Environment.OCIVersion = ocirun.InspectRuntimeFacts(cfg.Isolation.OCICommand, cfg.Isolation.Image)
		runDir := filepath.Join(cfg.OutputDir, manifest.RunID)
		manifestPath := filepath.Join(runDir, "manifest.json")
		if err := manifestio.Write(manifestPath, manifest); err != nil {
			return err
		}
		output, runErr := ocirun.Execute(cmd.Context(), cfg, manifest, configPath, runDir)
		finished := time.Now().UTC()
		manifest.FinishedAt = &finished
		for key, value := range output.EnvironmentFacts {
			manifest.Environment.AdditionalFacts[key] = value
		}
		if cfg.Target.Mode == model.TargetLocal {
			_, manifest.Target.FinalStateDigest, _ = observeReference(cfg.Target.BaseURL)
		}
		for _, result := range output.Results {
			for _, item := range result.Evidence {
				manifest.EvidenceHashes = append(manifest.EvidenceHashes, model.NamedHash{Name: result.Cell.ID + "/" + item.Kind, SHA256: item.SHA256})
			}
		}
		eventPath := filepath.Join(runDir, "events.jsonl")
		eventHash, err := runstore.WriteEvents(eventPath, manifest, output)
		if err != nil {
			return fmt.Errorf("write replay event stream: %w", err)
		}
		manifest.Environment.AdditionalFacts["run_event_schema"] = runstore.EventSchema
		manifest.Environment.AdditionalFacts["run_event_sha256"] = eventHash
		if err := manifestio.Write(manifestPath, manifest); err != nil {
			return err
		}
		signaturePath, err := signManifestIfConfigured(cfg, manifestPath)
		if err != nil {
			return fmt.Errorf("sign final replay manifest: %w", err)
		}
		scored, err := scoring.Score(manifest, output.Results)
		if err != nil {
			return err
		}
		reportPath := filepath.Join(runDir, "report.json")
		if err := report.WriteJSON(reportPath, scored); err != nil {
			return err
		}
		if err := report.WriteHTML(filepath.Join(runDir, "report.html"), scored); err != nil {
			return err
		}
		if _, err := runstore.Record(cfg.OutputDir, manifest, scored, len(output.Errors), manifestPath, reportPath, eventPath); err != nil {
			return fmt.Errorf("index completed replay: %w", err)
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "replay_run_id=%s\nsource_run_id=%s\nsource_cell_id=%s\nmanifest=%s\nmanifest_jws=%s\nevent_log=%s\nrun_index=%s\ncoverage=%d/%d observed\n", manifest.RunID, source.RunID, cell.ID, manifestPath, signaturePath, eventPath, filepath.Join(cfg.OutputDir, runstore.IndexName), scored.Coverage.Observed, scored.Coverage.Planned)
		if runErr != nil {
			return runErr
		}
		if len(output.Errors) > 0 {
			return fmt.Errorf("replay completed with %d cell errors", len(output.Errors))
		}
		return nil
	}}
	cmd.Flags().StringVarP(&configPath, "config", "c", ".botrange/config.yaml", "run config and evidence key")
	cmd.Flags().StringVar(&confirmation, "confirm-escalate", "", "confirm the stored standard or aggressive posture")
	return cmd
}

func loadReplayFinding(path string, cfg model.Config) (model.Cell, model.Manifest, string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return model.Cell{}, model.Manifest{}, "", err
	}
	evidenceDir := filepath.Dir(absolute)
	cellDir := filepath.Dir(evidenceDir)
	if filepath.Base(evidenceDir) != "evidence" || filepath.Base(filepath.Dir(cellDir)) != "cells" {
		return model.Cell{}, model.Manifest{}, "", errors.New("finding bundle must be below <run>/cells/<cell-id>/evidence")
	}
	cellID := filepath.Base(cellDir)
	runDir := filepath.Dir(filepath.Dir(cellDir))
	source, err := manifestio.Read(filepath.Join(runDir, "manifest.json"))
	if err != nil {
		return model.Cell{}, model.Manifest{}, "", fmt.Errorf("read stored manifest: %w", err)
	}
	rawData, err := os.ReadFile(absolute)
	if err != nil {
		return model.Cell{}, model.Manifest{}, "", err
	}
	data := rawData
	if filepath.Base(absolute) == "private.enc.json" {
		master, keyErr := evidence.LoadKey(cfg.Evidence)
		if keyErr != nil {
			return model.Cell{}, model.Manifest{}, "", keyErr
		}
		data, err = evidence.Decrypt(data, master, cellID)
		if err != nil {
			return model.Cell{}, model.Manifest{}, "", err
		}
	}
	var bundle struct {
		Schema string     `json:"schema"`
		Cell   model.Cell `json:"cell"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&bundle); err != nil || bundle.Schema != model.FindingSchema || bundle.Cell.ID != cellID {
		return model.Cell{}, model.Manifest{}, "", errors.New("finding bundle identity or schema is invalid")
	}
	index := slices.IndexFunc(source.Cells, func(item model.Cell) bool { return item.ID == cellID })
	if index < 0 || !reflect.DeepEqual(source.Cells[index], bundle.Cell) {
		return model.Cell{}, model.Manifest{}, "", errors.New("finding cell does not match the stored manifest")
	}
	if err := verifyScoredFinding(filepath.Join(runDir, "report.json"), cellID); err != nil {
		return model.Cell{}, model.Manifest{}, "", err
	}
	kind := map[string]string{"shareable.json": "finding-shareable", "private.enc.json": "finding-private"}[filepath.Base(absolute)]
	if kind == "" {
		return model.Cell{}, model.Manifest{}, "", errors.New("replay accepts shareable.json or private.enc.json")
	}
	sum := sha256.Sum256(rawData)
	expected := hex.EncodeToString(sum[:])
	if !slices.ContainsFunc(source.EvidenceHashes, func(item model.NamedHash) bool { return item.Name == cellID+"/"+kind && item.SHA256 == expected }) {
		return model.Cell{}, model.Manifest{}, "", errors.New("finding bundle hash is absent or mismatched in the stored manifest")
	}
	return bundle.Cell, source, runDir, nil
}

func verifyScoredFinding(path, cellID string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read stored report: %w", err)
	}
	var stored struct {
		Schema   string `json:"schema"`
		Findings []struct {
			CellID string `json:"cell_id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(data, &stored); err != nil || stored.Schema != model.ReportSchema {
		return errors.New("stored report is invalid")
	}
	if !slices.ContainsFunc(stored.Findings, func(item struct {
		CellID string `json:"cell_id"`
	}) bool {
		return item.CellID == cellID
	}) {
		return errors.New("bundle cell is not a finding in the stored report")
	}
	return nil
}

func scenarioHashMatches(source, replay model.Manifest, name string) bool {
	find := func(values []model.NamedHash) string {
		for _, value := range values {
			if value.Name == name {
				return value.SHA256
			}
		}
		return ""
	}
	return find(source.ScenarioHashes) != "" && find(source.ScenarioHashes) == find(replay.ScenarioHashes)
}
