package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"time"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/adapter"
	"github.com/webdecoy/botrange/internal/config"
	manifestio "github.com/webdecoy/botrange/internal/manifest"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/ocirun"
	"github.com/webdecoy/botrange/internal/ownership"
	"github.com/webdecoy/botrange/internal/report"
	"github.com/webdecoy/botrange/internal/retention"
	"github.com/webdecoy/botrange/internal/runstore"
	"github.com/webdecoy/botrange/internal/scenario"
	"github.com/webdecoy/botrange/internal/scoring"
)

func newRun() *cobra.Command {
	var configPath, posture, confirmation, adapterName, discoveryPath string
	var oats, runtimes []string
	var ci bool
	var modelOverrides modelFlags
	cmd := &cobra.Command{Use: "run", Short: "Execute an isolated, scoped run and write JSON and offline HTML reports", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		cfg, err := config.Load(configPath)
		if err != nil {
			return err
		}
		if cfg.Model.Provider == "codex" {
			return errors.New("codex provider currently supports investigate only")
		}
		cfg.CI = ci
		if modelOverrides.any(cmd) {
			if err := modelOverrides.apply(cmd, &cfg); err != nil {
				return err
			}
		}
		if posture != "" {
			cfg.Posture = posture
			if err := config.Validate(cfg); err != nil {
				return err
			}
		}
		if adapterName != "" {
			cfg.Detector.Adapter = adapterName
			if err := config.Validate(cfg); err != nil {
				return err
			}
		}
		if err := requirePostureConfirmation(cmd.InOrStdin(), cmd.ErrOrStderr(), cfg.Posture, confirmation, "run"); err != nil {
			return err
		}
		removed, err := retention.Purge(cfg.OutputDir, time.Now().Add(-time.Duration(cfg.Evidence.RetentionHours)*time.Hour))
		if err != nil {
			return fmt.Errorf("retention cleanup: %w", err)
		}
		for _, item := range removed {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "retention_removed=%s recoverable_by_botrange=false external_or_backup_copies=unknown\n", item.Path)
		}
		if _, err := runstore.Reconcile(cfg.OutputDir); err != nil {
			return fmt.Errorf("reconcile run index: %w", err)
		}
		if len(runtimes) > 0 {
			cfg.Dimensions.Runtimes = runtimes
			if err := config.Validate(cfg); err != nil {
				return err
			}
		}
		all, err := scenario.LoadCatalog()
		if err != nil {
			return err
		}
		selected, err := scenario.Select(all, cfg.Selection.Scenarios)
		if err != nil {
			return err
		}
		if len(oats) > 0 {
			filtered := selected[:0]
			for _, value := range selected {
				for _, oat := range oats {
					if slices.Contains(value.OAT, oat) {
						filtered = append(filtered, value)
						break
					}
				}
			}
			selected = filtered
			if len(selected) == 0 {
				return errors.New("OAT filter selected no alpha scenarios")
			}
		}
		selected, err = scenario.WithBaseline(all, selected)
		if err != nil {
			return err
		}
		now := time.Now()
		m, err := buildManifest(cfg, selected, now, discoveryPath)
		if err != nil {
			return err
		}
		if cfg.Detector.Adapter == "grpc-oci" {
			declaration, imageDigest, probeErr := ocirun.ProbeExternalAdapter(cmd.Context(), cfg.Isolation.OCICommand, cfg.Isolation.Image, cfg.Detector.Options["image"])
			if probeErr != nil {
				return fmt.Errorf("external adapter preflight: %w", probeErr)
			}
			applyDetectorDeclaration(&m, declaration)
			if m.Environment.AdditionalFacts == nil {
				m.Environment.AdditionalFacts = map[string]string{}
			}
			m.Environment.AdditionalFacts["detector_adapter_name"] = declaration.ID
			m.Environment.AdditionalFacts["detector_adapter_image_digest"] = imageDigest
		}
		if cfg.TrafficAdapter != nil && cfg.TrafficAdapter.Kind == "challenge-token-oci" {
			declaration, imageDigest, probeErr := ocirun.ProbeTrafficAdapter(cmd.Context(), cfg.Isolation.OCICommand, cfg.Isolation.Image, cfg.TrafficAdapter.Image)
			if probeErr != nil {
				return fmt.Errorf("traffic adapter preflight: %w", probeErr)
			}
			if m.Environment.AdditionalFacts == nil {
				m.Environment.AdditionalFacts = map[string]string{}
			}
			m.Environment.AdditionalFacts["traffic_adapter_name"] = declaration.Name
			m.Environment.AdditionalFacts["traffic_adapter_version"] = declaration.Version
			m.Environment.AdditionalFacts["traffic_adapter_image_digest"] = imageDigest
			m.Environment.AdditionalFacts["traffic_adapter_human_operated"] = fmt.Sprintf("%t", declaration.HumanOperated)
			m.Environment.AdditionalFacts["traffic_adapter_fixture_only"] = fmt.Sprintf("%t", declaration.FixtureOnly)
		}
		if cfg.Target.Mode == model.TargetExternal {
			record, verifyErr := ownership.Verify(cmd.Context(), cfg.Target, cfg.Posture, now)
			if verifyErr != nil {
				return fmt.Errorf("mandatory pre-run ownership recheck: %w", verifyErr)
			}
			m.Target.VerifiedAt = &record.VerifiedAt
			m.Target.VerificationKind = record.Method
		}
		if cfg.Target.Mode == model.TargetLocal {
			build, state, topology := observeReference(cfg.Target.BaseURL)
			m.Target.Build = build
			m.Target.StateDigest = state
			m.Target.Topology = topology
		}
		if cfg.Detector.Adapter != "grpc-oci" {
			detector, adapterErr := adapter.New(cfg.Detector.Adapter, cfg.Detector.Options)
			if adapterErr != nil {
				return fmt.Errorf("detector adapter preflight: %w", adapterErr)
			}
			applyDetectorDeclaration(&m, detector.Declaration())
		}
		if digest, digestErr := ocirun.InspectImage(cfg.Isolation.OCICommand, cfg.Isolation.Image); digestErr == nil {
			m.Environment.WorkerDigest = digest
		}
		m.Environment.WorkerOS, m.Environment.BrowserVersion, m.Environment.OCIVersion = ocirun.InspectRuntimeFacts(cfg.Isolation.OCICommand, cfg.Isolation.Image)
		runDir := filepath.Join(cfg.OutputDir, m.RunID)
		manifestPath := filepath.Join(runDir, "manifest.json")
		if err := manifestio.Write(manifestPath, m); err != nil {
			return err
		}
		options := ocirun.RunOptions{}
		if cfg.AuthenticatedFlow != nil && cfg.AuthenticatedFlow.NeedsMFA && cfg.AuthenticatedFlow.InteractiveMFA && !cfg.CI {
			options.MFAProvider = interactiveMFAProvider(cmd.InOrStdin(), cmd.ErrOrStderr())
		}
		runOutput, runErr := ocirun.Execute(cmd.Context(), cfg, m, configPath, runDir, options)
		finishedAt := time.Now().UTC()
		m.FinishedAt = &finishedAt
		if len(runOutput.EnvironmentFacts) > 0 {
			if m.Environment.AdditionalFacts == nil {
				m.Environment.AdditionalFacts = map[string]string{}
			}
			for key, value := range runOutput.EnvironmentFacts {
				m.Environment.AdditionalFacts[key] = value
			}
		}
		if cfg.Target.Mode == model.TargetLocal {
			_, m.Target.FinalStateDigest, _ = observeReference(cfg.Target.BaseURL)
		}
		for _, result := range runOutput.Results {
			for _, item := range result.Evidence {
				m.EvidenceHashes = append(m.EvidenceHashes, model.NamedHash{Name: result.Cell.ID + "/" + item.Kind, SHA256: item.SHA256})
			}
		}
		eventPath := filepath.Join(runDir, "events.jsonl")
		eventHash, err := runstore.WriteEvents(eventPath, m, runOutput)
		if err != nil {
			return fmt.Errorf("write run event stream: %w", err)
		}
		if m.Environment.AdditionalFacts == nil {
			m.Environment.AdditionalFacts = map[string]string{}
		}
		m.Environment.AdditionalFacts["run_event_schema"] = runstore.EventSchema
		m.Environment.AdditionalFacts["run_event_sha256"] = eventHash
		if err := manifestio.Write(manifestPath, m); err != nil {
			return err
		}
		signaturePath, err := signManifestIfConfigured(cfg, manifestPath)
		if err != nil {
			return fmt.Errorf("sign final manifest: %w", err)
		}
		scored, err := scoring.Score(m, runOutput.Results)
		if err != nil {
			return err
		}
		jsonPath := filepath.Join(runDir, "report.json")
		htmlPath := filepath.Join(runDir, "report.html")
		if err := report.WriteJSON(jsonPath, scored); err != nil {
			return err
		}
		if err := report.WriteHTML(htmlPath, scored); err != nil {
			return err
		}
		if _, err := runstore.Record(cfg.OutputDir, m, scored, len(runOutput.Errors), manifestPath, jsonPath, eventPath); err != nil {
			return fmt.Errorf("index completed run: %w", err)
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "run_id=%s\nmanifest=%s\nmanifest_jws=%s\nreport_json=%s\nreport_html=%s\nevent_log=%s\nrun_index=%s\ncoverage=%d/%d observed\n", m.RunID, manifestPath, signaturePath, jsonPath, htmlPath, eventPath, filepath.Join(cfg.OutputDir, runstore.IndexName), scored.Coverage.Observed, scored.Coverage.Planned)
		if runErr != nil {
			return runErr
		}
		if len(runOutput.Errors) > 0 {
			return fmt.Errorf("run completed with %d cell errors; reports preserve their failure states", len(runOutput.Errors))
		}
		return nil
	}}
	cmd.Flags().StringVarP(&configPath, "config", "c", ".botrange/config.yaml", "run config")
	cmd.Flags().StringVar(&posture, "posture", "", "override configured posture")
	cmd.Flags().StringVar(&confirmation, "confirm-escalate", "", "confirm standard or aggressive posture")
	cmd.Flags().StringVar(&adapterName, "adapter", "", "override the configured detector adapter")
	cmd.Flags().StringVar(&discoveryPath, "discovery-map", "", "validated local discovery.v1 artifact used to bind route selectors")
	cmd.Flags().StringSliceVar(&oats, "oat", nil, "limit attack scenarios to OAT IDs")
	cmd.Flags().StringSliceVar(&runtimes, "runtime", nil, "limit attack runtimes to R0, R1, R2, or R3")
	cmd.Flags().BoolVar(&ci, "ci", false, "skip scenarios that require interactive MFA with an explicit reason")
	modelOverrides.bind(cmd)
	return cmd
}

func applyDetectorDeclaration(manifest *model.Manifest, declaration adapter.Declaration) {
	manifest.Detector.Version = declaration.Version
	manifest.Detector.Capabilities = declaration.Capabilities
	manifest.Detector.EvidencePlanes = declaration.EvidencePlanes
	manifest.Detector.ApplicableRuntimes = declaration.ApplicableRuntimes
	manifest.Detector.ApplicableOAT = declaration.ApplicableOAT
	manifest.Detector.ClassificationVocabulary = declaration.ClassificationVocabulary
	manifest.Detector.ActionVocabulary = declaration.ActionVocabulary
	manifest.Detector.RawScoreSemantics = declaration.RawScoreSemantics
	manifest.Detector.VerdictWindowMillis = declaration.VerdictWindowMillis
	manifest.Detector.PollIntervalMillis = declaration.PollIntervalMillis
	manifest.Detector.MaxPolls = declaration.MaxPolls
	manifest.Detector.InstrumentationRequirements = declaration.InstrumentationRequirements
}

func observeReference(base string) (build, state string, topology *model.TargetTopology) {
	build, state = "unavailable", "unavailable"
	client := http.Client{Timeout: time.Second}
	if response, err := client.Get(base + "/healthz"); err == nil {
		defer response.Body.Close()
		var value struct {
			Build              string `json:"build"`
			Topology           string `json:"topology"`
			Backend            string `json:"backend"`
			NodeVersion        string `json:"node_version"`
			HonoVersion        string `json:"hono_version"`
			SQLiteVersion      string `json:"sqlite_version"`
			CaddyVersion       string `json:"caddy_version"`
			CorazaCaddyVersion string `json:"coraza_caddy_version"`
			CorazaVersion      string `json:"coraza_version"`
			CRSVersion         string `json:"crs_version"`
			BotDVersion        string `json:"botd_version"`
		}
		if json.NewDecoder(response.Body).Decode(&value) == nil && value.Build != "" {
			build = value.Build
			if value.Topology != "" {
				topology = &model.TargetTopology{
					Name:            value.Topology,
					FrontProxy:      model.ComponentIdentity{Name: "Caddy with Coraza-Caddy " + value.CorazaCaddyVersion, Version: value.CaddyVersion},
					Application:     model.ComponentIdentity{Name: value.Backend + " on Node.js " + value.NodeVersion, Version: value.HonoVersion},
					Database:        model.ComponentIdentity{Name: "SQLite via sql.js", Version: value.SQLiteVersion},
					WAF:             model.ComponentIdentity{Name: "Coraza", Version: value.CorazaVersion},
					Ruleset:         model.ComponentIdentity{Name: "OWASP Core Rule Set", Version: value.CRSVersion},
					BrowserDetector: model.ComponentIdentity{Name: "FingerprintJS BotD", Version: value.BotDVersion},
				}
			}
		}
	}
	if response, err := client.Get(base + "/_botrange/state"); err == nil {
		defer response.Body.Close()
		if value := response.Header.Get("X-BotRange-State-Digest"); value != "" {
			state = value
		}
	}
	return
}
