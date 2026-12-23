package cli

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/config"
	"github.com/webdecoy/botrange/internal/evidence"
	manifestio "github.com/webdecoy/botrange/internal/manifest"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/ocirun"
	"github.com/webdecoy/botrange/internal/ownership"
	"github.com/webdecoy/botrange/internal/planner"
	"github.com/webdecoy/botrange/internal/reference"
	"github.com/webdecoy/botrange/internal/retention"
	"github.com/webdecoy/botrange/internal/runstore"
	"github.com/webdecoy/botrange/internal/scenario"
	"github.com/webdecoy/botrange/internal/signing"
	"github.com/webdecoy/botrange/internal/webbotauth"
)

const Version = "0.91.1"

func processExitError(name string, err error) error {
	if err == nil {
		return fmt.Errorf("%s exited unexpectedly", name)
	}
	return fmt.Errorf("%s exited: %w", name, err)
}

func Execute() error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return newRoot().ExecuteContext(ctx)
}

func newRoot() *cobra.Command {
	root := &cobra.Command{
		Use:           "botrange",
		Short:         "Target-owned bot-defense measurement harness",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newCheck(), newIntegrations(), newCoverage(), newHistory(), newVisitors(), newInit(), newReference(), newStop(), newPrune(), newRuns(), newEvidence(), newBundle(), newManifest(), newLeaderboard(), newAgentCheck(), newAdapter(), newCompatibility(), newScenario(), newMCP(), newCI(), newDiscover(), newAuth(), newCorpus(), newDiff(), newExport(), newConformance(), newPlan(), newRun(), newInvestigate(), newAssess(), newUI(), newReplay(), newVerify(), newVersion(), newInternal())
	return root
}

func newEvidence() *cobra.Command {
	root := &cobra.Command{Use: "evidence", Short: "Inspect encrypted local evidence"}
	root.AddCommand(newEvidenceDecrypt())
	return root
}

func newEvidenceDecrypt() *cobra.Command {
	var configPath, bundlePath, cellID string
	cmd := &cobra.Command{
		Use:   "decrypt",
		Short: "Authenticate and decrypt a private evidence bundle to standard output",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(configPath)
			if err != nil {
				return err
			}
			master, err := evidence.LoadKey(cfg.Evidence)
			if err != nil {
				return err
			}
			data, err := os.ReadFile(bundlePath)
			if err != nil {
				return err
			}
			plain, err := evidence.Decrypt(data, master, cellID)
			if err != nil {
				return err
			}
			if !json.Valid(plain) {
				return errors.New("decrypted evidence is not valid JSON")
			}
			if _, err := cmd.OutOrStdout().Write(plain); err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout())
			return err
		},
	}
	cmd.Flags().StringVarP(&configPath, "config", "c", ".botrange/config.yaml", "run config containing the master evidence key reference")
	cmd.Flags().StringVar(&bundlePath, "bundle", "", "encrypted private evidence bundle")
	cmd.Flags().StringVar(&cellID, "cell-id", "", "cell ID bound to the encrypted bundle")
	_ = cmd.MarkFlagRequired("bundle")
	_ = cmd.MarkFlagRequired("cell-id")
	return cmd
}

func newPrune() *cobra.Command {
	var configPath string
	cmd := &cobra.Command{Use: "prune", Short: "Delete local run artifacts older than the configured retention", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		cfg, err := config.Load(configPath)
		if err != nil {
			return err
		}
		removed, err := retention.Purge(cfg.OutputDir, time.Now().Add(-time.Duration(cfg.Evidence.RetentionHours)*time.Hour))
		if err != nil {
			return err
		}
		for _, item := range removed {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "removed=%s created_at=%s recoverable_by_botrange=false\n", item.Path, item.CreatedAt.Format(time.RFC3339))
		}
		if _, err := runstore.Reconcile(cfg.OutputDir); err != nil {
			return fmt.Errorf("reconcile run index: %w", err)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "retention_removed=%d external_or_backup_copies=unknown\n", len(removed))
		return err
	}}
	cmd.Flags().StringVarP(&configPath, "config", "c", ".botrange/config.yaml", "run config")
	return cmd
}

func newVersion() *cobra.Command {
	return &cobra.Command{Use: "version", Short: "Print the BotRange version", RunE: func(cmd *cobra.Command, _ []string) error {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), Version)
		return err
	}}
}

func newInit() *cobra.Command {
	var workspace, listen, ociCommand, image string
	var noStart bool
	cmd := &cobra.Command{
		Use: "init", Short: "Create a local configuration and start the reference target",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if ociCommand != "docker" && ociCommand != "podman" {
				return errors.New("--oci-command must be docker or podman")
			}
			if strings.TrimSpace(image) == "" || strings.ContainsAny(image, "\r\n") {
				return errors.New("--image must be a nonempty single-line OCI image reference")
			}
			absolute, err := filepath.Abs(workspace)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(absolute, 0o750); err != nil {
				return err
			}
			configPath := filepath.Join(absolute, "config.yaml")
			keyPath := filepath.Join(absolute, "evidence.key")
			privateSigningPath := filepath.Join(absolute, "manifest-signing-private.pem")
			publicSigningPath := filepath.Join(absolute, "manifest-signing-public.pem")
			agentPrivatePath := filepath.Join(absolute, "agent-private.pem")
			agentJWKSPath := filepath.Join(absolute, "agent-jwks.json")
			for _, path := range []string{configPath, keyPath, privateSigningPath, publicSigningPath, agentPrivatePath, agentJWKSPath} {
				if _, err := os.Stat(path); err == nil {
					return fmt.Errorf("refusing to overwrite existing %s", path)
				} else if !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
			key := make([]byte, 32)
			if _, err := rand.Read(key); err != nil {
				return err
			}
			if err := writeExclusive(keyPath, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
				return err
			}
			created := []string{keyPath}
			cleanup := func() {
				for _, path := range created {
					_ = os.Remove(path)
				}
			}
			keyID, err := signing.GenerateFiles(privateSigningPath, publicSigningPath)
			if err != nil {
				cleanup()
				return err
			}
			created = append(created, privateSigningPath, publicSigningPath)
			agentKeyID, err := webbotauth.GenerateFiles(agentPrivatePath, agentJWKSPath)
			if err != nil {
				cleanup()
				return err
			}
			created = append(created, agentPrivatePath, agentJWKSPath)
			configText := defaultConfig(listen, ociCommand, image)
			if err := writeExclusive(configPath, []byte(configText), 0o640); err != nil {
				cleanup()
				return err
			}
			created = append(created, configPath)
			if noStart {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "created %s\nmanifest_signing_key_id=%s\nagent_identity_key_id=%s\nreference target not started (--no-start)\n", configPath, keyID, agentKeyID)
				return err
			}
			runtime, err := ocirun.StartReference(absolute, ociCommand, image, listen, agentJWKSPath, "https://agent.botrange.invalid/jwks.json")
			if err != nil {
				cleanup()
				return err
			}
			if err := ocirun.WriteRuntime(ocirun.RuntimePath(absolute), runtime); err != nil {
				_ = ocirun.StopReference(runtime)
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "created %s\nmanifest_signing_key_id=%s\nagent_identity_key_id=%s\nreference target listening at http://%s\n", configPath, keyID, agentKeyID, listen)
			return err
		},
	}
	cmd.Flags().StringVar(&workspace, "workspace", ".botrange", "BotRange workspace")
	cmd.Flags().StringVar(&listen, "listen", "127.0.0.1:8787", "reference target listen address")
	cmd.Flags().StringVar(&ociCommand, "oci-command", "docker", "OCI runtime command (docker or podman)")
	cmd.Flags().StringVar(&image, "image", "botrange:dev", "BotRange worker and reference image")
	cmd.Flags().BoolVar(&noStart, "no-start", false, "write files without starting the reference target")
	return cmd
}

func writeExclusive(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	return file.Close()
}

func defaultConfig(listen, ociCommand, image string) string {
	return fmt.Sprintf(`schema: config.v1
target:
  mode: local_reference
  base_url: http://%s
  internal_base_url: http://reference:8080
  allow_subdomains: false
  lifecycle:
    mode: managed
    reset:
      method: POST
      path: /_botrange/reset
      expected_statuses: [200]
    state_assertion:
      method: GET
      path: /_botrange/state
      digest_header: X-BotRange-State-Digest
      expected_statuses: [200]
detector:
  adapter: reference-response
selection:
  scenarios: [oat-008-credential-stuffing, oat-011-catalog-scraping, oat-018-footprinting]
dimensions:
  runtimes: [R0, R1, R2]
  controllers: [script]
  identities: [undeclared, declared]
  conditions:
    - id: local-stable
      pacing_millis: 200
      concurrency: 1
      network_class: local
      fingerprint: stable
posture: observe
label_mode: blind
budgets:
  requests: 300
  bytes: 8388608
  mutations: 80
  concurrency: 4
  rate_per_second: 5
  timeout_seconds: 120
health:
  max_server_errors: 3
  max_rate_limits: 100
  max_latency_ms: 3000
evidence:
  private_key_env: ""
  private_key_file: evidence.key
  retention_hours: 24
  capture_bodies: false
  redact_headers: [authorization, cookie, set-cookie, proxy-authorization, signature, signature-input, x-botrange-cell]
  redact_query: [token, code, password, key]
  redact_body_fields: [authorization, cookie, password, token, code, key, secret]
  redact_selectors: ["input", "textarea", "[contenteditable=true]", "[data-botrange-private]"]
  max_captured_body_bytes: 65536
signing:
  private_key_file: manifest-signing-private.pem
  public_key_file: manifest-signing-public.pem
agent_identity:
  enabled: true
  private_key_file: agent-private.pem
  jwks_file: agent-jwks.json
  agent_url: https://agent.botrange.invalid/jwks.json
isolation:
  mode: oci
  oci_command: %s
  image: %q
output_dir: runs
`, listen, ociCommand, image)
}

func newReference() *cobra.Command {
	command := &cobra.Command{Use: "reference", Short: "Manage the local reference target"}
	var listen string
	serve := &cobra.Command{Use: "serve", Short: "Run the reference target in the foreground", Args: cobra.NoArgs, RunE: func(_ *cobra.Command, _ []string) error {
		log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
		target, err := reference.New(log)
		if err != nil {
			return err
		}
		server := &http.Server{Addr: listen, Handler: target.Handler(), ReadHeaderTimeout: 5 * time.Second}
		log.Info("reference target started", "listen", listen, "build", reference.BuildVersion)
		return server.ListenAndServe()
	}}
	serve.Flags().StringVar(&listen, "listen", "127.0.0.1:8787", "listen address")
	var stackListen, backendListen, caddyBinary, backendBinary, backendApp string
	stack := &cobra.Command{Use: "stack", Short: "Run the Caddy, Coraza, and local application reference stack", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
		configFile, err := os.CreateTemp("/tmp", "botrange-caddy-*.Caddyfile")
		if err != nil {
			return err
		}
		configPath := configFile.Name()
		defer os.Remove(configPath)
		if err := configFile.Chmod(0o600); err == nil {
			_, err = configFile.WriteString(reference.Caddyfile(stackListen, backendListen))
		}
		closeErr := configFile.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		backend := exec.CommandContext(cmd.Context(), backendBinary, backendApp)
		backend.Env = append(os.Environ(), "BOTRANGE_REFERENCE_LISTEN="+backendListen)
		backend.Stdout, backend.Stderr = os.Stdout, os.Stderr
		if err := backend.Start(); err != nil {
			return fmt.Errorf("start Hono SQLite reference backend: %w", err)
		}
		backendDone := make(chan error, 1)
		go func() { backendDone <- backend.Wait() }()
		proxy := exec.CommandContext(cmd.Context(), caddyBinary, "run", "--config", configPath, "--adapter", "caddyfile")
		proxy.Stdout, proxy.Stderr = os.Stdout, os.Stderr
		log.Info("reference stack starting", "listen", stackListen, "backend", backendListen, "backend_runtime", "node-hono-sqlite", "build", reference.BuildVersion, "caddy", reference.CaddyVersion, "coraza_caddy", reference.CorazaCaddyVersion)
		if err := proxy.Start(); err != nil {
			_ = backend.Process.Kill()
			<-backendDone
			return fmt.Errorf("start Caddy reference proxy: %w", err)
		}
		proxyDone := make(chan error, 1)
		go func() { proxyDone <- proxy.Wait() }()
		var result error
		select {
		case result = <-proxyDone:
			if cmd.Context().Err() == nil {
				result = processExitError("Caddy reference proxy", result)
			}
			_ = backend.Process.Kill()
			<-backendDone
		case result = <-backendDone:
			if cmd.Context().Err() == nil {
				result = processExitError("Hono SQLite reference backend", result)
			}
			_ = proxy.Process.Kill()
			<-proxyDone
		case <-cmd.Context().Done():
			result = nil
			_ = backend.Process.Kill()
			_ = proxy.Process.Kill()
			<-backendDone
			<-proxyDone
		}
		return result
	}}
	stack.Flags().StringVar(&stackListen, "listen", ":8080", "Caddy listen address")
	stack.Flags().StringVar(&backendListen, "backend-listen", "127.0.0.1:8083", "loopback-only application backend address")
	stack.Flags().StringVar(&caddyBinary, "caddy-binary", "/usr/local/bin/caddy", "pinned Caddy binary path")
	stack.Flags().StringVar(&backendBinary, "backend-binary", "/usr/local/bin/node", "Node.js binary path")
	stack.Flags().StringVar(&backendApp, "backend-app", "/usr/share/botrange/reference-app.mjs", "bundled Hono SQLite application path")
	var workspace string
	start := &cobra.Command{Use: "start", Short: "Start the configured local reference target", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		absolute, err := filepath.Abs(workspace)
		if err != nil {
			return err
		}
		if _, err := os.Stat(ocirun.RuntimePath(absolute)); err == nil {
			return errors.New("reference runtime state already exists; run botrange stop first")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		cfg, err := config.Load(filepath.Join(absolute, "config.yaml"))
		if err != nil {
			return err
		}
		if cfg.Target.Mode != model.TargetLocal {
			return errors.New("reference start requires target.mode local_reference")
		}
		targetURL, err := url.Parse(cfg.Target.BaseURL)
		if err != nil || targetURL.Host == "" {
			return errors.New("local reference base_url must include a host and port")
		}
		agentJWKS, agentURL := "", ""
		if cfg.AgentIdentity.Enabled {
			agentJWKS, agentURL = cfg.AgentIdentity.JWKSFile, cfg.AgentIdentity.AgentURL
		}
		runtime, err := ocirun.StartReference(absolute, cfg.Isolation.OCICommand, cfg.Isolation.Image, targetURL.Host, agentJWKS, agentURL)
		if err != nil {
			return err
		}
		if err := ocirun.WriteRuntime(ocirun.RuntimePath(absolute), runtime); err != nil {
			_ = ocirun.StopReference(runtime)
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "reference target listening at %s\n", cfg.Target.BaseURL)
		return err
	}}
	start.Flags().StringVar(&workspace, "workspace", ".botrange", "BotRange workspace")
	command.AddCommand(serve, stack, start)
	return command
}

func newStop() *cobra.Command {
	var workspace string
	cmd := &cobra.Command{Use: "stop", Short: "Stop the reference target started by init", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		absolute, err := filepath.Abs(workspace)
		if err != nil {
			return err
		}
		statePath := ocirun.RuntimePath(absolute)
		runtime, err := ocirun.ReadRuntime(statePath)
		if err != nil {
			return err
		}
		if err := ocirun.StopReference(runtime); err != nil {
			return err
		}
		if err := os.Remove(statePath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "stopped reference container %s and removed network %s\n", runtime.Container, runtime.Network)
		return err
	}}
	cmd.Flags().StringVar(&workspace, "workspace", ".botrange", "BotRange workspace")
	return cmd
}

func newPlan() *cobra.Command {
	var configPath, fromManifest, output, discoveryPath string
	var ci bool
	var modelOverrides modelFlags
	cmd := &cobra.Command{Use: "plan", Short: "Create or reconstruct a deterministic traffic plan without sending traffic", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if fromManifest != "" {
			if modelOverrides.any(cmd) {
				return errors.New("model overrides cannot be applied while reconstructing a stored manifest")
			}
			m, err := manifestio.Read(fromManifest)
			if err != nil {
				return err
			}
			cells, err := planner.Reconstruct(m)
			if err != nil {
				return err
			}
			if output != "" {
				m.Cells = cells
				if err := manifestio.Write(output, m); err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "plan_id=%s\nmanifest=%s\ncells=%d\n", m.PlanID, output, len(cells))
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
				PlanID string `json:"plan_id"`
				Cells  any    `json:"cells"`
			}{m.PlanID, cells})
		}
		cfg, err := config.Load(configPath)
		if err != nil {
			return err
		}
		cfg.CI = ci
		if cfg.Model.Provider == "codex" {
			return errors.New("codex provider currently supports investigate only")
		}
		if modelOverrides.any(cmd) {
			if err := modelOverrides.apply(cmd, &cfg); err != nil {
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
		selected, err = scenario.WithBaseline(all, selected)
		if err != nil {
			return err
		}
		m, err := buildManifest(cfg, selected, time.Now(), discoveryPath)
		if err != nil {
			return err
		}
		if output == "" {
			output = filepath.Join(cfg.OutputDir, m.RunID, "manifest.json")
		}
		if err := manifestio.Write(output, m); err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "plan_id=%s\nmanifest=%s\ncells=%d\n", m.PlanID, output, len(m.Cells))
		return err
	}}
	cmd.Flags().StringVarP(&configPath, "config", "c", ".botrange/config.yaml", "run config")
	cmd.Flags().StringVar(&fromManifest, "from-manifest", "", "reconstruct a stored plan")
	cmd.Flags().StringVar(&discoveryPath, "discovery-map", "", "validated local discovery.v1 artifact used to bind route selectors")
	cmd.Flags().StringVarP(&output, "output", "o", "", "manifest output path")
	cmd.Flags().BoolVar(&ci, "ci", false, "plan scenarios requiring interactive MFA as explicitly skipped")
	modelOverrides.bind(cmd)
	return cmd
}

func newVerify() *cobra.Command {
	var configPath, maxPosture string
	cmd := &cobra.Command{Use: "verify", Short: "Optionally verify domain control of an external target", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		cfg, err := config.Load(configPath)
		if err != nil {
			return err
		}
		if cfg.Target.VerificationNonce == "" {
			return fmt.Errorf("optional verify command requires target.verification_nonce; execution commands do not require domain proof")
		}
		record, err := ownership.Verify(cmd.Context(), cfg.Target, maxPosture, time.Now())
		if err != nil {
			return err
		}
		path := cfg.Target.VerificationFile
		if path == "" {
			path = filepath.Join(filepath.Dir(configPath), "ownership.json")
		}
		if !filepath.IsAbs(path) {
			path = filepath.Join(filepath.Dir(configPath), path)
		}
		if err := ownership.Write(path, record); err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "verified target ownership by %s; record=%s\n", record.Method, path)
		return err
	}}
	cmd.Flags().StringVarP(&configPath, "config", "c", ".botrange/config.yaml", "run config")
	cmd.Flags().StringVar(&maxPosture, "max-posture", "observe", "maximum authorized posture")
	return cmd
}
