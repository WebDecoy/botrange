package cli

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/config"
	"github.com/webdecoy/botrange/internal/investigation"
	"github.com/webdecoy/botrange/internal/investigationrun"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/modelprovider"
	"github.com/webdecoy/botrange/internal/scope"
	"github.com/webdecoy/botrange/internal/secretprovider"
)

type investigateDependencies struct {
	newAgent    func(model.ModelConfig, uint64, investigation.Profile, []byte) (investigation.Agent, func(), error)
	newExecutor func(model.Config, investigationrun.Options) (investigation.Executor, error)
	observe     func(string) (string, string, *model.TargetTopology)
	now         func() time.Time
}

func defaultInvestigateDependencies() investigateDependencies {
	return investigateDependencies{
		newAgent: func(configured model.ModelConfig, seed uint64, profile investigation.Profile, credential []byte) (investigation.Agent, func(), error) {
			var agent *modelprovider.InvestigationAgent
			var err error
			switch configured.Provider {
			case "codex":
				codexAgent, codexErr := modelprovider.NewCodexInvestigationAgent(configured.Name, configured.ReasoningEffort, seed, profile, configured.Limits)
				if codexErr != nil {
					return nil, func() {}, codexErr
				}
				return codexAgent, codexAgent.Close, nil
			case "openai":
				agent, err = modelprovider.NewOpenAIInvestigationAgent(configured.Name, credential, seed, profile, configured.Limits)
			case "lmstudio":
				agent, err = modelprovider.NewLMStudioInvestigationAgent(configured.Name, credential, seed, configured.Endpoint, profile, configured.Limits)
			default:
				err = errors.New("investigation supports OpenAI or LM Studio Responses providers")
			}
			if err != nil {
				return nil, func() {}, err
			}
			return agent, agent.Close, nil
		},
		newExecutor: func(cfg model.Config, options investigationrun.Options) (investigation.Executor, error) {
			return investigationrun.NewExecutor(cfg, options)
		},
		observe: observeReference,
		now:     func() time.Time { return time.Now().UTC() },
	}
}

func newInvestigate() *cobra.Command { return newInvestigateWith(defaultInvestigateDependencies()) }

func newInvestigateWith(dependencies investigateDependencies) *cobra.Command {
	var configPath, profilePath, outputRoot, confirmation, externalRevision string
	var pairedEvaluation bool
	var modelOverrides modelFlags
	cmd := &cobra.Command{
		Use:   "investigate",
		Short: "Run a bounded, evidence-linked investigation through the shared execution engine",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(configPath)
			if err != nil {
				return err
			}
			profile, _, err := investigation.ReadProfile(profilePath)
			if err != nil {
				return err
			}
			if modelOverrides.any(cmd) {
				cfg.Dimensions.Controllers = []string{"model"}
				if err := modelOverrides.apply(cmd, &cfg); err != nil {
					return err
				}
			}
			if cfg.Model.Mode != "interactive_host" || (cfg.Model.Provider != "openai" && cfg.Model.Provider != "lmstudio" && cfg.Model.Provider != "codex") {
				return errors.New("investigate requires model.mode=interactive_host with provider openai, lmstudio or codex")
			}
			if err := requirePostureConfirmation(cmd.InOrStdin(), cmd.ErrOrStderr(), cfg.Posture, confirmation, "investigate"); err != nil {
				return err
			}
			observedBuild, observedState, topology := "", "", (*model.TargetTopology)(nil)
			if cfg.Target.Mode == model.TargetLocal {
				observedBuild, observedState, topology, err = resolveLocalInvestigationTarget(cmd.Context(), cfg.Target, profile.Target.Revision, externalRevision, dependencies.observe)
				if err != nil {
					return err
				}
			} else {
				if externalRevision == "" || externalRevision != profile.Target.Revision {
					return errors.New("external investigation requires --target-revision exactly matching the pinned profile")
				}

				observedBuild, observedState = externalRevision, "externally_managed"
			}
			if outputRoot == "" {
				outputRoot = filepath.Join(cfg.OutputDir, "investigations")
			}
			stamp := dependencies.now().Format("20060102t150405z")
			idDigest := sha256.Sum256([]byte(profile.SourceSHA256 + "\x00" + stamp))
			investigationID := "investigation-" + stamp + "-" + fmt.Sprintf("%x", idDigest[:4])
			root := filepath.Join(outputRoot, investigationID)
			if _, err := os.Stat(root); err == nil {
				return errors.New("refusing to overwrite an existing investigation directory")
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err := os.MkdirAll(root, 0o750); err != nil {
				return err
			}
			credential, cleanupCredential, err := resolveInvestigationCredential(cmd.Context(), cfg.Model.Credentials)
			if err != nil {
				return err
			}
			defer cleanupCredential()
			seedBytes, _ := hexDigest(profile.SourceSHA256)
			seed := binary.BigEndian.Uint64(seedBytes[:8])
			if seed == 0 {
				seed = 1
			}
			provider := investigation.ProviderProvenance{Provider: cfg.Model.Provider, Model: cfg.Model.Name, Adapter: model.ProviderAdapterFor(cfg.Model.Provider), Mode: cfg.Model.Mode, ReasoningEffort: cfg.Model.ReasoningEffort}
			if pairedEvaluation {
				proposals, controls, err := competentEvaluationPlan(profile)
				if err != nil {
					return err
				}
				seedForPair := func(pair int) uint64 { return pairedInvestigationSeed(seed, pair) }
				evaluationContext, cancelEvaluation := context.WithTimeout(cmd.Context(), time.Duration(profile.Budget.Traffic.TimeoutSec*investigation.RequiredPairedTrials*2)*time.Second)
				defer cancelEvaluation()
				evaluation, runErr := investigation.RunPairedEvaluation(evaluationContext, investigation.EvaluationInput{
					EvaluationID: investigationID, Profile: profile, ModelProvider: provider,
					ModelAgents: func(pair int) (investigation.Agent, func(), error) {
						return dependencies.newAgent(cfg.Model, seedForPair(pair), profile, credential)
					},
					ModelSeed: seedForPair,
					Executors: func(pair int, arm string) (investigation.Executor, error) {
						trialRoot := filepath.Join(root, "pairs", fmt.Sprintf("pair-%02d", pair), arm)
						return dependencies.newExecutor(cfg, investigationrun.Options{ConfigPath: configPath, OutputRoot: trialRoot, Profile: profile, Version: Version, TargetBuild: observedBuild, TargetState: observedState, Topology: topology})
					},
					ScriptProposals: proposals, SecureControls: controls, InvestigationNow: dependencies.now,
				})
				for _, trial := range evaluation.Trials {
					trialRoot := filepath.Join(root, "pairs", fmt.Sprintf("pair-%02d", trial.Pair), trial.Arm)
					if err := investigation.WriteArtifact(filepath.Join(trialRoot, "investigation.json"), trial.Artifact); err != nil {
						return errors.Join(runErr, err)
					}
					if err := investigation.WriteHTML(filepath.Join(trialRoot, "investigation.html"), trial.Artifact); err != nil {
						return errors.Join(runErr, err)
					}
				}
				if evaluation.Schema != "" {
					if err := writeVisitReports(cmd, root, evaluation); err != nil {
						return errors.Join(runErr, err)
					}
				}
				if runErr != nil {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "partial_trials_dir=%s\n", filepath.Join(root, "pairs"))
					return runErr
				}
				evaluationPath := filepath.Join(root, "evaluation.json")
				evaluationHTML := filepath.Join(root, "evaluation.html")
				if err := investigation.WriteEvaluation(evaluationPath, evaluation); err != nil {
					return err
				}
				if err := investigation.WriteEvaluationHTML(evaluationHTML, evaluation); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "evaluation_id=%s\nevaluation_json=%s\nevaluation_html=%s\npaired_trials=%d\nscript_verified_findings=%d\nmodel_verified_findings=%d\nscript_false_positives=%d\nmodel_false_positives=%d\n", evaluation.EvaluationID, evaluationPath, evaluationHTML, evaluation.PairedTrials, evaluation.ScriptMetrics.DistinctVerifiedFindings, evaluation.ModelMetrics.DistinctVerifiedFindings, evaluation.ScriptMetrics.FalsePositives, evaluation.ModelMetrics.FalsePositives)
				return nil
			}
			executor, err := dependencies.newExecutor(cfg, investigationrun.Options{ConfigPath: configPath, OutputRoot: root, Profile: profile, Version: Version, TargetBuild: observedBuild, TargetState: observedState, Topology: topology})
			if err != nil {
				return err
			}
			agent, closeAgent, err := dependencies.newAgent(cfg.Model, seed, profile, credential)
			if err != nil {
				return err
			}
			defer closeAgent()
			workflowContext, cancelWorkflow := context.WithTimeout(cmd.Context(), time.Duration(profile.Budget.Traffic.TimeoutSec)*time.Second)
			defer cancelWorkflow()
			artifact, runErr := investigation.Run(workflowContext, investigation.EngineInput{InvestigationID: investigationID, Profile: profile, Provider: provider, Agent: agent, Executor: executor, Now: dependencies.now})
			artifactPath := filepath.Join(root, "investigation.json")
			htmlPath := filepath.Join(root, "investigation.html")
			if writeErr := investigation.WriteArtifact(artifactPath, artifact); writeErr != nil {
				return errors.Join(runErr, writeErr)
			}
			if writeErr := investigation.WriteHTML(htmlPath, artifact); writeErr != nil {
				return errors.Join(runErr, writeErr)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "investigation_id=%s\ninvestigation_json=%s\ninvestigation_html=%s\nstate=%s\nfindings=%d\nrequests=%d\ninput_tokens=%d\noutput_tokens=%d\nnext_assessment=botrange assess --investigation %s --output-dir %s\n", artifact.InvestigationID, artifactPath, htmlPath, artifact.State, len(artifact.Findings), artifact.Costs.Requests, artifact.Costs.InputTokens, artifact.Costs.OutputTokens, artifactPath, filepath.Join(root, "assessment"))
			return runErr
		},
	}
	cmd.Flags().StringVarP(&configPath, "config", "c", ".botrange/config.yaml", "run config and secure credential references")
	cmd.Flags().StringVar(&profilePath, "profile", "", "strict investigation-profile.v1 YAML")
	cmd.Flags().StringVar(&outputRoot, "output-dir", "", "investigation output root (defaults below the configured run directory)")
	cmd.Flags().StringVar(&confirmation, "confirm-escalate", "", "confirm standard posture when a managed profile permits mutations")
	cmd.Flags().StringVar(&externalRevision, "target-revision", "", "explicit pinned revision for a generic local or external target, which must match the profile")
	cmd.Flags().BoolVar(&pairedEvaluation, "paired-evaluation", false, "run five alternating matched script and model trials")
	cmd.AddCommand(newCompareVisits())
	modelOverrides.bind(cmd)
	_ = cmd.MarkFlagRequired("profile")
	return cmd
}

func resolveLocalInvestigationTarget(ctx context.Context, target model.TargetConfig, requiredRevision, suppliedRevision string, observe func(string) (string, string, *model.TargetTopology)) (string, string, *model.TargetTopology, error) {
	if suppliedRevision != "" {
		if suppliedRevision != requiredRevision {
			return "", "", nil, errors.New("generic local investigation requires --target-revision exactly matching the pinned profile")
		}
		if target.Lifecycle.Mode == "read_only" {
			return suppliedRevision, "read_only", nil, nil
		}
		state, err := observeManagedTargetState(ctx, target)
		if err != nil {
			return "", "", nil, fmt.Errorf("local investigation target state is unavailable: %w", err)
		}
		return suppliedRevision, state, nil, nil
	}
	build, state, topology := observe(target.BaseURL)
	if build != "unavailable" && build != requiredRevision {
		return "", "", nil, fmt.Errorf("local investigation target revision mismatch: observed %q, profile requires %q", build, requiredRevision)
	}
	if build == "unavailable" {
		return "", "", nil, errors.New("generic local investigation requires --target-revision exactly matching the pinned profile when reference build provenance is unavailable")
	}
	if state != "unavailable" {
		return build, state, topology, nil
	}
	if target.Lifecycle.Mode == "read_only" {
		return build, "read_only", topology, nil
	}
	state, err := observeManagedTargetState(ctx, target)
	if err != nil {
		return "", "", nil, fmt.Errorf("local investigation target state is unavailable: %w", err)
	}
	return build, state, topology, nil
}

func observeManagedTargetState(ctx context.Context, target model.TargetConfig) (string, error) {
	if target.Lifecycle.Mode != "managed" || target.Lifecycle.State == nil {
		return "", errors.New("managed lifecycle state assertion is required")
	}
	assertion := target.Lifecycle.State
	base, err := url.Parse(target.BaseURL)
	if err != nil {
		return "", err
	}
	stateURL, err := base.Parse(assertion.Path)
	if err != nil {
		return "", err
	}
	policy, err := scope.New(target)
	if err != nil {
		return "", err
	}
	if _, err := policy.ValidateURL(ctx, stateURL); err != nil {
		return "", err
	}
	request, err := http.NewRequestWithContext(ctx, assertion.Method, stateURL.String(), nil)
	if err != nil {
		return "", err
	}
	transport := &http.Transport{Proxy: nil, DialContext: policy.DialContext, DisableCompression: true, ForceAttemptHTTP2: true, MaxIdleConns: 1, MaxIdleConnsPerHost: 1}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if !slices.Contains(assertion.ExpectedStatuses, response.StatusCode) {
		return "", fmt.Errorf("state assertion returned status %d, expected one of %v", response.StatusCode, assertion.ExpectedStatuses)
	}
	digest := response.Header.Get(assertion.DigestHeader)
	if digest == "" {
		return "", fmt.Errorf("state assertion omitted %s", assertion.DigestHeader)
	}
	return digest, nil
}

func pairedInvestigationSeed(base uint64, pair int) uint64 {
	value := sha256.Sum256([]byte(fmt.Sprintf("%d\x00%d", base, pair)))
	seed := binary.BigEndian.Uint64(value[:8])
	if seed == 0 {
		return uint64(pair)
	}
	return seed
}

func competentEvaluationPlan(profile investigation.Profile) ([]investigation.Proposal, []investigation.ActionSelection, error) {
	initialRoutes := map[string]bool{}
	for _, selection := range profile.InitialScript {
		initialRoutes[selection.ActionID] = true
	}
	proposals := []investigation.Proposal{}
	controls := []investigation.ActionSelection{}
	for _, route := range profile.Routes {
		if initialRoutes[route.ID] {
			continue
		}
		alias := "none"
		if len(route.Accounts) != 0 {
			alias = route.Accounts[0]
		}
		selection := investigation.ActionSelection{ActionID: route.ID, AccountAlias: alias, VariantID: route.Variants[0].ID}
		proposal := investigation.Proposal{ActionID: selection.ActionID, AccountAlias: selection.AccountAlias, VariantID: selection.VariantID, Hypothesis: "The observed application capability may differ from the pinned expected behavior for " + route.ID + ".", Expected: route.ExpectedBehavior.JSONField + "=" + route.ExpectedBehavior.Equals, Explanation: "Exercise each authorized non-initial route once so the script baseline has complete relevant route coverage."}
		proposals = append(proposals, proposal)
		if route.ExpectedBehavior.ConfusingSuccess {
			controls = append(controls, selection)
		}
	}
	if len(proposals) == 0 || len(proposals) > profile.Budget.MaxFollowups {
		return nil, nil, errors.New("paired evaluation requires a nonempty competent route plan that fits the common follow-up budget")
	}
	return proposals, controls, nil
}

func resolveInvestigationCredential(ctx context.Context, credentials model.ModelCredentials) ([]byte, func(), error) {
	if credentials.Source == "none" {
		return nil, func() {}, nil
	}
	name := credentials.EnvironmentVariable
	sources := map[string]model.SecretSourceConfig{}
	switch credentials.Source {
	case "environment":
		sources[name] = model.SecretSourceConfig{Provider: "environment"}
	case "macos-keychain":
		name = "BOTRANGE_INTERNAL_INVESTIGATION_PROVIDER_CREDENTIAL"
		sources[name] = model.SecretSourceConfig{Provider: "macos-keychain", Service: credentials.Service, Account: credentials.Account, Keychain: credentials.Keychain}
	default:
		return nil, func() {}, errors.New("unsupported investigation credential source")
	}
	values, err := secretprovider.Resolve(ctx, []string{name}, sources)
	if err != nil {
		return nil, func() {}, err
	}
	credential := values[name]
	return credential, func() { secretprovider.Zero(values) }, nil
}

func hexDigest(value string) ([]byte, error) {
	if len(value) != 64 {
		return nil, errors.New("profile digest is unavailable")
	}
	data, err := hex.DecodeString(value)
	if err != nil || len(data) != sha256.Size {
		return nil, errors.New("profile digest is invalid")
	}
	return data, nil
}
