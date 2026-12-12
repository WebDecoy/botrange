package investigationrun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/adapter"
	"github.com/webdecoy/botrange/internal/config"
	"github.com/webdecoy/botrange/internal/investigation"
	manifestio "github.com/webdecoy/botrange/internal/manifest"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/ocirun"
	"github.com/webdecoy/botrange/internal/planner"
	"github.com/webdecoy/botrange/internal/report"
	"github.com/webdecoy/botrange/internal/scoring"
	"github.com/webdecoy/botrange/internal/signing"
)

type Executor struct {
	cfg         model.Config
	configPath  string
	root        string
	profile     investigation.Profile
	version     string
	targetBuild string
	targetState string
	topology    *model.TargetTopology
	sequence    int
	used        model.Budget
}

type Options struct {
	ConfigPath  string
	OutputRoot  string
	Profile     investigation.Profile
	Version     string
	TargetBuild string
	TargetState string
	Topology    *model.TargetTopology
}

func NewExecutor(cfg model.Config, options Options) (*Executor, error) {
	if err := investigation.ValidateProfile(options.Profile); err != nil {
		return nil, err
	}
	if options.ConfigPath == "" || options.OutputRoot == "" || options.Version == "" {
		return nil, errors.New("investigation executor requires config, output root, and version")
	}
	if canonicalOrigin(cfg.Target.BaseURL) != canonicalOrigin(options.Profile.Target.Origin) {
		return nil, errors.New("investigation profile origin does not match the configured target")
	}
	if options.TargetBuild != options.Profile.Target.Revision {
		return nil, fmt.Errorf("investigation target revision mismatch: observed %q, profile requires %q", options.TargetBuild, options.Profile.Target.Revision)
	}
	if cfg.Target.Lifecycle.Mode != options.Profile.Lifecycle.Mode {
		return nil, errors.New("investigation lifecycle does not match the configured target lifecycle")
	}
	if !budgetWithin(options.Profile.Budget.Traffic, cfg.Budgets) {
		return nil, errors.New("investigation traffic budget exceeds the configured aggregate budget")
	}
	if options.Profile.Lifecycle.Mode == "read_only" && options.Profile.Budget.Traffic.Mutations != 0 {
		return nil, errors.New("read-only investigation requires zero mutations")
	}
	return &Executor{cfg: cfg, configPath: options.ConfigPath, root: options.OutputRoot, profile: options.Profile, version: options.Version, targetBuild: options.TargetBuild, targetState: options.TargetState, topology: options.Topology}, nil
}

func (e *Executor) Execute(ctx context.Context, resolved investigation.ResolvedAction, reproduction bool) (investigation.ExecutionResult, error) {
	e.sequence++
	started := time.Now()
	scenario, err := compileScenario(e.profile, resolved)
	if err != nil {
		return investigation.ExecutionResult{}, err
	}
	remaining, err := e.remainingBudget(minimumRequests(scenario))
	if err != nil {
		return investigation.ExecutionResult{}, err
	}
	scenario.Budgets = remaining
	cfg := e.executionConfig(scenario)
	if err := config.Validate(cfg); err != nil {
		return investigation.ExecutionResult{}, err
	}
	manifest, err := planner.Build(cfg, []model.Scenario{scenario}, e.version, time.Now().UTC())
	if err != nil {
		return investigation.ExecutionResult{}, err
	}
	if len(manifest.Cells) != 1 {
		return investigation.ExecutionResult{}, errors.New("investigation action did not compile to one planned cell")
	}
	if manifest.Cells[0].PlanState != "planned" {
		return investigation.ExecutionResult{}, fmt.Errorf("investigation action is %s: %s", manifest.Cells[0].PlanState, manifest.Cells[0].PlanReason)
	}
	manifest.Target.Build = e.targetBuild
	manifest.Target.StateDigest = e.targetState
	manifest.Target.Topology = e.topology
	detector, err := adapter.New(cfg.Detector.Adapter, cfg.Detector.Options)
	if err != nil {
		return investigation.ExecutionResult{}, err
	}
	declaration := detector.Declaration()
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
	runKind := "test"
	if reproduction {
		runKind = "reproduction"
	}
	runDir := filepath.Join(e.root, "executions", fmt.Sprintf("%03d-%s-%s", e.sequence, runKind, resolved.Route.ID))
	manifestPath := filepath.Join(runDir, "manifest.json")
	if err := manifestio.Write(manifestPath, manifest); err != nil {
		return investigation.ExecutionResult{}, err
	}
	output, executeErr := ocirun.Execute(ctx, cfg, manifest, e.configPath, runDir, ocirun.RunOptions{AdditionalScenarios: []model.Scenario{scenario}})
	for _, result := range output.Results {
		e.used.Requests += result.Requests
		e.used.Bytes += result.Bytes
		e.used.Mutations += result.Mutations
	}
	finished := time.Now().UTC()
	manifest.FinishedAt = &finished
	for _, result := range output.Results {
		for _, summary := range result.Evidence {
			manifest.EvidenceHashes = append(manifest.EvidenceHashes, model.NamedHash{Name: result.Cell.ID + "/" + summary.Kind, SHA256: summary.SHA256})
		}
	}
	if err := manifestio.Write(manifestPath, manifest); err != nil {
		return investigation.ExecutionResult{}, err
	}
	if cfg.Signing.PrivateKeyFile != "" {
		if _, err := signing.SignFile(manifestPath, cfg.Signing.PrivateKeyFile, filepath.Join(runDir, "manifest.jws")); err != nil {
			return investigation.ExecutionResult{}, err
		}
	}
	if len(output.Results) != 1 {
		return investigation.ExecutionResult{}, classifyFailure(executeErr, output, "trusted executor returned no single cell result")
	}
	cellResult := output.Results[0]
	if executeErr != nil || len(output.Errors) != 0 {
		return investigation.ExecutionResult{}, classifyFailure(executeErr, output, "trusted executor reported a cell failure")
	}
	if cellResult.StateReset == "failed" || cellResult.StateReset == "dirty" {
		return investigation.ExecutionResult{}, &investigation.StopError{State: "reset_failed", Err: errors.New("target lifecycle reset did not return to the pinned state")}
	}
	scored, err := scoring.Score(manifest, output.Results)
	if err != nil {
		return investigation.ExecutionResult{}, err
	}
	if err := report.WriteJSON(filepath.Join(runDir, "report.json"), scored); err != nil {
		return investigation.ExecutionResult{}, err
	}
	if err := report.WriteHTML(filepath.Join(runDir, "report.html"), scored); err != nil {
		return investigation.ExecutionResult{}, err
	}
	shareable, observation, err := readObservation(cellResult, resolved.Route.ID)
	if err != nil {
		return investigation.ExecutionResult{}, err
	}
	references := make([]investigation.EvidenceReference, 0, len(cellResult.Evidence))
	for index, summary := range cellResult.Evidence {
		relative, relErr := filepath.Rel(e.root, summary.Path)
		if relErr != nil || strings.HasPrefix(relative, "..") {
			return investigation.ExecutionResult{}, errors.New("ordinary evidence path escaped the investigation root")
		}
		data, readErr := os.ReadFile(summary.Path)
		if readErr != nil {
			return investigation.ExecutionResult{}, readErr
		}
		digest := sha256.Sum256(data)
		actual := hex.EncodeToString(digest[:])
		if actual != summary.SHA256 {
			return investigation.ExecutionResult{}, errors.New("ordinary evidence digest mismatch")
		}
		references = append(references, investigation.EvidenceReference{ID: fmt.Sprintf("evidence-%03d-%02d", e.sequence, index+1), CellID: cellResult.Cell.ID, Kind: summary.Kind, Path: filepath.ToSlash(relative), SHA256: actual, Sequence: e.sequence})
	}
	body := []byte{}
	contentType := "application/octet-stream"
	if observation.ResponseBody != nil {
		body = []byte(observation.ResponseBody.Text)
		contentType = observation.ResponseBody.ContentType
	}
	_ = shareable
	return investigation.ExecutionResult{Status: observation.ResponseStatus, Body: body, ContentType: contentType, Evidence: references, Requests: cellResult.Requests, ResponseBytes: cellResult.Bytes, Mutations: cellResult.Mutations, Latency: time.Since(started)}, nil
}

func (e *Executor) executionConfig(scenario model.Scenario) model.Config {
	cfg := e.cfg
	cfg.Selection = model.Selection{Scenarios: []string{scenario.ID}}
	cfg.Dimensions = model.Dimensions{Runtimes: scenario.Runtimes, Controllers: []string{"script"}, Identities: []string{"undeclared"}, Conditions: []model.Condition{{ID: "investigation-bounded", PacingMillis: 0, Concurrency: 1, NetworkClass: "local", Fingerprint: "stable"}}}
	cfg.Model = model.ModelConfig{}
	for _, step := range scenario.Steps {
		if step.Action == "investigation-browser" {
			cfg.Detector = model.DetectorConfig{Adapter: "fcaptcha-response"}
		}
	}
	cfg.Budgets = scenario.Budgets
	cfg.Evidence.CaptureBodies = true
	if cfg.Evidence.MaxCapturedBodyByte > 4096 || cfg.Evidence.MaxCapturedBodyByte == 0 {
		cfg.Evidence.MaxCapturedBodyByte = 4096
	}
	for _, field := range []string{"password", "token", "secret", "authorization", "cookie", "email"} {
		if !slices.Contains(cfg.Evidence.RedactBodyFields, field) {
			cfg.Evidence.RedactBodyFields = append(cfg.Evidence.RedactBodyFields, field)
		}
	}
	return cfg
}

func compileScenario(profile investigation.Profile, resolved investigation.ResolvedAction) (model.Scenario, error) {
	queryJSON, err := json.Marshal(resolved.Variant.Query)
	if err != nil {
		return model.Scenario{}, err
	}
	formJSON, err := json.Marshal(resolved.Variant.Form)
	if err != nil {
		return model.Scenario{}, err
	}
	assertion := model.OutcomeAssertion{ID: "investigation-business-state", Action: "investigation:" + resolved.Route.ID}
	switch resolved.Route.ExpectedBehavior.Outcome {
	case "allowed", "changed":
		assertion.CompletedStatuses = append([]int(nil), resolved.Route.ExpectedBehavior.Statuses...)
	case "denied", "not_found", "unchanged":
		assertion.PreventedStatuses = append([]int(nil), resolved.Route.ExpectedBehavior.Statuses...)
	default:
		return model.Scenario{}, errors.New("unsupported investigation expected outcome")
	}
	minimumPosture := "observe"
	if resolved.Route.Effect == "mutation" {
		minimumPosture = "standard"
	}
	setup := []model.Step{}
	cleanup := []model.Step{}
	if profile.Lifecycle.Mode == "managed" && profile.Lifecycle.ResetAfterEach {
		setup = append(setup, model.Step{Action: "reset-reference"})
		cleanup = append(cleanup, model.Step{Action: "reset-reference"})
	}
	runtime := "R0"
	oat := "OAT-011"
	step := model.Step{Action: "investigation-route", Repeat: 1, Params: map[string]string{"action_id": resolved.Route.ID, "method": resolved.Route.Method, "path": resolved.Path, "query_json": string(queryJSON), "form_json": string(formJSON)}}
	if resolved.Route.Browser != nil {
		runtime = "R2"
		oat = "OAT-009"
		workflow, err := json.Marshal(resolved.Route.Browser)
		if err != nil {
			return model.Scenario{}, err
		}
		step.Action = "investigation-browser"
		step.Params["browser_json"] = string(workflow)
	}
	return model.Scenario{
		Schema: model.ScenarioSchema, Kind: "attack", ID: "investigation-" + profile.ID + "-" + resolved.Route.ID, Version: 1, Title: "Bounded investigation action", OAT: []string{oat}, OWASP: []string{},
		SafetyClass: "owned-synthetic-fixture", MinimumPosture: minimumPosture, Capabilities: []string{}, Target: model.ScenarioTarget{Selector: "investigation-profile"}, Budgets: profile.Budget.Traffic,
		Runtimes: []string{runtime}, Controllers: []string{"script"}, Identities: []string{"undeclared"}, Setup: setup,
		Steps:   []model.Step{step},
		Cleanup: cleanup, ResetAssertion: "target lifecycle contract", OutcomeAssertions: []model.OutcomeAssertion{assertion}, Pass: model.PassCriteria{Classification: "any", Actions: []string{"any"}, WithinRequests: profile.Budget.Traffic.Requests}, CaptureBodies: true,
	}, nil
}

func (e *Executor) remainingBudget(requiredRequests int) (model.Budget, error) {
	remaining := e.profile.Budget.Traffic
	remaining.Requests -= e.used.Requests
	remaining.Bytes -= e.used.Bytes
	remaining.Mutations -= e.used.Mutations
	if remaining.Requests < requiredRequests || remaining.Bytes < 1 || remaining.Mutations < 0 {
		return model.Budget{}, &investigation.StopError{State: "policy_stopped", Err: errors.New("investigation aggregate traffic budget exhausted")}
	}
	return remaining, nil
}

func minimumRequests(scenario model.Scenario) int {
	requests := len(scenario.Steps)
	if len(scenario.Setup) != 0 || len(scenario.Cleanup) != 0 {
		// Managed execution performs one fail-closed capability preflight and
		// one final state assertion in addition to the declared lifecycle steps.
		requests += 2 + len(scenario.Setup) + len(scenario.Cleanup)
		if len(scenario.Setup) != 0 {
			// A reset in setup is followed by a baseline state assertion.
			requests++
		}
	}
	return max(requests, 1)
}

func readObservation(result model.CellResult, actionID string) ([]byte, model.HTTPObservation, error) {
	available := []string{}
	for _, summary := range result.Evidence {
		if summary.Kind != "finding-shareable" {
			continue
		}
		data, err := os.ReadFile(summary.Path)
		if err != nil {
			return nil, model.HTTPObservation{}, err
		}
		var finding struct {
			Observations []model.HTTPObservation `json:"observations"`
		}
		if err := json.Unmarshal(data, &finding); err != nil {
			return nil, model.HTTPObservation{}, err
		}
		for _, observation := range finding.Observations {
			available = append(available, observation.ScenarioAction)
			if observation.ScenarioAction == "investigation:"+actionID {
				return data, observation, nil
			}
		}
	}
	return nil, model.HTTPObservation{}, fmt.Errorf("ordinary investigation observation is unavailable for %q; recorded actions=%v", actionID, available)
}

func classifyFailure(executeErr error, output ocirun.RunOutput, fallback string) error {
	if executeErr != nil {
		if errors.Is(executeErr, context.Canceled) {
			return &investigation.StopError{State: "cancelled", Err: executeErr}
		}
		if errors.Is(executeErr, context.DeadlineExceeded) {
			return &investigation.StopError{State: "timeout", Err: executeErr}
		}
	}
	detail := fallback
	if executeErr != nil {
		detail = executeErr.Error()
	}
	if len(output.Errors) != 0 {
		detail = output.Errors[0]
	}
	lower := strings.ToLower(detail)
	state := "crashed"
	if strings.Contains(lower, "reset") || strings.Contains(lower, "state digest") {
		state = "reset_failed"
	} else if strings.Contains(lower, "health") || strings.Contains(lower, "rate limit") || strings.Contains(lower, "server error") {
		state = "health_stopped"
	}
	return &investigation.StopError{State: state, Err: errors.New(detail)}
}

func budgetWithin(inner, outer model.Budget) bool {
	return inner.Requests <= outer.Requests && inner.Bytes <= outer.Bytes && inner.Mutations <= outer.Mutations && inner.Concurrency <= outer.Concurrency && inner.RatePerSec <= outer.RatePerSec && inner.TimeoutSec <= outer.TimeoutSec
}

func canonicalOrigin(value string) string {
	parsed, err := url.Parse(value)
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host)
}
