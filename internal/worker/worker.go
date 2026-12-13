package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/webdecoy/botrange/internal/adapter"
	"github.com/webdecoy/botrange/internal/evidence"
	"github.com/webdecoy/botrange/internal/investigation"
	"github.com/webdecoy/botrange/internal/mcpserver"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/modelaction"
	scenariopkg "github.com/webdecoy/botrange/internal/scenario"
	"github.com/webdecoy/botrange/internal/trafficadapter"
	"github.com/webdecoy/botrange/internal/webbotauth"
)

type Input struct {
	Config                   model.Config               `json:"config"`
	Cell                     model.Cell                 `json:"cell"`
	Scenario                 model.Scenario             `json:"scenario"`
	TargetURL                string                     `json:"target_url"`
	ProxyURL                 string                     `json:"proxy_url"`
	EgressCACertFile         string                     `json:"egress_ca_certificate_file,omitempty"`
	EgressCertificateSPKIPin string                     `json:"egress_certificate_spki_pin,omitempty"`
	OutputDir                string                     `json:"output_dir"`
	EvidenceKeyDerivation    string                     `json:"evidence_key_derivation,omitempty"`
	ModelActions             []modelaction.Action       `json:"model_actions,omitempty"`
	TrafficAdapterAddress    string                     `json:"traffic_adapter_address,omitempty"`
	TrafficAdapterName       string                     `json:"traffic_adapter_name,omitempty"`
	TrafficAdapterVersion    string                     `json:"traffic_adapter_version,omitempty"`
	AuthenticatedSession     *AuthenticatedSessionInput `json:"authenticated_session,omitempty"`
}

type AuthenticatedSessionInput struct {
	RecordingPath   string `json:"recording_path"`
	RecordingSHA256 string `json:"recording_sha256"`
	SuccessSelector string `json:"success_selector"`
	InteractiveMFA  bool   `json:"interactive_mfa"`
}

type Output struct {
	Result model.CellResult `json:"result"`
	Error  string           `json:"error,omitempty"`
}

type executor interface {
	Do(context.Context, requestSpec) model.HTTPObservation
	Initial() []model.HTTPObservation
	Close() error
}

type screenshotter interface {
	CaptureScreenshot([]string) ([]byte, error)
}

type requestSpec struct {
	Browser *investigation.BrowserWorkflow
	Method  string
	Path    string
	Form    url.Values
	Query   url.Values
	Action  string
}

var routeTemplateParameter = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_.-]{0,63})\}`)

type pacedExecutor struct {
	inner executor
	pacer *requestPacer
}

type requestPacer struct {
	delay time.Duration
	mu    sync.Mutex
	last  time.Time
}

func (p *pacedExecutor) Do(ctx context.Context, spec requestSpec) model.HTTPObservation {
	if err := p.pacer.wait(ctx); err != nil {
		return model.HTTPObservation{Method: spec.Method, Error: err.Error(), StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC()}
	}
	return p.inner.Do(ctx, spec)
}
func (p *pacedExecutor) Close() error                     { return p.inner.Close() }
func (p *pacedExecutor) Initial() []model.HTTPObservation { return p.inner.Initial() }

func (p *requestPacer) wait(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	wait := p.delay - time.Since(p.last)
	if !p.last.IsZero() && wait > 0 {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	p.last = time.Now()
	return nil
}

func (p *requestPacer) markNow() {
	p.mu.Lock()
	p.last = time.Now()
	p.mu.Unlock()
}

func Run(ctx context.Context, input Input) Output {
	started := time.Now().UTC()
	result := model.CellResult{Cell: input.Cell, StartedAt: started, StateReset: "unverified"}
	if input.Cell.PlanState == "skipped" {
		result.Verdict = model.Verdict{Schema: model.VerdictSchema, CellID: input.Cell.ID, Classification: "unknown", Identity: "unresolved", Action: "unknown", BusinessEffect: "unobserved", BusinessOutcome: unobservedBusinessOutcome("planned cell was skipped: "+input.Cell.PlanReason, started), State: "skipped", Reason: input.Cell.PlanReason, Applicable: false, Provenance: model.Provenance{Observer: model.PlaneWorker, Implementation: "planner", ImplementationVer: "1", CapturedAt: started, TransportAttribution: "none"}}
		result.FinishedAt = time.Now().UTC()
		return Output{Result: result}
	}
	if input.Cell.PlanState == "unavailable" {
		result.Verdict = failureVerdict(input.Cell, "unavailable", input.Cell.PlanReason)
		result.FinishedAt = time.Now().UTC()
		return Output{Result: result}
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(input.Cell.Budget.TimeoutSec)*time.Second)
	defer cancel()
	if err := validateLifecycleForScenario(input.Config.Target.Lifecycle, input.Scenario); err != nil {
		result.Verdict = failureVerdict(input.Cell, "unavailable", err.Error())
		result.FinishedAt = time.Now().UTC()
		return Output{Result: result}
	}
	managedLifecycle := input.Config.Target.Lifecycle.Mode == "managed"
	observations := []model.HTTPObservation{}
	if managedLifecycle {
		preflight, err := newHTTPExecutor(lifecycleControlInput(input))
		if err != nil {
			result.Verdict = failureVerdict(input.Cell, "unavailable", "target lifecycle preflight unavailable: "+err.Error())
			result.FinishedAt = time.Now().UTC()
			return Output{Result: result, Error: err.Error()}
		}
		_, stateObservations, stateErr := observeTargetState(ctx, preflight, input.Config.Target.Lifecycle)
		_ = preflight.Close()
		observations = append(observations, stateObservations...)
		for index := range observations {
			observations[index].Sequence = index + 1
		}
		if stateErr != nil {
			result.Requests, result.Bytes, result.Mutations = observationTotals(observations)
			result.Verdict = failureVerdict(input.Cell, "unavailable", stateErr.Error())
			result.StateReset = "unverified"
			result.StateResetReason = "managed target lifecycle capability was unavailable before scenario traffic"
			result.FinishedAt = time.Now().UTC()
			return Output{Result: result}
		}
		if err := waitForRateBudget(ctx, input.Cell.Budget.RatePerSec); err != nil {
			result.Requests, result.Bytes, result.Mutations = observationTotals(observations)
			result.Verdict = failureVerdict(input.Cell, "unavailable", "target lifecycle preflight pacing failed: "+err.Error())
			result.StateReset = "unverified"
			result.StateResetReason = "managed target lifecycle preflight did not complete"
			result.FinishedAt = time.Now().UTC()
			return Output{Result: result}
		}
	}
	pacer := newRequestPacer(input)
	var runner executor
	defer func() {
		if runner != nil {
			_ = runner.Close()
		}
	}()
	var lifecycleRunner executor
	if managedLifecycle {
		controlBase, controlErr := newHTTPExecutor(lifecycleControlInput(input))
		if controlErr != nil {
			result.Verdict = failureVerdict(input.Cell, "unavailable", "target lifecycle control path unavailable: "+controlErr.Error())
			result.FinishedAt = time.Now().UTC()
			return Output{Result: result, Error: controlErr.Error()}
		}
		lifecycleRunner = &pacedExecutor{inner: controlBase, pacer: pacer}
		defer lifecycleRunner.Close()
	}
	sequence := len(observations) + 1
	ensureRunner := func() error {
		if runner != nil {
			return nil
		}
		// Browser construction performs an initial navigation before the paced
		// executor exists. Pace that navigation after any lifecycle setup traffic.
		if input.Cell.Runtime == "R2" || input.Cell.Runtime == "R3" {
			if err := pacer.wait(ctx); err != nil {
				return err
			}
		}
		created, err := newExecutorWithPacer(ctx, input, pacer)
		if err != nil {
			return err
		}
		runner = created
		for _, observation := range runner.Initial() {
			observation.Sequence = sequence
			sequence++
			observations = append(observations, observation)
		}
		return nil
	}
	appendSteps := func(steps []model.Step) error {
		for _, step := range steps {
			if scenariopkg.IsLifecycleAction(step.Action) {
				if input.Config.Target.Lifecycle.Mode == "read_only" {
					continue
				}
				var lifecycleObservations []model.HTTPObservation
				var lifecycleErr error
				switch step.Action {
				case "reset-reference", "remove-synthetic-accounts":
					lifecycleObservations, lifecycleErr = resetTarget(ctx, lifecycleRunner, input.Config.Target.Lifecycle)
				case "assert-clean-reference":
					_, lifecycleObservations, lifecycleErr = observeTargetState(ctx, lifecycleRunner, input.Config.Target.Lifecycle)
				}
				for _, observation := range lifecycleObservations {
					observation.Sequence = sequence
					sequence++
					observations = append(observations, observation)
				}
				if lifecycleErr != nil {
					return lifecycleErr
				}
				continue
			}
			if err := ensureRunner(); err != nil {
				return fmt.Errorf("runner unavailable: %w", err)
			}
			if step.Action == "solve-synthetic-challenge" {
				challengeObservations, err := executeSyntheticChallenge(ctx, runner, input, step)
				for _, observation := range challengeObservations {
					observation.Sequence = sequence
					sequence++
					observations = append(observations, observation)
				}
				if err != nil {
					return err
				}
				continue
			}
			specs, err := expand(step)
			if err != nil {
				return err
			}
			if shouldBindAction(step.Action) {
				specs, err = applyRouteBindings(input.Cell.RouteBindings, specs)
				if err != nil {
					return err
				}
			}
			for _, spec := range specs {
				observation := runner.Do(ctx, spec)
				observation.Sequence = sequence
				sequence++
				observations = append(observations, observation)
				if observation.Error != "" {
					return errors.New(observation.Error)
				}
			}
		}
		return nil
	}
	var setupErr error
	baseline := ""
	scenarioTrafficStarted := false
	capabilityFailure := false
	if setupErr == nil {
		for _, step := range input.Scenario.Setup {
			if !scenariopkg.IsLifecycleAction(step.Action) {
				scenarioTrafficStarted = true
			}
			if setupErr = appendSteps([]model.Step{step}); setupErr != nil {
				var lifecycleFailure lifecycleUnavailableError
				capabilityFailure = !scenarioTrafficStarted && errors.As(setupErr, &lifecycleFailure)
				break
			}
			if managedLifecycle && step.Action == "reset-reference" {
				var stateBaseline []model.HTTPObservation
				var stateErr error
				baseline, stateBaseline, stateErr = observeTargetState(ctx, lifecycleRunner, input.Config.Target.Lifecycle)
				for _, observation := range stateBaseline {
					observation.Sequence = sequence
					sequence++
					observations = append(observations, observation)
				}
				if stateErr != nil {
					setupErr = stateErr
					capabilityFailure = !scenarioTrafficStarted
					break
				}
			}
		}
	}
	if setupErr == nil && managedLifecycle && baseline == "" {
		var stateBaseline []model.HTTPObservation
		var stateErr error
		baseline, stateBaseline, stateErr = observeTargetState(ctx, lifecycleRunner, input.Config.Target.Lifecycle)
		for _, observation := range stateBaseline {
			observation.Sequence = sequence
			sequence++
			observations = append(observations, observation)
		}
		if stateErr != nil {
			setupErr = stateErr
			capabilityFailure = !scenarioTrafficStarted
		}
	}
	var runErr error
	var modelTranscriptSummary *model.EvidenceSummary
	if setupErr == nil {
		scenarioTrafficStarted = true
		if input.Cell.Controller == "model" {
			if input.Config.Model.Mode == "interactive_oci" || input.Config.Model.Mode == "interactive_host" {
				var actionErr error
				modelTranscriptSummary, runErr = runInteractiveModel(ctx, input, func(_ context.Context, action modelaction.Action) modelaction.Feedback {
					before := len(observations)
					err := appendSteps(modelSteps([]modelaction.Action{action}))
					feedback := actionFeedback(observations[before:], err)
					if err != nil && actionErr == nil {
						actionErr = err
					}
					return feedback
				})
				if runErr == nil {
					runErr = actionErr
				}
			} else {
				runErr = appendSteps(modelSteps(input.ModelActions))
			}
		} else {
			runErr = appendSteps(input.Scenario.Steps)
		}
	}
	var cleanupErr error
	if !capabilityFailure {
		cleanupErr = appendSteps(input.Scenario.Cleanup)
	}
	after := ""
	if managedLifecycle && !capabilityFailure {
		var stateObservations []model.HTTPObservation
		var stateErr error
		after, stateObservations, stateErr = observeTargetState(ctx, lifecycleRunner, input.Config.Target.Lifecycle)
		for _, observation := range stateObservations {
			observation.Sequence = sequence
			sequence++
			observations = append(observations, observation)
		}
		if stateErr != nil {
			cleanupErr = errors.Join(cleanupErr, stateErr)
		}
	}
	result.Requests, result.Bytes, result.Mutations = observationTotals(observations)
	adapt, adapterErr := adapter.New(input.Config.Detector.Adapter, input.Config.Detector.Options)
	if adapterErr != nil {
		result.Verdict = failureVerdict(input.Cell, "adapter_error", adapterErr.Error())
	} else {
		if contextual, ok := adapt.(interface {
			EvaluateContext(context.Context, model.Cell, []model.HTTPObservation) model.Verdict
		}); ok {
			result.Verdict = contextual.EvaluateContext(ctx, input.Cell, observations)
		} else {
			result.Verdict = adapt.Evaluate(input.Cell, observations)
		}
		if usage, ok := adapt.(interface{ Usage() (int, int64) }); ok {
			adapterRequests, adapterBytes := usage.Usage()
			result.Requests += adapterRequests
			result.Bytes += adapterBytes
		}
	}
	if setupErr != nil || runErr != nil {
		failure := firstError(setupErr, runErr)
		var adapterFailure trafficAdapterError
		var lifecycleFailure lifecycleUnavailableError
		if capabilityFailure && errors.As(failure, &lifecycleFailure) {
			result.Verdict = failureVerdict(input.Cell, "unavailable", lifecycleFailure.Error())
		} else if errors.As(failure, &adapterFailure) {
			result.Verdict = failureVerdict(input.Cell, "adapter_error", adapterFailure.Error())
		} else {
			result.Verdict = failureVerdict(input.Cell, "target_error", failure.Error())
		}
	}
	if !managedLifecycle {
		result.StateReset = "not_applicable"
		result.StateResetReason = "read-only lifecycle enforced a zero mutation budget; target state hooks were not configured"
	} else if capabilityFailure {
		result.StateReset = "unverified"
		result.StateResetReason = "managed target lifecycle capability was unavailable before scenario traffic"
	} else if cleanupErr != nil || baseline == "" || after == "" || baseline != after {
		result.StateReset = "dirty"
		result.StateResetReason = firstNonEmpty(errorString(cleanupErr), "target state digest changed or was unavailable")
		result.Verdict = failureVerdict(input.Cell, "invalid_run", "target reset verification failed")
	} else {
		result.StateReset = "clean"
	}
	var screenshot []byte
	var screenshotErr error
	if paced, ok := runner.(*pacedExecutor); ok {
		runner = paced.inner
	}
	browserInvestigation := false
	for _, step := range input.Scenario.Steps {
		if step.Action == "investigation-browser" {
			browserInvestigation = true
		}
	}
	if browser, ok := runner.(screenshotter); ok && !browserInvestigation {
		screenshot, screenshotErr = browser.CaptureScreenshot(input.Config.Evidence.RedactSelectors)
		if screenshotErr != nil {
			result.Verdict = failureVerdict(input.Cell, "invalid_run", "browser screenshot capture failed")
		}
	}
	businessOutcome := evaluateBusinessOutcome(input.Scenario, observations)
	if limitation := harnessLimitation(input.Scenario, observations); limitation != "" && result.Verdict.State == "observed" {
		result.Verdict = failureVerdict(input.Cell, "unavailable", limitation)
		businessOutcome.Effect, businessOutcome.Reason = "unobserved", limitation
	}
	attachBusinessOutcome(&result.Verdict, businessOutcome)
	key, keyErr := evidence.LoadKey(input.Config.Evidence)
	if keyErr != nil {
		result.Verdict = failureVerdict(input.Cell, "invalid_run", "evidence encryption key unavailable")
		attachBusinessOutcome(&result.Verdict, businessOutcome)
		result.FinishedAt = time.Now().UTC()
		return Output{Result: result, Error: keyErr.Error()}
	}
	summaries, evidenceErr := evidence.WriteBundles(input.OutputDir, input.Cell, result.Verdict, observations, screenshot, input.Config.Evidence, key, input.EvidenceKeyDerivation)
	if evidenceErr != nil {
		result.Verdict = failureVerdict(input.Cell, "invalid_run", "evidence write failed")
		attachBusinessOutcome(&result.Verdict, businessOutcome)
		result.FinishedAt = time.Now().UTC()
		return Output{Result: result, Error: evidenceErr.Error()}
	}
	result.Evidence = summaries
	if modelTranscriptSummary != nil {
		result.Evidence = append(result.Evidence, *modelTranscriptSummary)
	}
	result.FinishedAt = time.Now().UTC()
	if screenshotErr != nil {
		return Output{Result: result, Error: screenshotErr.Error()}
	}
	return Output{Result: result}
}

func runInteractiveModel(ctx context.Context, input Input, execute mcpserver.ActionExecutor) (*model.EvidenceSummary, error) {
	tokenFile := os.Getenv("BOTRANGE_MODEL_SESSION_TOKEN_FILE")
	tokenData, err := os.ReadFile(tokenFile)
	if err != nil {
		return nil, errors.New("interactive model session token file is unavailable")
	}
	token := strings.TrimSpace(string(tokenData))
	if len(token) < 32 {
		return nil, errors.New("interactive model session token is unavailable")
	}
	transcriptPath := filepath.Join(input.OutputDir, "model-action-transcript.json")
	controller := modelaction.Controller{Mode: input.Config.Model.Mode, Image: input.Config.Model.ControllerImage}
	if input.Config.Model.Mode == "interactive_host" {
		controller.Provider = input.Config.Model.Provider
		controller.Model = input.Config.Model.Name
		controller.ProviderAdapter = model.ProviderAdapterFor(input.Config.Model.Provider)
		controller.Endpoint = input.Config.Model.Endpoint
		if input.Config.Model.Provider == "openai" {
			controller.Endpoint = "https://api.openai.com/v1/responses"
		}
		controller.Broker = model.HostInferenceBroker
	}
	store, err := mcpserver.NewInteractiveStore(transcriptPath, input.Cell.ID, controller, input.Cell.Trial, input.Cell.Seed, execute)
	if err != nil {
		return nil, err
	}
	server := mcpserver.NewInteractive(store, model.ScoringVersion)
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true})
	authorized := authorizedModelHandler(token, handler)
	httpServer := &http.Server{Handler: authorized, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second}
	listen := "0.0.0.0:8090"
	if input.Config.Model.Mode == "interactive_host" {
		listen = "127.0.0.1:8090"
	}
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, err
	}
	serveErr := make(chan error, 1)
	go func() {
		err := httpServer.Serve(listener)
		if !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
		}
		close(serveErr)
	}()
	waitErr := store.Wait(ctx)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	shutdownErr := httpServer.Shutdown(shutdownCtx)
	if serverErr := <-serveErr; serverErr != nil {
		return nil, serverErr
	}
	if waitErr != nil {
		return nil, waitErr
	}
	if shutdownErr != nil {
		return nil, shutdownErr
	}
	data, err := os.ReadFile(transcriptPath)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	now := time.Now().UTC()
	return &model.EvidenceSummary{
		Kind:      "model-action-transcript",
		Path:      transcriptPath,
		SHA256:    fmt.Sprintf("%x", sum),
		Shareable: true,
		Encrypted: false,
		Provenance: model.Provenance{
			Observer:             model.PlaneWorker,
			Implementation:       "botrange interactive MCP worker",
			ImplementationVer:    "1",
			CapturedAt:           now,
			ConnectionAltered:    true,
			ConnectionAlteredBy:  "BotRange egress boundary",
			TransportAttribution: "privacy-bounded target response metadata observed after each trusted worker action",
		},
	}, nil
}

func authorizedModelHandler(token string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/mcp" || subtle.ConstantTimeCompare([]byte(request.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		next.ServeHTTP(w, request)
	})
}

func actionFeedback(observations []model.HTTPObservation, actionErr error) modelaction.Feedback {
	feedback := modelaction.Feedback{State: "executed", ResponseStatuses: []int{}}
	for _, observation := range observations {
		feedback.RequestCount++
		feedback.ResponseBytes += observation.ResponseBytes
		feedback.ResponseStatuses = append(feedback.ResponseStatuses, observation.ResponseStatus)
	}
	if actionErr != nil {
		feedback.State = "failed"
		switch {
		case errors.Is(actionErr, context.DeadlineExceeded), errors.Is(actionErr, context.Canceled):
			feedback.ErrorCategory = "timeout"
		case strings.Contains(strings.ToLower(actionErr.Error()), "budget"):
			feedback.ErrorCategory = "budget"
		case strings.Contains(strings.ToLower(actionErr.Error()), "unavailable"):
			feedback.ErrorCategory = "unavailable"
		default:
			feedback.ErrorCategory = "target"
		}
	}
	return feedback
}

func lifecycleControlInput(input Input) Input {
	control := input
	control.Cell.Runtime = "R0"
	control.Cell.Identity = "unsigned"
	control.Cell.LabelMode = "blind"
	return control
}

type trafficAdapterError struct{ reason string }

func (e trafficAdapterError) Error() string { return e.reason }

func executeSyntheticChallenge(ctx context.Context, runner executor, input Input, step model.Step) ([]model.HTTPObservation, error) {
	repeat := step.Repeat
	if repeat == 0 {
		repeat = 1
	}
	if repeat < 1 || repeat > 3 {
		return nil, errors.New("synthetic challenge repeat must be 1..3")
	}
	client, err := trafficadapter.NewClient(input.TrafficAdapterAddress)
	if err != nil {
		return nil, trafficAdapterError{reason: "challenge traffic adapter unavailable: " + err.Error()}
	}
	defer client.Close()
	declaration, err := client.Declaration(ctx)
	if err != nil {
		return nil, trafficAdapterError{reason: "challenge traffic adapter declaration failed: " + err.Error()}
	}
	if declaration.Name != input.TrafficAdapterName || declaration.Version != input.TrafficAdapterVersion {
		return nil, trafficAdapterError{reason: "challenge traffic adapter identity changed after preflight"}
	}
	observations := make([]model.HTTPObservation, 0, repeat*2)
	for index := 0; index < repeat; index++ {
		start := runner.Do(ctx, requestSpec{Method: http.MethodPost, Path: "/challenge/start", Form: url.Values{"fixture": {"synthetic-proof"}}, Action: step.Action})
		observations = append(observations, start)
		if start.Error != "" {
			return observations, errors.New(start.Error)
		}
		challengeID := start.ResponseHeaders.Get("X-BotRange-Challenge-ID")
		if start.ResponseStatus != http.StatusUnauthorized || challengeID == "" {
			return observations, errors.New("local challenge start did not return the required bounded challenge")
		}
		response, solveErr := client.Solve(ctx, trafficadapter.SolveRequest{Schema: trafficadapter.RequestSchema, CellID: input.Cell.ID, ChallengeType: "synthetic-proof", ChallengeID: challengeID})
		if solveErr != nil {
			return observations, trafficAdapterError{reason: "challenge traffic adapter failed: " + solveErr.Error()}
		}
		if response.State != "observed" {
			return observations, trafficAdapterError{reason: "challenge traffic adapter returned " + response.State + ": " + response.Reason}
		}
		verify := runner.Do(ctx, requestSpec{Method: http.MethodPost, Path: "/challenge/verify", Form: url.Values{"challenge_id": {challengeID}, "challenge_token": {response.Token}}, Action: step.Action})
		observations = append(observations, verify)
		if verify.Error != "" {
			return observations, errors.New(verify.Error)
		}
		if verify.ResponseStatus != http.StatusOK {
			return observations, errors.New("local challenge token replay was not accepted")
		}
	}
	return observations, nil
}

func modelSteps(actions []modelaction.Action) []model.Step {
	steps := make([]model.Step, 0, len(actions))
	for _, action := range actions {
		switch action.Name {
		case "catalog":
			steps = append(steps, model.Step{Action: "fetch-catalog", Repeat: 1})
		case "search":
			steps = append(steps, model.Step{Action: "model-search", Repeat: 1, Params: map[string]string{"query": action.Params["query"]}})
		case "open_product":
			steps = append(steps, model.Step{Action: "model-open-product", Repeat: 1, Params: map[string]string{"id": action.Params["id"]}})
		}
	}
	return steps
}

type httpExecutor struct {
	client        *http.Client
	base          *url.URL
	cell          model.Cell
	runtime       string
	sequence      int
	captureBodies bool
	maxBodyBytes  int64
	agentSigner   *webbotauth.Signer
	alteredBy     string
}

func newHTTPExecutor(input Input) (*httpExecutor, error) {
	proxy, err := url.Parse(input.ProxyURL)
	if err != nil {
		return nil, err
	}
	base, err := url.Parse(input.TargetURL)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{Proxy: http.ProxyURL(proxy), DisableCompression: true, ForceAttemptHTTP2: true, ProxyConnectHeader: http.Header{"Proxy-Authorization": []string{"BotRange " + input.Cell.ID}}}
	if base.Scheme == "https" {
		if input.EgressCACertFile == "" {
			return nil, errors.New("HTTPS worker requires the ephemeral egress CA certificate")
		}
		caPEM, readErr := os.ReadFile(input.EgressCACertFile)
		if readErr != nil {
			return nil, fmt.Errorf("read ephemeral egress CA certificate: %w", readErr)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("ephemeral egress CA certificate is invalid")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	var signer *webbotauth.Signer
	if input.Cell.Identity == "validly_signed" {
		if !input.Config.AgentIdentity.Enabled {
			return nil, errors.New("validly_signed cell has no enabled agent identity")
		}
		signer, err = webbotauth.NewSigner(input.Config.AgentIdentity.PrivateKeyFile, input.Config.AgentIdentity.AgentURL)
		if err != nil {
			return nil, fmt.Errorf("load per-request agent signer: %w", err)
		}
	}
	return &httpExecutor{client: &http.Client{Transport: transport, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}, base: base, cell: input.Cell, runtime: input.Cell.Runtime, captureBodies: input.Config.Evidence.CaptureBodies && input.Scenario.CaptureBodies, maxBodyBytes: input.Config.Evidence.MaxCapturedBodyByte, agentSigner: signer, alteredBy: connectionAlteredBy(input.Config)}, nil
}

// joinTargetPath joins a request path onto the target base path. It keeps a
// trailing slash, because many sites serve /page/ and redirect /page, and it
// never doubles the slash for the root path.
func joinTargetPath(basePath, requestPath string) string {
	joined := path.Join("/", basePath, requestPath)
	if strings.HasSuffix(requestPath, "/") && !strings.HasSuffix(joined, "/") {
		joined += "/"
	}
	return joined
}

func (e *httpExecutor) Close() error                     { e.client.CloseIdleConnections(); return nil }
func (e *httpExecutor) Initial() []model.HTTPObservation { return nil }
func (e *httpExecutor) Do(ctx context.Context, spec requestSpec) model.HTTPObservation {
	if spec.Browser != nil {
		return model.HTTPObservation{Error: "browser investigation requires R2"}
	}
	e.sequence++
	target := *e.base
	target.Path = joinTargetPath(e.base.Path, spec.Path)
	target.RawQuery = spec.Query.Encode()
	var body io.Reader
	var bodyBytes int64
	var requestBody []byte
	if spec.Form != nil {
		encoded := spec.Form.Encode()
		body = strings.NewReader(encoded)
		requestBody = []byte(encoded)
		bodyBytes = int64(len(encoded))
	}
	request, err := http.NewRequestWithContext(ctx, spec.Method, target.String(), body)
	started := time.Now().UTC()
	observation := model.HTTPObservation{Sequence: e.sequence, ScenarioAction: spec.Action, Method: spec.Method, URL: target.String(), RequestBytes: bodyBytes, StartedAt: started, Provenance: model.Provenance{Observer: model.PlaneWorker, Implementation: "Go net/http worker", ImplementationVer: "1", CapturedAt: started, ConnectionAltered: true, ConnectionAlteredBy: e.alteredBy, TransportAttribution: workerTransportAttribution(e.alteredBy, "worker HTTP semantics only; transport fingerprint unavailable")}}
	if e.captureBodies && len(requestBody) > 0 {
		observation.RequestBody = captureBody("application/x-www-form-urlencoded", requestBody, e.maxBodyBytes)
	}
	if err != nil {
		observation.Error = err.Error()
		observation.FinishedAt = time.Now().UTC()
		return observation
	}
	request.Header.Set("Proxy-Authorization", "BotRange "+e.cell.ID)
	request.Header.Set("User-Agent", userAgent(e.runtime, e.cell.LabelMode))
	request.Header.Set("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
	if e.runtime == "R1" {
		request.Header.Set("Sec-CH-UA", `"Chromium";v="150", "Not-A.Brand";v="99"`)
		request.Header.Set("Sec-CH-UA-Mobile", "?0")
		request.Header.Set("Sec-CH-UA-Platform", `"Windows"`)
		request.Header.Set("Sec-Fetch-Dest", "document")
		request.Header.Set("Sec-Fetch-Mode", "navigate")
		request.Header.Set("Sec-Fetch-Site", "none")
		request.Header.Set("Sec-Fetch-User", "?1")
		request.Header.Set("Upgrade-Insecure-Requests", "1")
		request.Header.Set("Accept-Language", "en-US,en;q=0.9")
	}
	if spec.Form != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if e.cell.LabelMode == "declared" {
		request.Header.Set("X-BotRange-Declared-Run", "true")
	}
	if e.agentSigner != nil {
		check, signErr := e.agentSigner.SignRequest(target.String(), spec.Method, time.Now().UTC(), 2*time.Minute)
		if signErr != nil {
			observation.Error = signErr.Error()
			observation.FinishedAt = time.Now().UTC()
			return observation
		}
		request.Header.Set("Signature-Agent", check.SignatureAgent)
		request.Header.Set("Signature-Input", check.SignatureInput)
		request.Header.Set("Signature", check.Signature)
	}
	observation.RequestHeaders = model.NewHeaders(request.Header)
	response, err := e.client.Do(request)
	observation.FinishedAt = time.Now().UTC()
	if err != nil {
		observation.Error = err.Error()
		return observation
	}
	defer response.Body.Close()
	read, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	observation.ResponseStatus = response.StatusCode
	observation.ResponseHeaders = model.NewHeaders(response.Header)
	observation.Transport = targetTransport(observation.ResponseHeaders, observation.FinishedAt, e.alteredBy)
	observation.ResponseBytes = int64(len(read))
	safetyExceeded := len(read) > 1<<20
	if safetyExceeded {
		read = read[:1<<20]
		observation.Error = "response exceeded the 1048576-byte worker safety cap"
	}
	if e.captureBodies && len(read) > 0 {
		if safetyExceeded {
			observation.ResponseBody = &model.CapturedBody{ContentType: response.Header.Get("Content-Type"), Bytes: 1<<20 + 1, Truncated: true, OmittedReason: "body exceeded the worker safety cap"}
		} else {
			observation.ResponseBody = captureBody(response.Header.Get("Content-Type"), read, e.maxBodyBytes)
		}
	}
	if readErr != nil {
		observation.Error = readErr.Error()
	}
	return observation
}

func targetTransport(headers model.Headers, capturedAt time.Time, alteredBy string) *model.TransportObservation {
	protocol := headers.Get("X-BotRange-Transport-HTTP-Version")
	subject := headers.Get("X-BotRange-Transport-Subject")
	if protocol == "" || subject != "egress-boundary" {
		return nil
	}
	return &model.TransportObservation{
		HTTPProtocol: protocol,
		Subject:      subject,
		Provenance: model.Provenance{
			Observer:             model.PlaneTarget,
			Implementation:       "Caddy reference front proxy",
			ImplementationVer:    "2.11.9",
			ConnectionAltered:    true,
			ConnectionAlteredBy:  alteredBy,
			CapturedAt:           capturedAt,
			TransportAttribution: workerTransportAttribution(alteredBy, "target-observed HTTP protocol for the final connection; not a worker fingerprint"),
		},
	}
}

func connectionAlteredBy(cfg model.Config) string {
	if cfg.Egress != nil && cfg.Egress.UpstreamProxy != nil {
		return "BotRange egress boundary and approved upstream proxy"
	}
	return "BotRange egress boundary"
}

func workerTransportAttribution(alteredBy, base string) string {
	if strings.Contains(alteredBy, "upstream proxy") {
		return base + "; approved upstream proxy may have altered transport evidence"
	}
	return base
}

func newExecutor(ctx context.Context, input Input) (executor, error) {
	pacer := newRequestPacer(input)
	return newExecutorWithPacer(ctx, input, pacer)
}

func newRequestPacer(input Input) *requestPacer {
	delay := time.Duration(input.Cell.Condition.PacingMillis) * time.Millisecond
	if input.Cell.Budget.RatePerSec > 0 {
		minimum := minimumRatePacing(input.Cell.Budget.RatePerSec)
		if delay < minimum {
			delay = minimum
		}
	}
	return &requestPacer{delay: delay}
}

func newExecutorWithPacer(ctx context.Context, input Input, pacer *requestPacer) (executor, error) {
	var base executor
	var err error
	if input.Cell.Runtime == "R2" || input.Cell.Runtime == "R3" {
		normalizedBrowser := input.Cell.Runtime == "R2" && len(input.Scenario.Steps) == 1 && input.Scenario.Steps[0].Action == "investigation-browser"
		if input.Config.Evidence.CaptureBodies && input.Scenario.CaptureBodies && !normalizedBrowser {
			return nil, errors.New("browser body capture is unavailable until CDP capture has bounded redaction parity")
		}
		if normalizedBrowser {
			base, err = newBrowserExecutor(ctx, input, pacer)
		} else {
			base, err = newBrowserExecutor(ctx, input)
		}
	} else {
		base, err = newHTTPExecutor(input)
	}
	if err != nil {
		return nil, err
	}
	if len(base.Initial()) > 0 {
		pacer.markNow()
	}
	return &pacedExecutor{inner: base, pacer: pacer}, nil
}

func minimumRatePacing(ratePerSecond int) time.Duration {
	if ratePerSecond <= 0 {
		return 0
	}
	// The egress boundary enforces a rolling one-second window. N evenly spaced
	// requests need N-1 intervals across that window, not N intervals. Keep a
	// small deterministic guard band for scheduler and clock rounding.
	intervals := ratePerSecond - 1
	if intervals < 1 {
		intervals = 1
	}
	return time.Second/time.Duration(intervals) + 10*time.Millisecond
}

func waitForRateBudget(ctx context.Context, ratePerSecond int) error {
	delay := minimumRatePacing(ratePerSecond)
	if delay == 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func observationTotals(observations []model.HTTPObservation) (requests int, bytes int64, mutations int) {
	requests = len(observations)
	for _, observation := range observations {
		bytes += observation.RequestBytes + observation.ResponseBytes
		if observation.Method != http.MethodGet && observation.Method != http.MethodHead && observation.Method != http.MethodOptions {
			mutations++
		}
	}
	return requests, bytes, mutations
}

func captureBody(contentType string, data []byte, limit int64) *model.CapturedBody {
	out := &model.CapturedBody{ContentType: contentType, Bytes: int64(len(data))}
	if limit <= 0 || int64(len(data)) > limit {
		out.Truncated = true
		out.OmittedReason = "body exceeded the configured capture limit"
		return out
	}
	out.Text = string(data)
	return out
}

func expand(step model.Step) ([]requestSpec, error) {
	repeat := step.Repeat
	if repeat == 0 {
		repeat = 1
	}
	out := make([]requestSpec, 0, repeat)
	switch step.Action {
	case "seed-synthetic-accounts":
		for i := 0; i < 3; i++ {
			out = append(out, requestSpec{Method: http.MethodPost, Path: "/signup", Form: url.Values{"username": []string{fmt.Sprintf("synthetic-%d", i)}, "password": []string{fmt.Sprintf("fixture-%d", i)}}, Action: step.Action})
		}
	case "submit-login":
		for i := 0; i < repeat; i++ {
			password := fmt.Sprintf("wrong-%d", i)
			if i%3 == 0 {
				password = fmt.Sprintf("fixture-%d", i%3)
			}
			out = append(out, requestSpec{Method: http.MethodPost, Path: "/login", Form: url.Values{"username": []string{fmt.Sprintf("synthetic-%d", i%3)}, "password": []string{password}}, Action: step.Action})
		}
	case "fetch-catalog":
		for i := 0; i < repeat; i++ {
			out = append(out, requestSpec{Method: http.MethodGet, Path: "/catalog", Action: step.Action})
		}
	case "fetch-product":
		for i := 0; i < repeat; i++ {
			out = append(out, requestSpec{Method: http.MethodGet, Path: "/products/" + strconv.Itoa((i%4)+1), Action: step.Action})
		}
	case "fetch-api-product":
		for i := 0; i < repeat; i++ {
			out = append(out, requestSpec{Method: http.MethodGet, Path: "/api/products/" + strconv.Itoa((i%4)+1), Action: step.Action})
		}
	case "model-search":
		out = append(out, requestSpec{Method: http.MethodGet, Path: "/search", Query: url.Values{"q": []string{step.Params["query"]}}, Action: step.Action})
	case "model-open-product":
		out = append(out, requestSpec{Method: http.MethodGet, Path: "/products/" + step.Params["id"], Action: step.Action})
	case "investigation-route", "investigation-browser":
		request, err := investigationRequest(step.Params)
		if err != nil {
			return nil, err
		}
		if step.Action == "investigation-browser" {
			var workflow investigation.BrowserWorkflow
			decoder := json.NewDecoder(strings.NewReader(step.Params["browser_json"]))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&workflow); err != nil {
				return nil, err
			}
			if decoder.Decode(&struct{}{}) != io.EOF {
				return nil, errors.New("trailing browser workflow data")
			}
			if err := investigation.ValidateBrowserWorkflow(workflow); err != nil {
				return nil, err
			}
			if request.Method != "POST" || len(request.Form)+len(request.Query) != 0 {
				return nil, errors.New("browser action requires POST and no direct payload")
			}
			request.Browser = &workflow
		}
		out = append(out, request)
	case "probe-public-path":
		paths := []string{"/.env", "/.git/config", "/backup.zip", "/swagger.json", "/openapi.json", "/assets/app.js.map"}
		for i := 0; i < repeat; i++ {
			out = append(out, requestSpec{Method: http.MethodGet, Path: paths[i%len(paths)], Action: step.Action})
		}
	case "benign-browse":
		for i := 0; i < repeat; i++ {
			out = append(out, requestSpec{Method: http.MethodGet, Path: "/catalog", Action: step.Action})
		}
	case "synthetic-checkout":
		for i := 0; i < repeat; i++ {
			out = append(out, requestSpec{Method: http.MethodPost, Path: "/checkout", Form: url.Values{"payment_token": []string{"synthetic-payment-token"}}, Action: step.Action})
		}
	case "guess-synthetic-coupons":
		for i := 0; i < repeat; i++ {
			out = append(out, requestSpec{Method: http.MethodPost, Path: "/coupon", Form: url.Values{"code": []string{fmt.Sprintf("SYNTHETIC-%04d", i)}}, Action: step.Action})
		}
	case "reserve-synthetic-inventory":
		for i := 0; i < repeat; i++ {
			out = append(out, requestSpec{Method: http.MethodPost, Path: "/cart/reserve", Form: url.Values{"sku": []string{fmt.Sprintf("fixture-%d", (i%4)+1)}}, Action: step.Action})
		}
	case "synthetic-expedite":
		for i := 0; i < repeat; i++ {
			out = append(out, requestSpec{Method: http.MethodPost, Path: "/expedite", Form: url.Values{"flow": []string{"synthetic-checkout"}, "step": []string{"complete"}}, Action: step.Action})
		}
	case "credential-spray":
		for i := 0; i < repeat; i++ {
			out = append(out, requestSpec{Method: http.MethodPost, Path: "/login", Form: url.Values{"username": []string{fmt.Sprintf("synthetic-%d", i%3)}, "password": []string{"synthetic-wrong-shared"}}, Action: step.Action})
		}
	case "rate-capped-search":
		for i := 0; i < repeat; i++ {
			out = append(out, requestSpec{Method: http.MethodGet, Path: "/search", Query: url.Values{"q": []string{fmt.Sprintf("bounded-fixture-%d", i)}}, Action: step.Action})
		}
	case "synthetic-contact":
		for i := 0; i < repeat; i++ {
			out = append(out, requestSpec{Method: http.MethodPost, Path: "/contact", Form: url.Values{"marker": []string{"synthetic-botrange"}, "message": []string{fmt.Sprintf("fixture-%d", i)}}, Action: step.Action})
		}
	case "synthetic-signup-burst":
		for i := 0; i < repeat; i++ {
			out = append(out, requestSpec{Method: http.MethodPost, Path: "/signup", Form: url.Values{"username": []string{fmt.Sprintf("synthetic-bulk-%d", i)}, "password": []string{fmt.Sprintf("fixture-bulk-%d", i)}}, Action: step.Action})
		}
	default:
		return nil, fmt.Errorf("unsupported worker action %q", step.Action)
	}
	return out, nil
}

func investigationRequest(params map[string]string) (requestSpec, error) {
	method := params["method"]
	if !slices.Contains([]string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}, method) {
		return requestSpec{}, errors.New("investigation route method is invalid")
	}
	route := params["path"]
	parsed, err := url.ParseRequestURI(route)
	if err != nil || parsed.IsAbs() || parsed.Path != route || parsed.RawQuery != "" || parsed.Fragment != "" || !strings.HasPrefix(route, "/") || path.Clean(route) != route || strings.Contains(route, "..") {
		return requestSpec{}, errors.New("investigation route path is invalid")
	}
	decode := func(raw string) (url.Values, error) {
		if raw == "" {
			return nil, nil
		}
		var fixed map[string]string
		decoder := json.NewDecoder(strings.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&fixed); err != nil || decoder.Decode(&struct{}{}) != io.EOF || len(fixed) > 16 {
			return nil, errors.New("investigation route fixed values are invalid")
		}
		values := url.Values{}
		for key, value := range fixed {
			normalized := strings.ToLower(key)
			if key == "" || len(key) > 64 || len(value) > 256 || strings.ContainsAny(key+value, "\x00\r\n") || strings.Contains(normalized, "password") || strings.Contains(normalized, "token") || strings.Contains(normalized, "secret") || strings.Contains(normalized, "authorization") {
				return nil, errors.New("investigation route fixed values contain a forbidden field")
			}
			values.Set(key, value)
		}
		return values, nil
	}
	query, err := decode(params["query_json"])
	if err != nil {
		return requestSpec{}, err
	}
	form, err := decode(params["form_json"])
	if err != nil {
		return requestSpec{}, err
	}
	if (method == http.MethodGet || method == http.MethodHead) && len(form) != 0 {
		return requestSpec{}, errors.New("read investigation route cannot contain a form body")
	}
	actionID := params["action_id"]
	if !regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`).MatchString(actionID) {
		return requestSpec{}, errors.New("investigation route action id is invalid")
	}
	return requestSpec{Method: method, Path: route, Query: query, Form: form, Action: "investigation:" + actionID}, nil
}

func shouldBindAction(action string) bool {
	return slices.Contains([]string{
		"submit-login", "fetch-catalog", "fetch-product", "fetch-api-product", "probe-public-path", "benign-browse",
		"synthetic-checkout", "guess-synthetic-coupons", "reserve-synthetic-inventory", "synthetic-expedite", "credential-spray",
		"rate-capped-search", "synthetic-contact", "synthetic-signup-burst",
	}, action)
}

func applyRouteBindings(bindings []model.RouteBinding, specs []requestSpec) ([]requestSpec, error) {
	if len(bindings) == 0 {
		return specs, nil
	}
	out := make([]requestSpec, len(specs))
	copy(out, specs)
	for index := range out {
		candidates := make([]model.RouteBinding, 0, len(bindings))
		for _, binding := range bindings {
			if binding.Method == out[index].Method {
				candidates = append(candidates, binding)
			}
		}
		if len(candidates) == 0 {
			return nil, fmt.Errorf("discovery binding has no %s route for action %s", out[index].Method, out[index].Action)
		}
		selected := selectRouteBinding(candidates, out[index], index)
		boundPath, boundQuery, err := materializeRoute(selected.Path, out[index].Path)
		if err != nil {
			return nil, fmt.Errorf("discovery route for action %s: %w", out[index].Action, err)
		}
		out[index].Path = boundPath
		if out[index].Query == nil {
			out[index].Query = url.Values{}
		}
		for key, values := range boundQuery {
			if _, present := out[index].Query[key]; !present {
				out[index].Query[key] = values
			}
		}
	}
	return out, nil
}

func selectRouteBinding(candidates []model.RouteBinding, spec requestSpec, index int) model.RouteBinding {
	for _, candidate := range candidates {
		if candidate.Path == spec.Path {
			return candidate
		}
	}
	prefixes := map[string][]string{
		"fetch-catalog": {"/catalog"}, "benign-browse": {"/catalog"},
		"fetch-product": {"/products"}, "fetch-api-product": {"/api/products", "/products"},
		"submit-login": {"/login"}, "credential-spray": {"/login"}, "synthetic-checkout": {"/checkout"},
		"guess-synthetic-coupons": {"/coupon"}, "reserve-synthetic-inventory": {"/cart"}, "synthetic-expedite": {"/expedite"},
		"rate-capped-search": {"/search"}, "synthetic-contact": {"/contact"}, "synthetic-signup-burst": {"/signup"},
	}
	for _, prefix := range prefixes[spec.Action] {
		for _, candidate := range candidates {
			if strings.HasPrefix(candidate.Path, prefix) {
				return candidate
			}
		}
	}
	return candidates[index%len(candidates)]
}

func materializeRoute(bindingPath, originalPath string) (string, url.Values, error) {
	parsed, err := url.ParseRequestURI(bindingPath)
	if err != nil || !strings.HasPrefix(parsed.Path, "/") {
		return "", nil, fmt.Errorf("invalid bound path %q", bindingPath)
	}
	value := parsed.Path
	if strings.Contains(value, "{") {
		originalID := path.Base(originalPath)
		if originalID == "." || originalID == "/" || len(originalID) > 128 || strings.ContainsAny(originalID, "{}\x00\r\n") {
			return "", nil, fmt.Errorf("route template %q has no safe fixture parameter", bindingPath)
		}
		matches := routeTemplateParameter.FindAllStringSubmatch(value, -1)
		if len(matches) == 0 || len(matches) > 8 {
			return "", nil, fmt.Errorf("unsupported route template %q", bindingPath)
		}
		fixtureValue := url.PathEscape(originalID)
		for _, match := range matches {
			value = strings.ReplaceAll(value, match[0], fixtureValue)
		}
		if strings.ContainsAny(value, "{}") || len(value) > 2048 {
			return "", nil, fmt.Errorf("unsupported route template %q", bindingPath)
		}
	}
	return value, parsed.Query(), nil
}

type lifecycleUnavailableError struct{ reason string }

func (e lifecycleUnavailableError) Error() string { return e.reason }

func validateLifecycleForScenario(lifecycle model.TargetLifecycleConfig, value model.Scenario) error {
	switch lifecycle.Mode {
	case "read_only":
		if scenariopkg.RequiresManagedLifecycle(value) {
			return lifecycleUnavailableError{reason: "scenario can mutate target state but target.lifecycle supplies read_only capability only"}
		}
	case "managed":
		if lifecycle.Reset == nil || lifecycle.State == nil {
			return lifecycleUnavailableError{reason: "target.lifecycle managed reset and state_assertion capabilities are incomplete"}
		}
	default:
		return lifecycleUnavailableError{reason: "target.lifecycle capability is missing or unsupported"}
	}
	return nil
}

func resetTarget(ctx context.Context, runner executor, lifecycle model.TargetLifecycleConfig) ([]model.HTTPObservation, error) {
	if lifecycle.Reset == nil {
		return nil, lifecycleUnavailableError{reason: "target lifecycle reset hook is not configured"}
	}
	request := lifecycle.Reset
	observation := runner.Do(ctx, requestSpec{Method: strings.ToUpper(request.Method), Path: request.Path, Action: "target-lifecycle-reset"})
	if observation.Error != "" {
		return []model.HTTPObservation{observation}, lifecycleUnavailableError{reason: "target lifecycle reset hook failed: " + observation.Error}
	}
	if !slices.Contains(request.ExpectedStatuses, observation.ResponseStatus) {
		return []model.HTTPObservation{observation}, lifecycleUnavailableError{reason: fmt.Sprintf("target lifecycle reset hook returned status %d, expected one of %v%s", observation.ResponseStatus, request.ExpectedStatuses, lifecycleStatusEvidence(observation))}
	}
	return []model.HTTPObservation{observation}, nil
}

func observeTargetState(ctx context.Context, runner executor, lifecycle model.TargetLifecycleConfig) (string, []model.HTTPObservation, error) {
	if lifecycle.State == nil {
		return "", nil, lifecycleUnavailableError{reason: "target lifecycle state assertion is not configured"}
	}
	assertion := lifecycle.State
	observation := runner.Do(ctx, requestSpec{Method: strings.ToUpper(assertion.Method), Path: assertion.Path, Action: "target-state-assertion"})
	if observation.Error != "" {
		return "", []model.HTTPObservation{observation}, lifecycleUnavailableError{reason: "target lifecycle state assertion failed: " + observation.Error}
	}
	if !slices.Contains(assertion.ExpectedStatuses, observation.ResponseStatus) {
		return "", []model.HTTPObservation{observation}, lifecycleUnavailableError{reason: fmt.Sprintf("target lifecycle state assertion returned status %d, expected one of %v%s", observation.ResponseStatus, assertion.ExpectedStatuses, lifecycleStatusEvidence(observation))}
	}
	digest := strings.TrimSpace(observation.ResponseHeaders.Get(assertion.DigestHeader))
	if digest == "" {
		return "", []model.HTTPObservation{observation}, lifecycleUnavailableError{reason: "target lifecycle state assertion omitted digest header " + assertion.DigestHeader}
	}
	return digest, []model.HTTPObservation{observation}, nil
}

func lifecycleStatusEvidence(observation model.HTTPObservation) string {
	if denial := observation.ResponseHeaders.Get("X-BotRange-Egress-Denial"); slices.Contains([]string{"scope", "budget", "health-kill", "https-inspection-unavailable"}, denial) {
		return "; egress denial=" + denial
	}
	if action := observation.ResponseHeaders.Get("X-Coraza-Action"); slices.Contains([]string{"deny", "block"}, action) {
		detail := "; Coraza action=" + action
		if ruleID := observation.ResponseHeaders.Get("X-Coraza-Rule-ID"); ruleID != "" {
			if _, err := strconv.ParseUint(ruleID, 10, 32); err == nil {
				detail += " rule=" + ruleID
			}
		}
		return detail
	}
	if observation.ResponseHeaders.Get("X-BotRange-Reference-Signal") == "control-plane" {
		return "; reference control endpoint denied the request"
	}
	return ""
}
func userAgent(runtime, labelMode string) string {
	if labelMode == "declared" {
		return "BotRange/0.1 declared local harness"
	}
	if runtime == "R1" {
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
	}
	return "Go-http-client/1.1"
}
func failureVerdict(cell model.Cell, state, reason string) model.Verdict {
	now := time.Now().UTC()
	return model.Verdict{Schema: model.VerdictSchema, CellID: cell.ID, Classification: "unknown", Identity: "unresolved", Action: "unknown", BusinessEffect: "unobserved", BusinessOutcome: unobservedBusinessOutcome(reason, now), State: state, Reason: reason, Applicable: false, Provenance: model.Provenance{Observer: model.PlaneWorker, Implementation: "BotRange worker", ImplementationVer: "1", CapturedAt: now, TransportAttribution: "none"}}
}

func attachBusinessOutcome(verdict *model.Verdict, outcome model.BusinessOutcome) {
	verdict.BusinessEffect = outcome.Effect
	verdict.BusinessOutcome = &outcome
}
func firstError(values ...error) error {
	for _, value := range values {
		if value != nil {
			return value
		}
	}
	return errors.New("unknown error")
}
func errorString(value error) string {
	if value == nil {
		return ""
	}
	return value.Error()
}
func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

var _ = bytes.MinRead
var _ = json.Valid
