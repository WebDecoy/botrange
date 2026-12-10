package worker

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webdecoy/botrange/internal/adapter"
	"github.com/webdecoy/botrange/internal/evidence"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/modelaction"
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
	Method string
	Path   string
	Form   url.Values
	Query  url.Values
	Action string
}

var routeTemplateParameter = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_.-]{0,63})\}`)

type pacedExecutor struct {
	inner executor
	delay time.Duration
	mu    sync.Mutex
	last  time.Time
}

func (p *pacedExecutor) Do(ctx context.Context, spec requestSpec) model.HTTPObservation {
	p.mu.Lock()
	wait := p.delay - time.Since(p.last)
	if !p.last.IsZero() && wait > 0 {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			p.mu.Unlock()
			return model.HTTPObservation{Method: spec.Method, Error: ctx.Err().Error(), StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC()}
		case <-timer.C:
		}
	}
	p.last = time.Now()
	p.mu.Unlock()
	return p.inner.Do(ctx, spec)
}
func (p *pacedExecutor) Close() error                     { return p.inner.Close() }
func (p *pacedExecutor) Initial() []model.HTTPObservation { return p.inner.Initial() }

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
	runner, err := newExecutor(ctx, input)
	if err != nil {
		result.Verdict = failureVerdict(input.Cell, "unavailable", "runner unavailable: "+err.Error())
		result.FinishedAt = time.Now().UTC()
		return Output{Result: result, Error: err.Error()}
	}
	defer runner.Close()
	observations := runner.Initial()
	_, stateInitial := stateObservation(ctx, runner, len(observations)+1)
	observations = append(observations, stateInitial...)
	sequence := len(observations) + 1
	appendSteps := func(steps []model.Step) error {
		for _, step := range steps {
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
	for _, step := range input.Scenario.Setup {
		if setupErr = appendSteps([]model.Step{step}); setupErr != nil {
			break
		}
		if step.Action == "reset-reference" {
			var stateBaseline []model.HTTPObservation
			baseline, stateBaseline = stateObservation(ctx, runner, sequence)
			observations = append(observations, stateBaseline...)
			sequence += len(stateBaseline)
			if baseline == "" {
				setupErr = errors.New("post-reset target state unavailable")
				break
			}
		}
	}
	if setupErr == nil && baseline == "" {
		var stateBaseline []model.HTTPObservation
		baseline, stateBaseline = stateObservation(ctx, runner, sequence)
		observations = append(observations, stateBaseline...)
		sequence += len(stateBaseline)
	}
	var runErr error
	if setupErr == nil && baseline != "" {
		if input.Cell.Controller == "model" {
			runErr = appendSteps(modelSteps(input.ModelActions))
		} else {
			runErr = appendSteps(input.Scenario.Steps)
		}
	} else if setupErr == nil {
		runErr = errors.New("post-setup target state unavailable")
	}
	cleanupErr := appendSteps(input.Scenario.Cleanup)
	after, stateObservations := stateObservation(ctx, runner, sequence)
	observations = append(observations, stateObservations...)
	result.Requests = len(observations)
	for _, observation := range observations {
		result.Bytes += observation.RequestBytes + observation.ResponseBytes
		if observation.Method != "GET" && observation.Method != "HEAD" && observation.Method != "OPTIONS" {
			result.Mutations++
		}
	}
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
	}
	if setupErr != nil || runErr != nil {
		failure := firstError(setupErr, runErr)
		var adapterFailure trafficAdapterError
		if errors.As(failure, &adapterFailure) {
			result.Verdict = failureVerdict(input.Cell, "adapter_error", adapterFailure.Error())
		} else {
			result.Verdict = failureVerdict(input.Cell, "target_error", failure.Error())
		}
	}
	if cleanupErr != nil || baseline == "" || after == "" || baseline != after {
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
	if browser, ok := runner.(screenshotter); ok {
		screenshot, screenshotErr = browser.CaptureScreenshot(input.Config.Evidence.RedactSelectors)
		if screenshotErr != nil {
			result.Verdict = failureVerdict(input.Cell, "invalid_run", "browser screenshot capture failed")
		}
	}
	businessOutcome := evaluateBusinessOutcome(input.Scenario, observations)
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
	result.FinishedAt = time.Now().UTC()
	if screenshotErr != nil {
		return Output{Result: result, Error: screenshotErr.Error()}
	}
	return Output{Result: result}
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
func (e *httpExecutor) Close() error                     { e.client.CloseIdleConnections(); return nil }
func (e *httpExecutor) Initial() []model.HTTPObservation { return nil }
func (e *httpExecutor) Do(ctx context.Context, spec requestSpec) model.HTTPObservation {
	e.sequence++
	target := *e.base
	target.Path = path.Join(e.base.Path, spec.Path)
	if strings.HasSuffix(spec.Path, "/") {
		target.Path += "/"
	}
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
		request.Header.Set("Sec-CH-UA", `"Chromium";v="124", "Not-A.Brand";v="99"`)
		request.Header.Set("Sec-Fetch-Mode", "navigate")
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
	var base executor
	var err error
	if input.Cell.Runtime == "R2" {
		if input.Config.Evidence.CaptureBodies && input.Scenario.CaptureBodies {
			return nil, errors.New("browser body capture is unavailable until CDP capture has bounded redaction parity")
		}
		base, err = newBrowserExecutor(ctx, input)
	} else {
		base, err = newHTTPExecutor(input)
	}
	if err != nil {
		return nil, err
	}
	delay := time.Duration(input.Cell.Condition.PacingMillis) * time.Millisecond
	if input.Cell.Budget.RatePerSec > 0 {
		minimum := minimumRatePacing(input.Cell.Budget.RatePerSec)
		if delay < minimum {
			delay = minimum
		}
	}
	last := time.Time{}
	if len(base.Initial()) > 0 {
		last = time.Now()
	}
	return &pacedExecutor{inner: base, delay: delay, last: last}, nil
}

func minimumRatePacing(ratePerSecond int) time.Duration {
	if ratePerSecond <= 0 {
		return 0
	}
	// A request exactly on a rolling-window boundary can arrive a few
	// microseconds early after scheduler and clock rounding. Keep a small,
	// deterministic guard band so an allowed rate does not trip its own cap.
	return time.Second/time.Duration(ratePerSecond) + 10*time.Millisecond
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
	case "reset-reference", "remove-synthetic-accounts":
		for i := 0; i < repeat; i++ {
			out = append(out, requestSpec{Method: http.MethodPost, Path: "/_botrange/reset", Action: step.Action})
		}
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

func stateObservation(ctx context.Context, runner executor, sequence int) (string, []model.HTTPObservation) {
	observation := runner.Do(ctx, requestSpec{Method: http.MethodGet, Path: "/_botrange/state", Action: "state-check"})
	observation.Sequence = sequence
	if observation.Error != "" || observation.ResponseStatus != http.StatusOK {
		return "", []model.HTTPObservation{observation}
	}
	return observation.ResponseHeaders.Get("X-BotRange-State-Digest"), []model.HTTPObservation{observation}
}
func userAgent(runtime, labelMode string) string {
	if labelMode == "declared" {
		return "BotRange/0.1 declared local harness"
	}
	if runtime == "R1" {
		return "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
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
