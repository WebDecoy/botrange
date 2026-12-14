package adapter

import (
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
	"strconv"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/model"
)

const (
	webDecoyContractVersion = "detections-api@a0d05922481769edfbdf82ba0bca0657cdc3224d+adapter.1"
	genericLogVersion       = "1"
	defaultPollInterval     = 250 * time.Millisecond
	defaultMaxPolls         = 3
	defaultMaxResponse      = int64(1 << 20)
	defaultClockSkew        = 2 * time.Second
)

type logPollConfig struct {
	endpoint         *url.URL
	tokenEnv         string
	proxyURL         *url.URL
	caFile           string
	pollInterval     time.Duration
	maxPolls         int
	maxResponseBytes int64
	clockSkew        time.Duration
	propertyID       string
}

type webDecoyLog struct {
	config   logPollConfig
	requests int
	bytes    int64
}
type genericLog struct {
	config   logPollConfig
	requests int
	bytes    int64
}

func newWebDecoyLog(options map[string]string) (*webDecoyLog, error) {
	config, err := parseLogPollConfig(options, true)
	if err != nil {
		return nil, err
	}
	return &webDecoyLog{config: config}, nil
}

func newGenericLog(options map[string]string) (*genericLog, error) {
	config, err := parseLogPollConfig(options, false)
	if err != nil {
		return nil, err
	}
	return &genericLog{config: config}, nil
}

func parseLogPollConfig(options map[string]string, requireToken bool) (logPollConfig, error) {
	endpoint, err := url.Parse(strings.TrimSpace(options["endpoint"]))
	if err != nil || endpoint.Hostname() == "" || (endpoint.Scheme != "http" && endpoint.Scheme != "https") || endpoint.User != nil || endpoint.Fragment != "" {
		return logPollConfig{}, errors.New("log adapter endpoint must be an absolute HTTP or HTTPS URL without user info or fragment")
	}
	if endpoint.RawQuery != "" {
		return logPollConfig{}, errors.New("log adapter endpoint query must be empty; bounded polling parameters are adapter-controlled")
	}
	config := logPollConfig{
		endpoint: endpoint, tokenEnv: strings.TrimSpace(options["token_env"]), caFile: strings.TrimSpace(options["ca_file"]),
		pollInterval: defaultPollInterval, maxPolls: defaultMaxPolls, maxResponseBytes: defaultMaxResponse, clockSkew: defaultClockSkew,
		propertyID: strings.TrimSpace(options["property_id"]),
	}
	if requireToken && config.tokenEnv == "" {
		return logPollConfig{}, errors.New("webdecoy-log requires options.token_env naming the bearer-token environment variable")
	}
	if raw := strings.TrimSpace(options["proxy_url"]); raw != "" {
		config.proxyURL, err = url.Parse(raw)
		if err != nil || config.proxyURL.Scheme != "http" || config.proxyURL.Hostname() == "" || config.proxyURL.User != nil || config.proxyURL.RawQuery != "" || config.proxyURL.Fragment != "" {
			return logPollConfig{}, errors.New("log adapter proxy_url must be an absolute unauthenticated HTTP URL")
		}
	}
	if config.pollInterval, err = boundedMilliseconds(options["poll_interval_ms"], defaultPollInterval, 25, 5000, "poll_interval_ms"); err != nil {
		return logPollConfig{}, err
	}
	if config.clockSkew, err = boundedMilliseconds(options["clock_skew_ms"], defaultClockSkew, 0, 30000, "clock_skew_ms"); err != nil {
		return logPollConfig{}, err
	}
	if config.maxPolls, err = boundedInt(options["max_polls"], defaultMaxPolls, 1, 20, "max_polls"); err != nil {
		return logPollConfig{}, err
	}
	maxResponse, err := boundedInt(options["max_response_bytes"], int(defaultMaxResponse), 1024, 4<<20, "max_response_bytes")
	if err != nil {
		return logPollConfig{}, err
	}
	config.maxResponseBytes = int64(maxResponse)
	allowed := map[string]bool{"endpoint": true, "token_env": true, "property_id": true, "poll_interval_ms": true, "max_polls": true, "max_response_bytes": true, "clock_skew_ms": true, "proxy_url": true, "ca_file": true}
	for key := range options {
		if !allowed[key] {
			return logPollConfig{}, fmt.Errorf("unsupported log adapter option %q", key)
		}
	}
	return config, nil
}

func boundedMilliseconds(raw string, fallback time.Duration, min, max int, name string) (time.Duration, error) {
	if strings.TrimSpace(raw) == "" {
		return fallback, nil
	}
	value, err := boundedInt(raw, int(fallback/time.Millisecond), min, max, name)
	return time.Duration(value) * time.Millisecond, err
}

func boundedInt(raw string, fallback, min, max int, name string) (int, error) {
	if strings.TrimSpace(raw) == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < min || value > max {
		return 0, fmt.Errorf("%s must be an integer from %d through %d", name, min, max)
	}
	return value, nil
}

func (w *webDecoyLog) Declaration() Declaration {
	return Declaration{Schema: "detector.v1", ID: "webdecoy-log", Version: webDecoyContractVersion, Capabilities: []string{"classification", "identity", "action", "raw-score", "asynchronous", "bounded-polling", "out-of-band-correlation"}, EvidencePlanes: []string{"detector"}, ApplicableRuntimes: []string{"R0", "R1", "R2", "R3"}, ClassificationVocabulary: []string{"human", "automation", "unknown"}, ActionVocabulary: []string{"monitor", "throttle", "block", "unknown"}, RawScoreSemantics: "WebDecoy unified_score on its documented 0 through 100 scale, falling back to bot_score; BotRange does not invent a universal threshold", VerdictWindowMillis: int64((time.Duration(w.config.maxPolls-1)*w.config.pollInterval + w.config.clockSkew) / time.Millisecond), PollIntervalMillis: w.config.pollInterval.Milliseconds(), MaxPolls: w.config.maxPolls, InstrumentationRequirements: []string{"authenticated WebDecoy detections read endpoint", "unique timestamp, requested-path, and user-agent correlation"}}
}

func (g *genericLog) Declaration() Declaration {
	return Declaration{Schema: "detector.v1", ID: "generic-log", Version: genericLogVersion, Capabilities: []string{"classification", "identity", "action", "raw-score", "asynchronous", "bounded-polling", "out-of-band-correlation"}, EvidencePlanes: []string{"detector"}, ApplicableRuntimes: []string{"R0", "R1", "R2", "R3"}, ClassificationVocabulary: []string{"human", "automation", "unknown"}, ActionVocabulary: []string{"allow", "monitor", "challenge", "throttle", "block", "unknown"}, RawScoreSemantics: "provider-declared in botrange.generic-log.v1; no score meaning or threshold is inferred", VerdictWindowMillis: int64((time.Duration(g.config.maxPolls-1)*g.config.pollInterval + g.config.clockSkew) / time.Millisecond), PollIntervalMillis: g.config.pollInterval.Milliseconds(), MaxPolls: g.config.maxPolls, InstrumentationRequirements: []string{"botrange.generic-log.v1 endpoint", "unique timestamp, method, path, and user-agent correlation"}}
}

func (w *webDecoyLog) Evaluate(cell model.Cell, observations []model.HTTPObservation) model.Verdict {
	return w.EvaluateContext(context.Background(), cell, observations)
}

func (g *genericLog) Evaluate(cell model.Cell, observations []model.HTTPObservation) model.Verdict {
	return g.EvaluateContext(context.Background(), cell, observations)
}

func (w *webDecoyLog) Usage() (int, int64) { return w.requests, w.bytes }
func (g *genericLog) Usage() (int, int64)  { return g.requests, g.bytes }

func (w *webDecoyLog) EvaluateContext(ctx context.Context, cell model.Cell, observations []model.HTTPObservation) model.Verdict {
	base := logBaseVerdict(cell, "WebDecoy detections API", webDecoyContractVersion)
	traffic := scenarioObservations(observations)
	if len(traffic) == 0 {
		base.State, base.Reason = "unavailable", "no scenario traffic observations were available for out-of-band correlation"
		return base
	}
	token := ""
	if w.config.tokenEnv != "" {
		token = os.Getenv(w.config.tokenEnv)
	}
	if token == "" {
		base.State, base.Reason = "adapter_error", "WebDecoy bearer token environment variable is unavailable"
		return base
	}
	client, err := logHTTPClient(w.config)
	if err != nil {
		base.State, base.Reason = "adapter_error", err.Error()
		return base
	}
	window := observationWindow(traffic, w.config.clockSkew)
	for poll := 1; poll <= w.config.maxPolls; poll++ {
		endpoint := *w.config.endpoint
		query := endpoint.Query()
		query.Set("page", "1")
		query.Set("page_size", "100")
		query.Set("start_date", window.start.Format(time.RFC3339Nano))
		query.Set("end_date", window.end.Format(time.RFC3339Nano))
		query.Set("sort_by", "timestamp")
		query.Set("sort_order", "asc")
		if w.config.propertyID != "" {
			query.Set("property_id", w.config.propertyID)
		}
		endpoint.RawQuery = query.Encode()
		var payload webDecoyDetectionPage
		w.requests++
		responseBytes, pollErr := pollJSON(ctx, client, endpoint.String(), token, cell.ID, w.config.maxResponseBytes, &payload)
		w.bytes += responseBytes
		if retry, waitErr := retryAfterRateRefusal(ctx, pollErr, poll, w.config.maxPolls, w.config.pollInterval); waitErr != nil {
			base.State, base.Reason = "adapter_error", "detector polling interrupted: "+waitErr.Error()
			return base
		} else if retry {
			continue
		}
		if pollErr != nil {
			base.State, base.Reason = "adapter_error", pollErr.Error()
			return base
		}
		matches := matchWebDecoy(payload.Items, traffic, window)
		if duplicateWebDecoyCorrelation(matches) {
			base.State, base.Reason = "adapter_error", "WebDecoy correlation was ambiguous: duplicate detections carried the same timestamp, path, and user-agent evidence"
			return base
		}
		if len(matches) > 0 {
			return webDecoyVerdict(base, strongestWebDecoy(matches), traffic, len(matches))
		}
		if poll < w.config.maxPolls {
			if err := waitPoll(ctx, w.config.pollInterval); err != nil {
				base.State, base.Reason = "adapter_error", "WebDecoy polling interrupted: "+err.Error()
				return base
			}
		}
	}
	base.State, base.Reason = "unavailable", fmt.Sprintf("no uniquely correlated WebDecoy detection arrived within %d bounded polls", w.config.maxPolls)
	return base
}

func (g *genericLog) EvaluateContext(ctx context.Context, cell model.Cell, observations []model.HTTPObservation) model.Verdict {
	base := logBaseVerdict(cell, "BotRange generic log contract", genericLogVersion)
	traffic := scenarioObservations(observations)
	if len(traffic) == 0 {
		base.State, base.Reason = "unavailable", "no scenario traffic observations were available for out-of-band correlation"
		return base
	}
	client, err := logHTTPClient(g.config)
	if err != nil {
		base.State, base.Reason = "adapter_error", err.Error()
		return base
	}
	window := observationWindow(traffic, g.config.clockSkew)
	token := ""
	if g.config.tokenEnv != "" {
		token = os.Getenv(g.config.tokenEnv)
		if token == "" {
			base.State, base.Reason = "adapter_error", "generic log authorization environment variable is unavailable"
			return base
		}
	}
	for poll := 1; poll <= g.config.maxPolls; poll++ {
		endpoint := *g.config.endpoint
		query := endpoint.Query()
		query.Set("start", window.start.Format(time.RFC3339Nano))
		query.Set("end", window.end.Format(time.RFC3339Nano))
		query.Set("limit", "100")
		endpoint.RawQuery = query.Encode()
		var payload genericLogPage
		g.requests++
		responseBytes, pollErr := pollJSON(ctx, client, endpoint.String(), token, cell.ID, g.config.maxResponseBytes, &payload)
		g.bytes += responseBytes
		if retry, waitErr := retryAfterRateRefusal(ctx, pollErr, poll, g.config.maxPolls, g.config.pollInterval); waitErr != nil {
			base.State, base.Reason = "adapter_error", "detector polling interrupted: "+waitErr.Error()
			return base
		} else if retry {
			continue
		}
		if pollErr != nil {
			base.State, base.Reason = "adapter_error", pollErr.Error()
			return base
		}
		if payload.Schema != "botrange.generic-log.v1" {
			base.State, base.Reason = "adapter_error", "generic log response schema must be botrange.generic-log.v1"
			return base
		}
		matches := matchGeneric(payload.Events, traffic, window)
		if duplicateGenericCorrelation(matches) {
			base.State, base.Reason = "adapter_error", "generic log correlation was ambiguous: duplicate events carried the same timestamp, method, path, and user-agent evidence"
			return base
		}
		if len(matches) > 0 {
			return genericLogVerdict(base, strongestGeneric(matches), traffic, payload.Implementation, payload.ImplementationVersion, len(matches))
		}
		if poll < g.config.maxPolls {
			if err := waitPoll(ctx, g.config.pollInterval); err != nil {
				base.State, base.Reason = "adapter_error", "generic log polling interrupted: "+err.Error()
				return base
			}
		}
	}
	base.State, base.Reason = "unavailable", fmt.Sprintf("no uniquely correlated generic log event arrived within %d bounded polls", g.config.maxPolls)
	return base
}

func logBaseVerdict(cell model.Cell, implementation, version string) model.Verdict {
	base := baseVerdict(cell, implementation)
	base.Provenance.ImplementationVer = version
	base.Provenance.Observer = model.PlaneDetector
	base.Provenance.ConnectionAltered = true
	base.Provenance.ConnectionAlteredBy = "BotRange scoped egress boundary"
	base.Provenance.TransportAttribution = "detector API polling only; no target transport attribution"
	return base
}

func logHTTPClient(config logPollConfig) (*http.Client, error) {
	transport := &http.Transport{Proxy: nil, DisableCompression: true, ForceAttemptHTTP2: true}
	if config.proxyURL != nil {
		transport.Proxy = http.ProxyURL(config.proxyURL)
	}
	if config.caFile != "" {
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		data, err := os.ReadFile(config.caFile)
		if err != nil {
			return nil, fmt.Errorf("read log adapter CA file: %w", err)
		}
		if !roots.AppendCertsFromPEM(data) {
			return nil, errors.New("log adapter CA file contains no certificates")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: transport, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func pollJSON(ctx context.Context, client *http.Client, endpoint, token, cellID string, maxBytes int64, output any) (int64, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, fmt.Errorf("build detector poll request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Proxy-Authorization", "BotRange "+cellID)
	request.Header.Set("X-BotRange-Cell", cellID)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, fmt.Errorf("detector poll request failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode > 299 {
		data, _ := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
		return int64(len(data)), &pollStatusError{status: response.StatusCode, egressDenial: response.Header.Get("X-BotRange-Egress-Denial")}
	}
	limited := io.LimitReader(response.Body, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return int64(len(data)), fmt.Errorf("read detector poll response: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return int64(len(data)), fmt.Errorf("detector poll response exceeded %d bytes", maxBytes)
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	if err := decoder.Decode(output); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return int64(len(data)), errors.New("detector poll response was cut off before it completed, which happens when the run's byte budget (budgets.bytes) is spent; no detector verdict was inferred")
		}
		return int64(len(data)), fmt.Errorf("decode detector poll response: %w", err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return int64(len(data)), errors.New("detector poll response contained trailing JSON values")
	}
	return int64(len(data)), nil
}

// pollStatusError is a non-2xx detector poll. It never becomes a verdict.
type pollStatusError struct {
	status int
	// egressDenial is set when the BotRange egress boundary wrote the
	// response, so the detector was never asked.
	egressDenial string
}

func (e *pollStatusError) Error() string {
	if e.egressDenial != "" {
		return fmt.Sprintf("BotRange egress boundary refused the detector poll (%s); the detector was not asked and no verdict was inferred", e.egressDenial)
	}
	return fmt.Sprintf("detector poll returned HTTP %d; no detector verdict was inferred", e.status)
}

// retryAfterRateRefusal reports whether a failed poll should be tried again at
// the next poll. The egress boundary refuses, and does not queue, a poll that
// arrives while the cell's own traffic still fills the rate window. That is a
// reason to wait, not a detector failure.
func retryAfterRateRefusal(ctx context.Context, pollErr error, poll, maxPolls int, interval time.Duration) (retry bool, err error) {
	var refused *pollStatusError
	if !errors.As(pollErr, &refused) || refused.egressDenial != "budget" || poll >= maxPolls {
		return false, nil
	}
	return true, waitPoll(ctx, max(interval, time.Second))
}

func waitPoll(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type correlationWindow struct{ start, end time.Time }

func observationWindow(observations []model.HTTPObservation, skew time.Duration) correlationWindow {
	start, end := observations[0].StartedAt, observations[0].FinishedAt
	for _, observation := range observations[1:] {
		if observation.StartedAt.Before(start) {
			start = observation.StartedAt
		}
		if observation.FinishedAt.After(end) {
			end = observation.FinishedAt
		}
	}
	return correlationWindow{start: start.Add(-skew), end: end.Add(skew)}
}

func scenarioObservations(observations []model.HTTPObservation) []model.HTTPObservation {
	out := make([]model.HTTPObservation, 0, len(observations))
	for _, observation := range observations {
		if observation.ScenarioAction == "" || strings.HasPrefix(observation.ScenarioAction, "target-") || observation.Error != "" {
			continue
		}
		out = append(out, observation)
	}
	return out
}

type webDecoyDetectionPage struct {
	Items []webDecoyDetection `json:"items"`
}

type webDecoyDetection struct {
	ID                   string         `json:"id"`
	Timestamp            time.Time      `json:"timestamp"`
	UserAgent            *string        `json:"user_agent"`
	ActionTaken          *string        `json:"action_taken"`
	UnifiedScore         *float64       `json:"unified_score"`
	BotScore             *float64       `json:"bot_score"`
	ThreatCategory       *string        `json:"threat_category"`
	ThreatLevel          *string        `json:"threat_level"`
	ScorerVersion        string         `json:"scorer_version"`
	RequestedPath        *string        `json:"requested_path"`
	Path                 *string        `json:"path"`
	Metadata             map[string]any `json:"metadata"`
	EdgeRefusalVerdict   *string        `json:"edge_refusal_verdict"`
	EdgeRefusalMode      *string        `json:"edge_refusal_mode"`
	EvidenceCompleteness *float64       `json:"evidence_completeness"`
}

func matchWebDecoy(events []webDecoyDetection, observations []model.HTTPObservation, window correlationWindow) []webDecoyDetection {
	paths, agents := observedPathsAndAgents(observations)
	var matches []webDecoyDetection
	for _, event := range events {
		if event.ID == "" || event.Timestamp.Before(window.start) || event.Timestamp.After(window.end) {
			continue
		}
		eventPath := webDecoyPath(event)
		if eventPath == "" || !paths[eventPath] {
			continue
		}
		if event.UserAgent == nil || *event.UserAgent == "" || !agents[*event.UserAgent] {
			continue
		}
		matches = append(matches, event)
	}
	return matches
}

func webDecoyPath(event webDecoyDetection) string {
	for _, raw := range []*string{event.RequestedPath, event.Path} {
		if raw != nil && *raw != "" {
			return canonicalRequestPath(*raw)
		}
	}
	for _, key := range []string{"page_url", "path"} {
		if raw, ok := event.Metadata[key].(string); ok && raw != "" {
			return canonicalRequestPath(raw)
		}
	}
	return ""
}

func webDecoyVerdict(base model.Verdict, event webDecoyDetection, observations []model.HTTPObservation, matched int) model.Verdict {
	base.State, base.Applicable = "observed", true
	base.Classification = webDecoyClassification(event.ThreatCategory)
	base.Identity = webDecoyIdentity(event.Metadata)
	base.Action = webDecoyAction(event)
	base.RawScore = event.UnifiedScore
	if base.RawScore == nil {
		base.RawScore = event.BotScore
	}
	base.ObservedAt = &event.Timestamp
	base.Provenance.CapturedAt = time.Now().UTC()
	base.Signal = fmt.Sprintf("WebDecoy detection %s; matched_detections=%d; category=%s; level=%s; scorer_version=%s; evidence_completeness=%s", event.ID, matched, value(event.ThreatCategory), value(event.ThreatLevel), first(event.ScorerVersion, "unreported"), number(event.EvidenceCompleteness))
	setLogLatencyAndRequest(base.ObservedAt, observations, &base)
	return base
}

func duplicateWebDecoyCorrelation(events []webDecoyDetection) bool {
	seen := map[string]bool{}
	for _, event := range events {
		key := event.Timestamp.Format(time.RFC3339Nano) + "\x00" + webDecoyPath(event) + "\x00" + value(event.UserAgent)
		if seen[key] {
			return true
		}
		seen[key] = true
	}
	return false
}

func strongestWebDecoy(events []webDecoyDetection) webDecoyDetection {
	strongest := events[0]
	for _, event := range events[1:] {
		if webDecoyStrength(event) > webDecoyStrength(strongest) || (webDecoyStrength(event) == webDecoyStrength(strongest) && scoreValue(event) > scoreValue(strongest)) {
			strongest = event
		}
	}
	return strongest
}

func webDecoyStrength(event webDecoyDetection) int { return actionStrength(webDecoyAction(event)) }
func scoreValue(event webDecoyDetection) float64 {
	if event.UnifiedScore != nil {
		return *event.UnifiedScore
	}
	if event.BotScore != nil {
		return *event.BotScore
	}
	return -1
}

func webDecoyClassification(category *string) string {
	switch strings.ToLower(value(category)) {
	case "legitimate":
		return "human"
	case "bot", "crawler", "scraper", "scanner":
		return "automation"
	default:
		return "unknown"
	}
}

func webDecoyIdentity(metadata map[string]any) string {
	verification, ok := metadata["cryptographic_verification"].(map[string]any)
	if !ok {
		return "not_presented"
	}
	signature, ok := verification["signature"].(map[string]any)
	if !ok {
		return "not_presented"
	}
	verified, ok := signature["verified"].(bool)
	if !ok {
		return "unresolved"
	}
	if verified {
		return "verified"
	}
	return "invalid"
}

func webDecoyAction(event webDecoyDetection) string {
	if event.EdgeRefusalVerdict != nil && *event.EdgeRefusalVerdict != "" {
		if strings.EqualFold(value(event.EdgeRefusalMode), "enforce") {
			return "block"
		}
		return "monitor"
	}
	switch strings.ToLower(value(event.ActionTaken)) {
	case "", "none", "log":
		return "monitor"
	case "block":
		return "block"
	case "rate_limit":
		return "throttle"
	default:
		return "unknown"
	}
}

type genericLogPage struct {
	Schema                string            `json:"schema"`
	Implementation        string            `json:"implementation"`
	ImplementationVersion string            `json:"implementation_version"`
	Events                []genericLogEvent `json:"events"`
}

type genericLogEvent struct {
	ID             string    `json:"id"`
	ObservedAt     time.Time `json:"observed_at"`
	Method         string    `json:"method"`
	Path           string    `json:"path"`
	UserAgent      string    `json:"user_agent"`
	Classification string    `json:"classification"`
	Identity       string    `json:"identity"`
	Action         string    `json:"action"`
	RawScore       *float64  `json:"raw_score,omitempty"`
	Threshold      *float64  `json:"threshold,omitempty"`
	Signal         string    `json:"signal,omitempty"`
}

func matchGeneric(events []genericLogEvent, observations []model.HTTPObservation, window correlationWindow) []genericLogEvent {
	var matches []genericLogEvent
	for _, event := range events {
		if event.ID == "" || event.ObservedAt.Before(window.start) || event.ObservedAt.After(window.end) || event.Path == "" || event.Method == "" || event.UserAgent == "" {
			continue
		}
		for _, observation := range observations {
			if strings.EqualFold(event.Method, observation.Method) && canonicalRequestPath(event.Path) == canonicalRequestPath(observation.URL) && event.UserAgent == observation.RequestHeaders.Get("User-Agent") {
				matches = append(matches, event)
				break
			}
		}
	}
	return matches
}

func genericLogVerdict(base model.Verdict, event genericLogEvent, observations []model.HTTPObservation, implementation, version string, matched int) model.Verdict {
	if !validClassification(event.Classification) || !validIdentity(event.Identity) || !validAction(event.Action) {
		base.State, base.Reason = "adapter_error", "generic log event used an unsupported classification, identity, or action value"
		return base
	}
	if implementation == "" || version == "" {
		base.State, base.Reason = "adapter_error", "generic log response omitted implementation identity or version"
		return base
	}
	base.State, base.Applicable = "observed", true
	base.Classification, base.Identity, base.Action = event.Classification, event.Identity, event.Action
	base.RawScore, base.Threshold, base.Signal, base.ObservedAt = event.RawScore, event.Threshold, fmt.Sprintf("%s; matched_events=%d", first(event.Signal, "provider signal unreported"), matched), &event.ObservedAt
	base.Provenance.Implementation, base.Provenance.ImplementationVer, base.Provenance.CapturedAt = implementation, version, time.Now().UTC()
	setLogLatencyAndRequest(base.ObservedAt, observations, &base)
	return base
}

func duplicateGenericCorrelation(events []genericLogEvent) bool {
	seen := map[string]bool{}
	for _, event := range events {
		key := event.ObservedAt.Format(time.RFC3339Nano) + "\x00" + strings.ToUpper(event.Method) + "\x00" + canonicalRequestPath(event.Path) + "\x00" + event.UserAgent
		if seen[key] {
			return true
		}
		seen[key] = true
	}
	return false
}

func strongestGeneric(events []genericLogEvent) genericLogEvent {
	strongest := events[0]
	for _, event := range events[1:] {
		if actionStrength(event.Action) > actionStrength(strongest.Action) || (actionStrength(event.Action) == actionStrength(strongest.Action) && pointerScore(event.RawScore) > pointerScore(strongest.RawScore)) {
			strongest = event
		}
	}
	return strongest
}

func actionStrength(action string) int {
	switch action {
	case "block":
		return 5
	case "throttle":
		return 4
	case "challenge":
		return 3
	case "monitor":
		return 2
	case "allow":
		return 1
	default:
		return 0
	}
}

func pointerScore(score *float64) float64 {
	if score == nil {
		return -1
	}
	return *score
}

func setLogLatencyAndRequest(observedAt *time.Time, observations []model.HTTPObservation, verdict *model.Verdict) {
	if observedAt == nil || len(observations) == 0 {
		return
	}
	latency := observedAt.Sub(observations[0].StartedAt).Milliseconds()
	if latency < 0 {
		latency = 0
	}
	requests := 0
	for _, observation := range observations {
		if !observation.FinishedAt.After(*observedAt) {
			requests++
		}
	}
	if requests < 1 {
		requests = 1
	}
	verdict.LatencyMillis, verdict.RequestsToFirst = &latency, &requests
}

func observedPathsAndAgents(observations []model.HTTPObservation) (map[string]bool, map[string]bool) {
	paths := map[string]bool{}
	agents := map[string]bool{}
	for _, observation := range observations {
		paths[canonicalRequestPath(observation.URL)] = true
		if agent := observation.RequestHeaders.Get("User-Agent"); agent != "" {
			agents[agent] = true
		}
	}
	return paths, agents
}

func canonicalRequestPath(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	value := parsed.EscapedPath()
	if value == "" {
		value = path.Clean("/" + parsed.Path)
	}
	if parsed.RawQuery != "" {
		value += "?" + parsed.RawQuery
	}
	return value
}

func validClassification(value string) bool {
	return value == "human" || value == "automation" || value == "unknown"
}
func validIdentity(value string) bool {
	return value == "not_presented" || value == "verified" || value == "invalid" || value == "unresolved"
}
func validAction(value string) bool {
	return value == "allow" || value == "monitor" || value == "challenge" || value == "throttle" || value == "block" || value == "unknown"
}

func value(pointer *string) string {
	if pointer == nil {
		return ""
	}
	return *pointer
}

func number(pointer *float64) string {
	if pointer == nil {
		return "unreported"
	}
	return strconv.FormatFloat(*pointer, 'f', -1, 64)
}
