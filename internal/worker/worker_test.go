package worker

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/egress"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/reference"
	"github.com/webdecoy/botrange/internal/tlsboundary"
	"github.com/webdecoy/botrange/internal/trafficadapter"
	"github.com/webdecoy/botrange/internal/webbotauth"
)

type syntheticChallengeExecutor struct {
	challengeID string
	specs       []requestSpec
}

func managedLifecycle(resetPath, statePath, digestHeader string) model.TargetLifecycleConfig {
	return model.TargetLifecycleConfig{
		Mode:  "managed",
		Reset: &model.TargetLifecycleRequest{Method: "POST", Path: resetPath, ExpectedStatuses: []int{http.StatusOK}},
		State: &model.TargetStateAssertion{Method: "GET", Path: statePath, DigestHeader: digestHeader, ExpectedStatuses: []int{http.StatusOK}},
	}
}

func (e *syntheticChallengeExecutor) Do(_ context.Context, spec requestSpec) model.HTTPObservation {
	e.specs = append(e.specs, spec)
	now := time.Now().UTC()
	switch spec.Path {
	case "/challenge/start":
		return model.HTTPObservation{Method: spec.Method, ResponseStatus: http.StatusUnauthorized, ResponseHeaders: model.NewHeaders(map[string][]string{"X-BotRange-Challenge-ID": {e.challengeID}}), StartedAt: now, FinishedAt: now}
	case "/challenge/verify":
		status := http.StatusForbidden
		if spec.Form.Get("challenge_id") == e.challengeID && spec.Form.Get("challenge_token") == trafficadapter.FixtureToken(e.challengeID) {
			status = http.StatusOK
		}
		return model.HTTPObservation{Method: spec.Method, ResponseStatus: status, ResponseHeaders: model.NewHeaders(nil), StartedAt: now, FinishedAt: now}
	default:
		return model.HTTPObservation{Method: spec.Method, Error: "unexpected synthetic challenge path", StartedAt: now, FinishedAt: now}
	}
}

func (*syntheticChallengeExecutor) Initial() []model.HTTPObservation { return nil }
func (*syntheticChallengeExecutor) Close() error                     { return nil }

func TestBlindHTTPRunnerDoesNotExposeGroundTruthOnTargetWire(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	captured := make(chan string, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			captured <- "accept error: " + acceptErr.Error()
			return
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
		reader := bufio.NewReader(connection)
		var wire strings.Builder
		for {
			line, readErr := reader.ReadString('\n')
			wire.WriteString(line)
			if line == "\r\n" || readErr != nil {
				break
			}
		}
		captured <- wire.String()
		_, _ = io.WriteString(connection, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	}()
	targetURL := "http://" + listener.Addr().String()
	budget := model.Budget{Requests: 2, Bytes: 4096, Mutations: 1, Concurrency: 1, RatePerSec: 2, TimeoutSec: 10}
	cell := model.Cell{ID: "blind-cell-ground-truth", Runtime: "R0", Controller: "script", Identity: "undeclared", ExpectedTrafficClass: "automation", LabelMode: "blind", Budget: budget}
	gateway, err := egress.New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: targetURL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	executor, err := newHTTPExecutor(Input{Cell: cell, TargetURL: targetURL, ProxyURL: proxy.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer executor.Close()
	observation := executor.Do(context.Background(), requestSpec{Method: http.MethodGet, Path: "/fixture"})
	if observation.Error != "" || observation.ResponseStatus != http.StatusOK {
		t.Fatalf("observation error=%q status=%d", observation.Error, observation.ResponseStatus)
	}
	wire := <-captured
	for _, forbidden := range []string{cell.ID, "BotRange", "Proxy-Authorization", "X-BotRange-Cell", "X-BotRange-Declared", "automation", "undeclared", "script", " R0"} {
		if strings.Contains(strings.ToLower(wire), strings.ToLower(forbidden)) {
			t.Fatalf("blind ground-truth label %q reached target wire:\n%s", forbidden, wire)
		}
	}
}

func TestHTTPSWorkerTrustsOnlyEphemeralBoundaryAndDoesNotLeakBlindLabels(t *testing.T) {
	var targetProtocol string
	var targetHeaders http.Header
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetProtocol = r.Proto
		targetHeaders = r.Header.Clone()
		_, _ = w.Write([]byte("secure"))
	}))
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tlsFiles, err := tlsboundary.Generate(dir, target.URL, false)
	if err != nil {
		t.Fatal(err)
	}
	targetRoots := x509.NewCertPool()
	targetRoots.AddCert(target.Certificate())
	budget := model.Budget{Requests: 2, Bytes: 4096, Mutations: 1, Concurrency: 1, RatePerSec: 2, TimeoutSec: 10}
	cell := model.Cell{ID: "blind-https-cell", Runtime: "R0", Controller: "script", Identity: "undeclared", ExpectedTrafficClass: "automation", LabelMode: "blind", Budget: budget}
	gateway, err := egress.New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: target.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), egress.WithTLSBoundaryFiles(tlsFiles.CACertificatePath, tlsFiles.CAPrivateKeyPath, tlsFiles.ServerPrivateKeyPath), egress.WithTargetTLSRoots(targetRoots))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	executor, err := newHTTPExecutor(Input{Cell: cell, TargetURL: target.URL, ProxyURL: proxy.URL, EgressCACertFile: tlsFiles.CACertificatePath, EgressCertificateSPKIPin: tlsFiles.ServerSPKIPin})
	if err != nil {
		t.Fatal(err)
	}
	defer executor.Close()
	observation := executor.Do(context.Background(), requestSpec{Method: http.MethodGet, Path: "/fixture"})
	if observation.Error != "" || observation.ResponseStatus != http.StatusOK {
		t.Fatalf("observation error=%q status=%d", observation.Error, observation.ResponseStatus)
	}
	if targetProtocol != "HTTP/2.0" {
		t.Fatalf("target protocol=%q", targetProtocol)
	}
	for key, values := range targetHeaders {
		if strings.EqualFold(key, "Proxy-Authorization") || strings.HasPrefix(strings.ToLower(key), "x-botrange-") || strings.Contains(strings.ToLower(strings.Join(values, ",")), "blind-https-cell") {
			t.Fatalf("blind control label leaked over HTTPS: %s=%q", key, values)
		}
	}
	if !strings.Contains(observation.ResponseHeaders.Get("X-BotRange-Egress-Provenance"), "worker_tls_terminated_by=egress-boundary") {
		t.Fatalf("missing HTTPS boundary provenance: %+v", observation.ResponseHeaders)
	}
}

func TestRunKeepsCompletedBusinessOutcomeWhenDetectorReportsBlock(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_botrange/state":
			w.Header().Set("X-BotRange-State-Digest", "stable-fixture-state")
			w.WriteHeader(http.StatusOK)
		case "/checkout":
			w.Header().Set("X-BotRange-Reference-Classification", "automation")
			w.Header().Set("X-BotRange-Reference-Action", "block")
			w.Header().Set("X-BotRange-Reference-Score", "0.99")
			w.Header().Set("X-BotRange-Reference-Signal", "fixture-detector-block-after-business-commit")
			w.WriteHeader(http.StatusCreated)
		default:
			http.NotFound(w, r)
		}
	}))
	defer target.Close()
	budget := model.Budget{Requests: 8, Bytes: 1 << 20, Mutations: 2, Concurrency: 1, RatePerSec: 8, TimeoutSec: 10}
	cell := model.Cell{ID: "outcome-cell", Kind: "attack", ScenarioID: "outcome-fixture", Runtime: "R0", LabelMode: "blind", Budget: budget, PlanState: "planned"}
	gateway, err := egress.New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: target.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "evidence.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	scenario := model.Scenario{
		ID:                cell.ScenarioID,
		Steps:             []model.Step{{Action: "synthetic-checkout", Repeat: 1}},
		OutcomeAssertions: []model.OutcomeAssertion{{ID: "checkout", Action: "synthetic-checkout", CompletedStatuses: []int{http.StatusCreated}, PartiallyCompletedStatuses: []int{}, PreventedStatuses: []int{http.StatusForbidden, http.StatusTooManyRequests}}},
	}
	cfg := model.Config{Target: model.TargetConfig{Lifecycle: managedLifecycle("/_botrange/reset", "/_botrange/state", "X-BotRange-State-Digest")}, Detector: model.DetectorConfig{Adapter: "reference-response"}, Evidence: model.EvidenceConfig{PrivateKeyFile: keyPath, RedactHeaders: []string{"proxy-authorization"}}}
	output := Run(context.Background(), Input{Config: cfg, Cell: cell, Scenario: scenario, TargetURL: target.URL, ProxyURL: proxy.URL, OutputDir: filepath.Join(dir, "evidence")})
	if output.Error != "" {
		t.Fatal(output.Error)
	}
	verdict := output.Result.Verdict
	if verdict.Action != "block" || verdict.BusinessEffect != "completed" || verdict.BusinessOutcome == nil {
		t.Fatalf("verdict=%+v", verdict)
	}
	if verdict.BusinessOutcome.Provenance.Observer != model.PlaneWorker || verdict.BusinessOutcome.Assertions[0].Completed != 1 {
		t.Fatalf("business outcome=%+v", verdict.BusinessOutcome)
	}
}

func TestReadOnlyLifecycleRunsGenericR0WithoutReferenceEndpoints(t *testing.T) {
	var paths []string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.URL.Path != "/catalog" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	budget := model.Budget{Requests: 4, Bytes: 1 << 20, Mutations: 0, Concurrency: 1, RatePerSec: 10, TimeoutSec: 10}
	cell := model.Cell{ID: "read-only-cell", Kind: "attack", ScenarioID: "read-only-fixture", Runtime: "R0", Controller: "script", LabelMode: "blind", Budget: budget, PlanState: "planned"}
	gateway, err := egress.New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: target.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "evidence.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	value := model.Scenario{ID: cell.ScenarioID, Setup: []model.Step{{Action: "reset-reference"}}, Steps: []model.Step{{Action: "fetch-catalog"}}, OutcomeAssertions: []model.OutcomeAssertion{{ID: "catalog", Action: "fetch-catalog", CompletedStatuses: []int{http.StatusOK}}}}
	cfg := model.Config{Target: model.TargetConfig{Lifecycle: model.TargetLifecycleConfig{Mode: "read_only"}}, Detector: model.DetectorConfig{Adapter: "generic-response"}, Evidence: model.EvidenceConfig{PrivateKeyFile: keyPath}}
	output := Run(context.Background(), Input{Config: cfg, Cell: cell, Scenario: value, TargetURL: target.URL, ProxyURL: proxy.URL, OutputDir: filepath.Join(dir, "evidence")})
	if output.Error != "" || output.Result.Verdict.State != "observed" || output.Result.Verdict.Action != "allow" {
		t.Fatalf("generic read-only result=%+v error=%q", output.Result, output.Error)
	}
	if output.Result.StateReset != "not_applicable" || output.Result.Mutations != 0 || output.Result.Verdict.BusinessEffect != "completed" {
		t.Fatalf("read-only lifecycle result=%+v", output.Result)
	}
	if len(paths) != 1 || paths[0] != "/catalog" {
		t.Fatalf("reference-only endpoints were requested: %v", paths)
	}
}

func TestManagedLifecycleUsesConfiguredHooksAndPreservesDirtyStateChecks(t *testing.T) {
	state, resetCalls, stateCalls, contactCalls := 0, 0, 0, 0
	lifecycleDeclaredLabels, scenarioDeclaredLabels := 0, 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/fixture/reset":
			if r.Header.Get("X-BotRange-Declared-Run") != "" {
				lifecycleDeclaredLabels++
			}
			resetCalls++
			state = 0
			w.WriteHeader(http.StatusOK)
		case "/fixture/state":
			if r.Header.Get("X-BotRange-Declared-Run") != "" {
				lifecycleDeclaredLabels++
			}
			stateCalls++
			w.Header().Set("X-Fixture-State", fmt.Sprintf("state-%d", state))
			w.WriteHeader(http.StatusOK)
		case "/contact":
			if r.Header.Get("X-BotRange-Declared-Run") == "true" {
				scenarioDeclaredLabels++
			}
			contactCalls++
			state++
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer target.Close()
	budget := model.Budget{Requests: 30, Bytes: 1 << 20, Mutations: 10, Concurrency: 1, RatePerSec: 10, TimeoutSec: 10}
	cell := model.Cell{ID: "managed-cell", Kind: "attack", ScenarioID: "managed-fixture", Runtime: "R0", Controller: "script", LabelMode: "declared", Budget: budget, PlanState: "planned"}
	gateway, err := egress.New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: target.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "evidence.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	value := model.Scenario{ID: cell.ScenarioID, Setup: []model.Step{{Action: "reset-reference"}}, Steps: []model.Step{{Action: "synthetic-contact"}}, Cleanup: []model.Step{{Action: "reset-reference"}}, OutcomeAssertions: []model.OutcomeAssertion{{ID: "contact", Action: "synthetic-contact", CompletedStatuses: []int{http.StatusOK}}}}
	cfg := model.Config{Target: model.TargetConfig{Lifecycle: managedLifecycle("/fixture/reset", "/fixture/state", "X-Fixture-State")}, Detector: model.DetectorConfig{Adapter: "generic-response"}, Evidence: model.EvidenceConfig{PrivateKeyFile: keyPath}}
	output := Run(context.Background(), Input{Config: cfg, Cell: cell, Scenario: value, TargetURL: target.URL, ProxyURL: proxy.URL, OutputDir: filepath.Join(dir, "evidence")})
	if output.Error != "" || output.Result.Verdict.State != "observed" || output.Result.StateReset != "clean" {
		t.Fatalf("managed lifecycle result=%+v error=%q", output.Result, output.Error)
	}
	if resetCalls != 2 || stateCalls != 3 || contactCalls != 1 || state != 0 {
		t.Fatalf("configured lifecycle calls reset=%d state=%d contact=%d final=%d", resetCalls, stateCalls, contactCalls, state)
	}
	if lifecycleDeclaredLabels != 0 || scenarioDeclaredLabels != 1 {
		t.Fatalf("lifecycle control traffic inherited experiment labels: lifecycle=%d scenario=%d", lifecycleDeclaredLabels, scenarioDeclaredLabels)
	}

	state = 0
	value.Cleanup = nil
	output = Run(context.Background(), Input{Config: cfg, Cell: cell, Scenario: value, TargetURL: target.URL, ProxyURL: proxy.URL, OutputDir: filepath.Join(dir, "dirty-evidence")})
	if output.Result.StateReset != "dirty" || output.Result.Verdict.State != "invalid_run" {
		t.Fatalf("dirty target state was not invalidated: %+v", output.Result)
	}
}

func TestMissingManagedLifecycleHookIsUnavailableBeforeScenarioTraffic(t *testing.T) {
	catalogCalls := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/catalog" {
			catalogCalls++
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	defer target.Close()
	budget := model.Budget{Requests: 6, Bytes: 1 << 20, Mutations: 2, Concurrency: 1, RatePerSec: 10, TimeoutSec: 10}
	cell := model.Cell{ID: "missing-lifecycle-cell", Kind: "attack", ScenarioID: "missing-lifecycle-fixture", Runtime: "R0", Controller: "script", LabelMode: "blind", Budget: budget, PlanState: "planned"}
	gateway, err := egress.New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: target.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "evidence.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	value := model.Scenario{ID: cell.ScenarioID, Setup: []model.Step{{Action: "reset-reference"}}, Steps: []model.Step{{Action: "fetch-catalog"}}}
	cfg := model.Config{Target: model.TargetConfig{Lifecycle: managedLifecycle("/missing/reset", "/missing/state", "X-Missing-State")}, Detector: model.DetectorConfig{Adapter: "generic-response"}, Evidence: model.EvidenceConfig{PrivateKeyFile: keyPath}}
	output := Run(context.Background(), Input{Config: cfg, Cell: cell, Scenario: value, TargetURL: target.URL, ProxyURL: proxy.URL, OutputDir: filepath.Join(dir, "evidence")})
	if output.Result.Verdict.State != "unavailable" || !strings.Contains(output.Result.Verdict.Reason, "state assertion returned status 404") || output.Result.StateReset != "unverified" {
		t.Fatalf("missing lifecycle hook result=%+v", output.Result)
	}
	if catalogCalls != 0 {
		t.Fatalf("scenario traffic started despite missing lifecycle hook: %d", catalogCalls)
	}
}

func TestCaptureBodyIsBoundedAndBrowserCaptureFailsClosed(t *testing.T) {
	captured := captureBody("application/json", []byte(`{"token":"fixture"}`), 1024)
	if captured.Text == "" || captured.Truncated || captured.Bytes == 0 {
		t.Fatalf("small body not captured: %+v", captured)
	}
	omitted := captureBody("application/json", bytes.Repeat([]byte("a"), 1025), 1024)
	if omitted.Text != "" || !omitted.Truncated || omitted.OmittedReason == "" {
		t.Fatalf("oversized body not omitted: %+v", omitted)
	}
	_, err := newExecutor(context.Background(), Input{
		Config:   model.Config{Evidence: model.EvidenceConfig{CaptureBodies: true}},
		Cell:     model.Cell{Runtime: "R2"},
		Scenario: model.Scenario{CaptureBodies: true},
	})
	if err == nil || !strings.Contains(err.Error(), "browser body capture is unavailable") {
		t.Fatalf("browser capture did not fail closed: %v", err)
	}
}

func TestRouteBindingsRewriteTemplatesAndFailClosedOnMethodMismatch(t *testing.T) {
	specs, err := applyRouteBindings([]model.RouteBinding{{Path: "/store/items/{id}?source=discovery", Method: "GET"}}, []requestSpec{{Method: "GET", Path: "/products/3", Action: "fetch-product"}})
	if err != nil {
		t.Fatal(err)
	}
	if specs[0].Path != "/store/items/3" || specs[0].Query.Get("source") != "discovery" {
		t.Fatalf("binding was not materialized: %+v", specs[0])
	}
	specs, err = applyRouteBindings([]model.RouteBinding{{Path: "/stores/{store_slug}/items/{product-id}", Method: "GET"}}, []requestSpec{{Method: "GET", Path: "/products/fixture-3", Action: "fetch-product"}})
	if err != nil {
		t.Fatal(err)
	}
	if specs[0].Path != "/stores/fixture-3/items/fixture-3" {
		t.Fatalf("named template parameters were not materialized: %+v", specs[0])
	}
	if _, err := applyRouteBindings([]model.RouteBinding{{Path: "/login", Method: "GET"}}, []requestSpec{{Method: "POST", Path: "/login", Action: "submit-login"}}); err == nil {
		t.Fatal("method-incompatible binding was accepted")
	}
	for _, unsafe := range []string{"/stores/{9bad}/items", "/stores/{unclosed", "/stores/{a}{b}{c}{d}{e}{f}{g}{h}{i}"} {
		if _, _, err := materializeRoute(unsafe, "/products/3"); err == nil {
			t.Fatalf("unsafe template %q was accepted", unsafe)
		}
	}
}

func TestMinimumRatePacingIncludesRollingWindowGuardBand(t *testing.T) {
	if got := minimumRatePacing(2); got != 1010*time.Millisecond {
		t.Fatalf("two-per-second pacing=%s", got)
	}
	if got := minimumRatePacing(10); got != time.Second/9+10*time.Millisecond {
		t.Fatalf("ten-per-second pacing=%s", got)
	}
	if got := minimumRatePacing(0); got != 0 {
		t.Fatalf("disabled pacing=%s", got)
	}
}

func TestSignedBrowserHeadersReplaceStaleValuesAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	privatePath := filepath.Join(dir, "agent-private.pem")
	if _, err := webbotauth.GenerateFiles(privatePath, filepath.Join(dir, "agent-jwks.json")); err != nil {
		t.Fatal(err)
	}
	signer, err := webbotauth.NewSigner(privatePath, "https://agent.botrange.invalid/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	headers, err := signedBrowserHeaders(signer, "http://reference:8080/products/1", "GET", map[string]any{"Accept": "text/html", "signature": "stale"}, time.Unix(1796916000, 0))
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]string{}
	for _, header := range headers {
		if _, exists := values[header.Name]; exists {
			t.Fatalf("duplicate header %q", header.Name)
		}
		values[header.Name] = header.Value
	}
	for _, name := range []string{"Signature-Agent", "Signature-Input", "Signature"} {
		if values[name] == "" || values[name] == "stale" {
			t.Fatalf("fresh %s header missing: %+v", name, values)
		}
	}
	if _, err := signedBrowserHeaders(signer, "http://outside.invalid/", "GET", nil, time.Now()); err == nil {
		t.Fatal("unsafe browser signing target was accepted")
	}
	if _, err := signedBrowserHeaders(signer, "http://reference:8080/", "GET", map[string]any{"X-Test": "bad\r\nvalue"}, time.Now()); err == nil {
		t.Fatal("header line break was accepted")
	}
}

func TestTargetTransportAttributesGatewayConnectionNotWorker(t *testing.T) {
	observed := targetTransport(model.NewHeaders(map[string][]string{
		"X-BotRange-Transport-HTTP-Version": {"HTTP/1.1"},
		"X-BotRange-Transport-Subject":      {"egress-boundary"},
	}), time.Now(), "BotRange egress boundary")
	if observed == nil || observed.HTTPProtocol != "HTTP/1.1" || observed.Subject != "egress-boundary" {
		t.Fatalf("missing target transport observation: %+v", observed)
	}
	if observed.Provenance.Observer != model.PlaneTarget || !observed.Provenance.ConnectionAltered || !strings.Contains(observed.Provenance.TransportAttribution, "not a worker fingerprint") {
		t.Fatalf("transport provenance overclaims attribution: %+v", observed.Provenance)
	}
	if targetTransport(model.NewHeaders(map[string][]string{"X-BotRange-Transport-HTTP-Version": {"HTTP/1.1"}}), time.Now(), "BotRange egress boundary") != nil {
		t.Fatal("accepted transport observation without the expected subject")
	}
	alteredBy := connectionAlteredBy(model.Config{Egress: &model.EgressConfig{UpstreamProxy: &model.UpstreamProxyConfig{URL: "http://proxy:8080", Approved: true}}})
	proxied := targetTransport(model.NewHeaders(map[string][]string{
		"X-BotRange-Transport-HTTP-Version": {"HTTP/1.1"},
		"X-BotRange-Transport-Subject":      {"egress-boundary"},
	}), time.Now(), alteredBy)
	if proxied == nil || !strings.Contains(proxied.Provenance.ConnectionAlteredBy, "upstream proxy") || !strings.Contains(proxied.Provenance.TransportAttribution, "may have altered") {
		t.Fatalf("upstream proxy provenance was not retained: %+v", proxied)
	}
}

func TestHTTPRunnerDoesNotDecompressOversizedResponse(t *testing.T) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(bytes.Repeat([]byte("A"), 2<<20)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(compressed.Bytes())
	}))
	defer target.Close()
	budget := model.Budget{Requests: 2, Bytes: int64(compressed.Len() + 1024), Mutations: 1, Concurrency: 1, RatePerSec: 2, TimeoutSec: 10}
	cell := model.Cell{ID: "cell", Runtime: "R0", Budget: budget}
	gateway, err := egress.New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: target.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	executor, err := newHTTPExecutor(Input{Cell: cell, TargetURL: target.URL, ProxyURL: proxy.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer executor.Close()
	observation := executor.Do(context.Background(), requestSpec{Method: http.MethodGet, Path: "/"})
	if observation.Error != "" {
		t.Fatal(observation.Error)
	}
	if observation.ResponseHeaders.Get("Content-Encoding") != "gzip" {
		t.Fatalf("content encoding=%q", observation.ResponseHeaders.Get("Content-Encoding"))
	}
	if observation.ResponseBytes != int64(compressed.Len()) {
		t.Fatalf("response bytes=%d compressed=%d", observation.ResponseBytes, compressed.Len())
	}
	if observation.ResponseBytes >= 2<<20 {
		t.Fatal("runner decompressed oversized response")
	}
}

func TestSyntheticAccountSetupReturnsToPostResetState(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	targetHandler, err := reference.New(log)
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(targetHandler.Handler())
	defer target.Close()
	budget := model.Budget{Requests: 30, Bytes: 1 << 20, Mutations: 20, Concurrency: 1, RatePerSec: 10, TimeoutSec: 20}
	cell := model.Cell{ID: "credential-cell", Kind: "attack", ScenarioID: "oat-008-credential-stuffing", Runtime: "R0", LabelMode: "blind", Budget: budget, PlanState: "planned"}
	gateway, err := egress.New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: target.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 20, MaxLatencyMs: 1000}, nil, log)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "evidence.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	scenario := model.Scenario{
		ID:      cell.ScenarioID,
		Kind:    "attack",
		Setup:   []model.Step{{Action: "reset-reference"}, {Action: "seed-synthetic-accounts"}},
		Steps:   []model.Step{{Action: "submit-login", Repeat: 2}},
		Cleanup: []model.Step{{Action: "remove-synthetic-accounts"}},
	}
	cfg := model.Config{Target: model.TargetConfig{Lifecycle: managedLifecycle("/_botrange/reset", "/_botrange/state", "X-BotRange-State-Digest")}, Detector: model.DetectorConfig{Adapter: "reference-response"}, Evidence: model.EvidenceConfig{PrivateKeyFile: keyPath, RedactHeaders: []string{"proxy-authorization"}}}
	output := Run(context.Background(), Input{Config: cfg, Cell: cell, Scenario: scenario, TargetURL: target.URL, ProxyURL: proxy.URL, OutputDir: filepath.Join(dir, "evidence")})
	if output.Error != "" {
		t.Fatal(output.Error)
	}
	if output.Result.StateReset != "clean" {
		t.Fatalf("state reset=%q reason=%q", output.Result.StateReset, output.Result.StateResetReason)
	}
	if output.Result.Verdict.State != "observed" {
		t.Fatalf("verdict=%+v", output.Result.Verdict)
	}
}

func TestSyntheticChallengeUsesMemoryOnlyAdapterToken(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = trafficadapter.ServeFixtureListener(ctx, listener) }()
	client, err := trafficadapter.NewClient(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	declaration, err := client.Declaration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	executor := &syntheticChallengeExecutor{challengeID: "0123456789abcdef0123456789abcdef"}
	input := Input{
		Cell:                  model.Cell{ID: "0123456789abcdef01234567"},
		TrafficAdapterAddress: listener.Addr().String(),
		TrafficAdapterName:    declaration.Name,
		TrafficAdapterVersion: declaration.Version,
	}
	observations, err := executeSyntheticChallenge(ctx, executor, input, model.Step{Action: "solve-synthetic-challenge", Repeat: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(observations) != 2 || len(executor.specs) != 2 || executor.specs[1].Form.Get("challenge_token") == "" {
		t.Fatalf("challenge was not solved through the adapter: observations=%+v specs=%+v", observations, executor.specs)
	}
	encoded, err := json.Marshal(observations)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(trafficadapter.FixtureToken(executor.challengeID))) {
		t.Fatal("challenge token leaked into durable observation shape")
	}
	input.TrafficAdapterVersion = "changed"
	if _, err := executeSyntheticChallenge(ctx, executor, input, model.Step{Action: "solve-synthetic-challenge"}); err == nil || !strings.Contains(err.Error(), "identity changed") {
		t.Fatalf("adapter identity change was accepted: %v", err)
	}
}

func TestLifecycleStatusEvidenceReportsOnlyBoundedDenialProvenance(t *testing.T) {
	tests := []struct {
		name    string
		headers http.Header
		want    string
	}{
		{name: "egress health kill", headers: http.Header{"X-BotRange-Egress-Denial": {"health-kill"}}, want: "; egress denial=health-kill"},
		{name: "Coraza rule", headers: http.Header{"X-Coraza-Action": {"deny"}, "X-Coraza-Rule-ID": {"930120"}}, want: "; Coraza action=deny rule=930120"},
		{name: "reference control", headers: http.Header{"X-BotRange-Reference-Signal": {"control-plane"}}, want: "; reference control endpoint denied the request"},
		{name: "untrusted value omitted", headers: http.Header{"X-BotRange-Egress-Denial": {"credential=do-not-copy"}}, want: ""},
		{name: "invalid rule omitted", headers: http.Header{"X-Coraza-Action": {"deny"}, "X-Coraza-Rule-ID": {"930120 secret"}}, want: "; Coraza action=deny"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			observation := model.HTTPObservation{ResponseHeaders: model.NewHeaders(test.headers)}
			if got := lifecycleStatusEvidence(observation); got != test.want {
				t.Fatalf("evidence=%q, want %q", got, test.want)
			}
		})
	}
}

func TestInvestigationRequestAcceptsOnlyFixedRelativeAuthority(t *testing.T) {
	valid, err := investigationRequest(map[string]string{"action_id": "account-summary", "method": "GET", "path": "/investigation/accounts/primary/summary", "query_json": `{"view":"bounded"}`, "form_json": `{}`})
	if err != nil || valid.Method != "GET" || valid.Path != "/investigation/accounts/primary/summary" || valid.Query.Get("view") != "bounded" || valid.Action != "investigation:account-summary" {
		t.Fatalf("valid investigation route rejected: %+v err=%v", valid, err)
	}
	for name, params := range map[string]map[string]string{
		"absolute URL":   {"action_id": "summary", "method": "GET", "path": "https://evil.invalid/escape"},
		"traversal":      {"action_id": "summary", "method": "GET", "path": "/investigation/../escape"},
		"query in path":  {"action_id": "summary", "method": "GET", "path": "/summary?url=https://evil.invalid"},
		"secret field":   {"action_id": "summary", "method": "GET", "path": "/summary", "query_json": `{"token":"literal"}`},
		"form on GET":    {"action_id": "summary", "method": "GET", "path": "/summary", "form_json": `{"value":"fixed"}`},
		"unknown method": {"action_id": "summary", "method": "CONNECT", "path": "/summary"},
	} {
		t.Run(name, func(t *testing.T) {
			if request, err := investigationRequest(params); err == nil {
				t.Fatalf("unsafe request accepted: %+v", request)
			}
		})
	}
}
