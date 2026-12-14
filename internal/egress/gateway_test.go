package egress

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/tlsboundary"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type decryptedCaptureConn struct {
	net.Conn
	mu   sync.Mutex
	read []byte
}

func (c *decryptedCaptureConn) Read(buffer []byte) (int, error) {
	n, err := c.Conn.Read(buffer)
	if n > 0 {
		c.mu.Lock()
		c.read = append(c.read, buffer[:n]...)
		c.mu.Unlock()
	}
	return n, err
}

func (c *decryptedCaptureConn) Snapshot() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.read...)
}

func TestGatewayForwardsScopedTrafficAndDeniesRedirectEscape(t *testing.T) {
	escape := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("escaped")) }))
	defer escape.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, escape.URL, http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	budget := model.Budget{Requests: 5, Bytes: 10000, Mutations: 1, Concurrency: 1, RatePerSec: 5, TimeoutSec: 10}
	cell := model.Cell{ID: "cell", Budget: budget}
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: upstream.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	request, _ := http.NewRequest(http.MethodGet, upstream.URL+"/ok", nil)
	request.Header.Set("Proxy-Authorization", "BotRange cell")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body=%q", body)
	}
	if !strings.Contains(response.Header.Get("X-BotRange-Egress-Provenance"), "connection_altered=true") {
		t.Fatal("missing provenance")
	}
	request, _ = http.NewRequest(http.MethodGet, upstream.URL+"/redirect", nil)
	request.Header.Set("Proxy-Authorization", "BotRange cell")
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusProxyAuthRequired && response.StatusCode != http.StatusForbidden {
		t.Fatalf("redirect escape status=%d", response.StatusCode)
	}
}

func TestGatewayChainsHTTPOnlyAfterScopeAndBudgetAndPinsDestination(t *testing.T) {
	var targetCalls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetCalls.Add(1)
		if !strings.HasPrefix(r.Host, "localhost:") {
			t.Errorf("target Host=%q", r.Host)
		}
		_, _ = w.Write([]byte("proxied"))
	}))
	defer target.Close()
	targetURL := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)
	var proxyCalls atomic.Int32
	var proxySawPinned atomic.Bool
	var proxyDestination atomic.Value
	upstreamProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyCalls.Add(1)
		proxyDestination.Store(r.Host)
		host, _, splitErr := net.SplitHostPort(r.Host)
		if splitErr == nil && net.ParseIP(host) != nil && host != "localhost" {
			proxySawPinned.Store(true)
		}
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-BotRange-Cell") != "" {
			t.Error("cell identity leaked to the approved upstream proxy")
		}
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		destination, dialErr := net.Dial("tcp", r.Host)
		if dialErr != nil {
			http.Error(w, "fixture proxy dial failed", http.StatusBadGateway)
			return
		}
		defer destination.Close()
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijack unavailable", http.StatusInternalServerError)
			return
		}
		client, buffer, hijackErr := hijacker.Hijack()
		if hijackErr != nil {
			return
		}
		defer client.Close()
		_, _ = buffer.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = buffer.Flush()
		go func() { _, _ = io.Copy(destination, client) }()
		_, _ = io.Copy(client, destination)
	}))
	defer upstreamProxy.Close()
	budget := model.Budget{Requests: 1, Bytes: 10000, Mutations: 1, Concurrency: 1, RatePerSec: 2, TimeoutSec: 10}
	cell := model.Cell{ID: "cell", Budget: budget}
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: targetURL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, &model.UpstreamProxyConfig{URL: upstreamProxy.URL, Approved: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	request := func() *http.Response {
		r, _ := http.NewRequest(http.MethodGet, targetURL+"/fixture", nil)
		r.Header.Set("Proxy-Authorization", "BotRange cell")
		response, requestErr := client.Do(r)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		return response
	}
	first := request()
	body, _ := io.ReadAll(first.Body)
	first.Body.Close()
	if first.StatusCode != http.StatusOK || string(body) != "proxied" {
		t.Fatalf("status=%d body=%q", first.StatusCode, body)
	}
	if !strings.Contains(first.Header.Get("X-BotRange-Egress-Provenance"), "upstream_proxy=true") {
		t.Fatal("upstream proxy provenance was not recorded")
	}
	second := request()
	second.Body.Close()
	if second.StatusCode != http.StatusForbidden || second.Header.Get("X-BotRange-Egress-Denial") != "budget" {
		t.Fatalf("second status=%d denial=%q", second.StatusCode, second.Header.Get("X-BotRange-Egress-Denial"))
	}
	if proxyCalls.Load() != 1 || targetCalls.Load() != 1 || !proxySawPinned.Load() {
		t.Fatalf("proxy_calls=%d target_calls=%d pinned=%t destination=%v", proxyCalls.Load(), targetCalls.Load(), proxySawPinned.Load(), proxyDestination.Load())
	}
}

func TestGatewayCONNECTFailsClosedWithoutTLSBoundary(t *testing.T) {
	budget := model.Budget{Requests: 2, Bytes: 4096, Mutations: 1, Concurrency: 1, RatePerSec: 2, TimeoutSec: 10}
	cell := model.Cell{ID: "cell", LabelMode: "blind", Budget: budget}
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: "https://127.0.0.1:443"}, budget, []model.Cell{cell}, model.HealthGuard{}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	connection, err := net.Dial("tcp", strings.TrimPrefix(proxy.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(connection, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\nProxy-Authorization: BotRange cell\r\n\r\n")
	response, err := http.ReadResponse(bufio.NewReader(connection), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden || response.Header.Get("X-BotRange-Egress-Denial") != "https-inspection-unavailable" {
		t.Fatalf("CONNECT status=%d denial=%q", response.StatusCode, response.Header.Get("X-BotRange-Egress-Denial"))
	}
	requests, bytesUsed, mutations, active, _ := gateway.tracker.Snapshot("cell")
	if requests != 0 || bytesUsed != 0 || mutations != 0 || active != 0 {
		t.Fatalf("rejected CONNECT consumed budget: requests=%d bytes=%d mutations=%d active=%d", requests, bytesUsed, mutations, active)
	}
}

func TestGatewayHTTPSBoundaryEnforcesPerRequestBudgetsAndStripsBlindLabels(t *testing.T) {
	var calls atomic.Int32
	var mu sync.Mutex
	var leaked []string
	var protocols []string
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		mu.Lock()
		protocols = append(protocols, r.Proto)
		for key, values := range r.Header {
			if strings.EqualFold(key, "Proxy-Authorization") || strings.HasPrefix(strings.ToLower(key), "x-botrange-") {
				leaked = append(leaked, key+"="+strings.Join(values, ","))
			}
		}
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()
	budget := model.Budget{Requests: 4, Bytes: 10000, Mutations: 1, Concurrency: 2, RatePerSec: 4, TimeoutSec: 10}
	cell := model.Cell{ID: "blind-cell", LabelMode: "blind", Budget: budget}
	gateway, proxy, client := newHTTPSBoundaryFixture(t, target, budget, cell, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000})
	defer proxy.Close()
	request := func(method string) *http.Response {
		r, err := http.NewRequest(method, target.URL+"/fixture", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Proxy-Authorization", "BotRange "+cell.ID)
		r.Header.Set("X-BotRange-Cell", cell.ID)
		r.Header.Set("X-BotRange-Declared-Run", "must-not-leak-for-blind-cell")
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	get := request(http.MethodGet)
	get.Body.Close()
	if get.StatusCode != http.StatusOK || get.ProtoMajor != 2 {
		t.Fatalf("GET status=%d worker_protocol=%s", get.StatusCode, get.Proto)
	}
	if provenance := get.Header.Get("X-BotRange-Egress-Provenance"); !strings.Contains(provenance, "worker_tls_terminated_by=egress-boundary") || !strings.Contains(provenance, "target_connection_origin=egress-boundary") || !strings.Contains(provenance, "worker_transport_fingerprint=unavailable") {
		t.Fatalf("HTTPS provenance=%q", provenance)
	}
	firstMutation := request(http.MethodPost)
	firstMutation.Body.Close()
	if firstMutation.StatusCode != http.StatusOK {
		t.Fatalf("first mutation status=%d", firstMutation.StatusCode)
	}
	secondMutation := request(http.MethodPost)
	secondMutation.Body.Close()
	if secondMutation.StatusCode != http.StatusForbidden || secondMutation.Header.Get("X-BotRange-Egress-Denial") != "budget" {
		t.Fatalf("second mutation status=%d denial=%q", secondMutation.StatusCode, secondMutation.Header.Get("X-BotRange-Egress-Denial"))
	}
	if calls.Load() != 2 {
		t.Fatalf("target calls=%d", calls.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(leaked) != 0 {
		t.Fatalf("blind labels leaked over HTTPS: %v", leaked)
	}
	for _, protocol := range protocols {
		if protocol != "HTTP/2.0" {
			t.Fatalf("target protocol=%q", protocol)
		}
	}
	requests, _, mutations, active, _ := gateway.tracker.Snapshot(cell.ID)
	if requests != 2 || mutations != 1 || active != 0 {
		t.Fatalf("per-request accounting requests=%d mutations=%d active=%d", requests, mutations, active)
	}
}

func TestR1GatewayTransportUsesPinnedBrowserLikeTLSAndHTTP2Profile(t *testing.T) {
	type clientHelloSnapshot struct {
		cipherSuites []uint16
		curves       []tls.CurveID
		protocols    []string
	}
	type targetRequestSnapshot struct {
		protocol string
		headers  http.Header
	}
	hellos := make(chan clientHelloSnapshot, 1)
	requests := make(chan targetRequestSnapshot, 1)
	seedServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	serverCertificate := seedServer.TLS.Certificates[0]
	rootCertificate := seedServer.Certificate()
	seedServer.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	targetURL := "https://" + listener.Addr().String()
	var capturedConnection *decryptedCaptureConn
	targetHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- targetRequestSnapshot{protocol: r.Proto, headers: r.Header.Clone()}
		w.WriteHeader(http.StatusNoContent)
	})
	targetTLS := &tls.Config{
		Certificates: []tls.Certificate{serverCertificate},
		NextProtos:   []string{"h2"},
		MinVersion:   tls.VersionTLS12,
		GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			hellos <- clientHelloSnapshot{
				cipherSuites: append([]uint16(nil), info.CipherSuites...),
				curves:       append([]tls.CurveID(nil), info.SupportedCurves...),
				protocols:    append([]string(nil), info.SupportedProtos...),
			}
			return nil, nil
		},
	}
	serverErrors := make(chan error, 1)
	go func() {
		raw, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErrors <- acceptErr
			return
		}
		capture := &decryptedCaptureConn{Conn: tls.Server(raw, targetTLS)}
		capturedConnection = capture
		server := &http2.Server{}
		server.ServeConn(capture, &http2.ServeConnOpts{Handler: targetHandler})
		serverErrors <- nil
	}()
	budget := model.Budget{Requests: 3, Bytes: 10000, Mutations: 0, Concurrency: 1, RatePerSec: 3, TimeoutSec: 10}
	cell := model.Cell{ID: "r1-transport-cell", Runtime: "R1", LabelMode: "blind", Budget: budget}
	gateway, proxy, client := newHTTPSBoundaryFixtureForURL(t, targetURL, rootCertificate, budget, cell, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, nil)
	defer proxy.Close()
	defer gateway.Close()
	request, err := http.NewRequest(http.MethodGet, targetURL+"/profile", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Proxy-Authorization", "BotRange "+cell.ID)
	request.Header.Set("X-BotRange-Cell", cell.ID)
	request.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36")
	request.Header.Set("Sec-CH-UA", `"Chromium";v="150", "Not-A.Brand";v="99"`)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status=%d", response.StatusCode)
	}
	if response.Header.Get("X-BotRange-Egress-Transport-Subject") != "egress-r1-transport-driver" || response.Header.Get("X-BotRange-Egress-Transport-Profile") != r1TransportProfile {
		t.Fatalf("R1 egress profile headers=%v", response.Header)
	}
	provenance := response.Header.Get("X-BotRange-Egress-Provenance")
	if !strings.Contains(provenance, "target_connection_subject=egress-r1-transport-driver") || !strings.Contains(provenance, "worker_transport_fingerprint=unavailable") {
		t.Fatalf("R1 provenance=%q", provenance)
	}
	var hello clientHelloSnapshot
	select {
	case hello = <-hellos:
	case <-time.After(3 * time.Second):
		t.Fatal("target did not observe R1 ClientHello")
	}
	if len(hello.cipherSuites) < 15 {
		t.Fatalf("R1 ClientHello cipher suite count=%d", len(hello.cipherSuites))
	}
	if len(hello.protocols) < 2 || hello.protocols[0] != "h2" || hello.protocols[1] != "http/1.1" {
		t.Fatalf("R1 ALPN order=%v", hello.protocols)
	}
	if !slices.Contains(hello.curves, tls.X25519MLKEM768) {
		t.Fatalf("R1 ClientHello curves=%v", hello.curves)
	}
	var observed targetRequestSnapshot
	select {
	case observed = <-requests:
	case <-time.After(3 * time.Second):
		t.Fatal("target did not observe R1 request")
	}
	if observed.protocol != "HTTP/2.0" || !strings.Contains(observed.headers.Get("User-Agent"), "Chrome/150.0.0.0") {
		t.Fatalf("target R1 protocol=%q headers=%v", observed.protocol, observed.headers)
	}
	for key := range observed.headers {
		if strings.EqualFold(key, "Proxy-Authorization") || strings.HasPrefix(strings.ToLower(key), "x-botrange-") {
			t.Fatalf("R1 control label leaked to target: %s", key)
		}
	}
	if capturedConnection == nil {
		t.Fatal("target did not retain its decrypted HTTP/2 observation")
	}
	settings, pseudoHeaders, parseErr := parseClientHTTP2Fingerprint(capturedConnection.Snapshot())
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	wantSettings := []string{"1=65536", "2=0", "4=6291456", "6=262144"}
	wantPseudoHeaders := []string{":method", ":authority", ":scheme", ":path"}
	if !slices.Equal(settings, wantSettings) || !slices.Equal(pseudoHeaders, wantPseudoHeaders) {
		t.Fatalf("target-observed HTTP/2 fingerprint settings=%v pseudo_headers=%v", settings, pseudoHeaders)
	}
}

func parseClientHTTP2Fingerprint(data []byte) ([]string, []string, error) {
	if !bytes.HasPrefix(data, []byte(http2.ClientPreface)) {
		return nil, nil, errors.New("target capture omitted the HTTP/2 client preface")
	}
	framer := http2.NewFramer(io.Discard, bytes.NewReader(data[len(http2.ClientPreface):]))
	settings := []string{}
	pseudoHeaders := []string{}
	var headerBlock bytes.Buffer
	streamID := uint32(0)
	for {
		frame, err := framer.ReadFrame()
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("parse target-observed HTTP/2 frame: %w", err)
		}
		switch typed := frame.(type) {
		case *http2.SettingsFrame:
			if typed.IsAck() || len(settings) > 0 {
				continue
			}
			if err := typed.ForeachSetting(func(setting http2.Setting) error {
				settings = append(settings, fmt.Sprintf("%d=%d", setting.ID, setting.Val))
				return nil
			}); err != nil {
				return nil, nil, err
			}
		case *http2.HeadersFrame:
			if streamID == 0 {
				streamID = typed.StreamID
				headerBlock.Write(typed.HeaderBlockFragment())
				if typed.HeadersEnded() {
					pseudoHeaders = decodePseudoHeaderOrder(headerBlock.Bytes())
				}
			}
		case *http2.ContinuationFrame:
			if streamID != 0 && typed.StreamID == streamID && len(pseudoHeaders) == 0 {
				headerBlock.Write(typed.HeaderBlockFragment())
				if typed.HeadersEnded() {
					pseudoHeaders = decodePseudoHeaderOrder(headerBlock.Bytes())
				}
			}
		}
	}
	if len(settings) == 0 || len(pseudoHeaders) == 0 {
		return nil, nil, errors.New("target capture omitted HTTP/2 settings or request pseudo-headers")
	}
	return settings, pseudoHeaders, nil
}

func decodePseudoHeaderOrder(block []byte) []string {
	values := []string{}
	decoder := hpack.NewDecoder(4096, func(field hpack.HeaderField) {
		if strings.HasPrefix(field.Name, ":") {
			values = append(values, field.Name)
		}
	})
	_, _ = decoder.Write(block)
	return values
}

func TestGatewayHTTPSBoundaryAllowsObserveGETAndForbidsPOST(t *testing.T) {
	var calls atomic.Int32
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()
	budget := model.Budget{Requests: 2, Bytes: 4096, Mutations: 0, Concurrency: 1, RatePerSec: 2, TimeoutSec: 10}
	cell := model.Cell{ID: "observe-cell", LabelMode: "blind", Budget: budget}
	_, proxy, client := newHTTPSBoundaryFixture(t, target, budget, cell, model.HealthGuard{})
	defer proxy.Close()
	for _, test := range []struct {
		method string
		status int
	}{
		{method: http.MethodGet, status: http.StatusNoContent},
		{method: http.MethodPost, status: http.StatusForbidden},
	} {
		request, _ := http.NewRequest(test.method, target.URL+"/observe", nil)
		request.Header.Set("Proxy-Authorization", "BotRange "+cell.ID)
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != test.status {
			t.Fatalf("%s status=%d want=%d", test.method, response.StatusCode, test.status)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("forbidden POST reached target: calls=%d", calls.Load())
	}
}

func TestGatewayHTTPSBoundaryHealthGuardStopsAfter429Or5xx(t *testing.T) {
	for _, fixtureStatus := range []int{http.StatusTooManyRequests, http.StatusInternalServerError} {
		t.Run(http.StatusText(fixtureStatus), func(t *testing.T) {
			var calls atomic.Int32
			target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(fixtureStatus)
			}))
			target.EnableHTTP2 = true
			target.StartTLS()
			defer target.Close()
			budget := model.Budget{Requests: 3, Bytes: 10000, Mutations: 1, Concurrency: 2, RatePerSec: 3, TimeoutSec: 10}
			cell := model.Cell{ID: "cell", LabelMode: "blind", Budget: budget}
			health := model.HealthGuard{MaxRateLimits: 1, MaxServerErrors: 1}
			_, proxy, client := newHTTPSBoundaryFixture(t, target, budget, cell, health)
			defer proxy.Close()
			for index, want := range []int{fixtureStatus, http.StatusForbidden} {
				request, _ := http.NewRequest(http.MethodGet, target.URL+"/health-guard", nil)
				request.Header.Set("Proxy-Authorization", "BotRange "+cell.ID)
				response, err := client.Do(request)
				if err != nil {
					t.Fatal(err)
				}
				response.Body.Close()
				if response.StatusCode != want {
					t.Fatalf("request %d status=%d want=%d", index+1, response.StatusCode, want)
				}
			}
			if calls.Load() != 1 {
				t.Fatalf("health guard allowed %d target calls", calls.Load())
			}
		})
	}
}

func TestGatewayHTTPSBoundaryBindsBrowserIdentityOnFirstDecryptedRequest(t *testing.T) {
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()
	budget := model.Budget{Requests: 2, Bytes: 4096, Mutations: 1, Concurrency: 1, RatePerSec: 2, TimeoutSec: 10}
	cell := model.Cell{ID: "browser-cell", LabelMode: "blind", Budget: budget}
	_, proxy, client := newHTTPSBoundaryFixture(t, target, budget, cell, model.HealthGuard{})
	defer proxy.Close()
	transport := client.Transport.(*http.Transport)
	transport.ProxyConnectHeader = nil
	request, _ := http.NewRequest(http.MethodGet, target.URL+"/browser", nil)
	request.Header.Set("X-BotRange-Cell", cell.ID)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent || response.ProtoMajor != 2 {
		t.Fatalf("status=%d protocol=%s", response.StatusCode, response.Proto)
	}
}

func TestGatewayHTTPSBoundaryRejectsRedirectOutsideVerifiedAuthority(t *testing.T) {
	var escapeCalls atomic.Int32
	escape := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		escapeCalls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	escape.EnableHTTP2 = true
	escape.StartTLS()
	defer escape.Close()
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, escape.URL+"/escaped", http.StatusFound)
	}))
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()
	budget := model.Budget{Requests: 3, Bytes: 4096, Mutations: 1, Concurrency: 1, RatePerSec: 3, TimeoutSec: 10}
	cell := model.Cell{ID: "cell", LabelMode: "blind", Budget: budget}
	_, proxy, client := newHTTPSBoundaryFixture(t, target, budget, cell, model.HealthGuard{})
	defer proxy.Close()
	client.CheckRedirect = nil
	request, _ := http.NewRequest(http.MethodGet, target.URL+"/redirect", nil)
	request.Header.Set("Proxy-Authorization", "BotRange "+cell.ID)
	response, err := client.Do(request)
	if response != nil {
		response.Body.Close()
	}
	if err == nil {
		t.Fatalf("out-of-scope HTTPS redirect unexpectedly returned status %d", response.StatusCode)
	}
	if escapeCalls.Load() != 0 {
		t.Fatalf("out-of-scope redirect reached escape fixture %d times", escapeCalls.Load())
	}
}

func TestGatewayHTTPSBoundaryEnforcesCellConcurrencyAcrossHTTP2Streams(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var calls atomic.Int32
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			started <- struct{}{}
			<-release
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()
	aggregate := model.Budget{Requests: 4, Bytes: 4096, Mutations: 1, Concurrency: 2, RatePerSec: 4, TimeoutSec: 10}
	cellBudget := aggregate
	cellBudget.Concurrency = 1
	cell := model.Cell{ID: "cell", LabelMode: "blind", Budget: cellBudget}
	_, proxy, client := newHTTPSBoundaryFixture(t, target, aggregate, cell, model.HealthGuard{})
	defer proxy.Close()
	firstDone := make(chan *http.Response, 1)
	firstErr := make(chan error, 1)
	go func() {
		request, _ := http.NewRequest(http.MethodGet, target.URL+"/first", nil)
		request.Header.Set("Proxy-Authorization", "BotRange "+cell.ID)
		response, err := client.Do(request)
		if err != nil {
			firstErr <- err
			return
		}
		firstDone <- response
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first HTTP/2 stream did not reach target")
	}
	secondRequest, _ := http.NewRequest(http.MethodGet, target.URL+"/second", nil)
	secondRequest.Header.Set("Proxy-Authorization", "BotRange "+cell.ID)
	second, err := client.Do(secondRequest)
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	second.Body.Close()
	if second.StatusCode != http.StatusForbidden || second.Header.Get("X-BotRange-Egress-Denial") != "budget" || second.ProtoMajor != 2 {
		close(release)
		t.Fatalf("second status=%d denial=%q protocol=%s", second.StatusCode, second.Header.Get("X-BotRange-Egress-Denial"), second.Proto)
	}
	close(release)
	select {
	case err := <-firstErr:
		t.Fatal(err)
	case first := <-firstDone:
		first.Body.Close()
		if first.StatusCode != http.StatusNoContent {
			t.Fatalf("first status=%d", first.StatusCode)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first HTTP/2 stream did not complete")
	}
	if calls.Load() != 1 {
		t.Fatalf("concurrency overflow reached target: calls=%d", calls.Load())
	}
}

func TestGatewayHTTPSBoundaryChainsApprovedProxyAfterEnforcement(t *testing.T) {
	var targetCalls atomic.Int32
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetCalls.Add(1)
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-BotRange-Cell") != "" {
			t.Error("control identity reached TLS target")
		}
		_, _ = w.Write([]byte("proxied-tls"))
	}))
	target.StartTLS()
	defer target.Close()
	var proxyCalls atomic.Int32
	upstreamProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyCalls.Add(1)
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-BotRange-Cell") != "" {
			t.Error("control identity reached approved upstream proxy")
		}
		destination, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, "fixture proxy dial failed", http.StatusBadGateway)
			return
		}
		defer destination.Close()
		client, buffer, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		_, _ = buffer.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = buffer.Flush()
		go func() { _, _ = io.Copy(destination, client) }()
		_, _ = io.Copy(client, destination)
	}))
	defer upstreamProxy.Close()
	budget := model.Budget{Requests: 2, Bytes: 4096, Mutations: 1, Concurrency: 1, RatePerSec: 2, TimeoutSec: 10}
	cell := model.Cell{ID: "cell", Runtime: "R1", LabelMode: "blind", Budget: budget}
	upstream := &model.UpstreamProxyConfig{URL: upstreamProxy.URL, Approved: true}
	_, proxy, client := newHTTPSBoundaryFixtureWithUpstream(t, target, budget, cell, model.HealthGuard{}, upstream)
	defer proxy.Close()
	request, _ := http.NewRequest(http.MethodGet, target.URL+"/fixture", nil)
	request.Header.Set("Proxy-Authorization", "BotRange "+cell.ID)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || string(body) != "proxied-tls" {
		t.Fatalf("status=%d body=%q", response.StatusCode, body)
	}
	provenance := response.Header.Get("X-BotRange-Egress-Provenance")
	if !strings.Contains(provenance, "worker_tls_terminated_by=egress-boundary") || !strings.Contains(provenance, "upstream_proxy=true") || !strings.Contains(provenance, "target_connection_profile="+r1TransportProfile) {
		t.Fatalf("provenance=%q", provenance)
	}
	if proxyCalls.Load() != 1 || targetCalls.Load() != 1 {
		t.Fatalf("proxy_calls=%d target_calls=%d", proxyCalls.Load(), targetCalls.Load())
	}
}

func newHTTPSBoundaryFixture(t *testing.T, target *httptest.Server, budget model.Budget, cell model.Cell, health model.HealthGuard) (*Gateway, *httptest.Server, *http.Client) {
	return newHTTPSBoundaryFixtureWithUpstream(t, target, budget, cell, health, nil)
}

func newHTTPSBoundaryFixtureWithUpstream(t *testing.T, target *httptest.Server, budget model.Budget, cell model.Cell, health model.HealthGuard, upstream *model.UpstreamProxyConfig) (*Gateway, *httptest.Server, *http.Client) {
	t.Helper()
	return newHTTPSBoundaryFixtureForURL(t, target.URL, target.Certificate(), budget, cell, health, upstream)
}

func newHTTPSBoundaryFixtureForURL(t *testing.T, targetURL string, targetCertificate *x509.Certificate, budget model.Budget, cell model.Cell, health model.HealthGuard, upstream *model.UpstreamProxyConfig) (*Gateway, *httptest.Server, *http.Client) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	files, err := tlsboundary.Generate(dir, targetURL, false)
	if err != nil {
		t.Fatal(err)
	}
	targetRoots := x509.NewCertPool()
	targetRoots.AddCert(targetCertificate)
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: targetURL}, budget, []model.Cell{cell}, health, upstream, slog.New(slog.NewTextHandler(io.Discard, nil)), WithTLSBoundaryFiles(files.CACertificatePath, files.CAPrivateKeyPath, files.ServerPrivateKeyPath), WithTargetTLSRoots(targetRoots))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	proxyURL, _ := url.Parse(proxy.URL)
	workerRoots := x509.NewCertPool()
	caPEM, err := os.ReadFile(files.CACertificatePath)
	if err != nil || !workerRoots.AppendCertsFromPEM(caPEM) {
		t.Fatal("load worker boundary CA")
	}
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: workerRoots, MinVersion: tls.VersionTLS12}, ProxyConnectHeader: http.Header{"Proxy-Authorization": {"BotRange " + cell.ID}}}
	client := &http.Client{Transport: transport, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(transport.CloseIdleConnections)
	return gateway, proxy, client
}

func TestGatewayRejectsIndeterminateRequestBodyBeforeUpstream(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	budget := model.Budget{Requests: 2, Bytes: 10000, Mutations: 2, Concurrency: 1, RatePerSec: 2, TimeoutSec: 10}
	cell := model.Cell{ID: "cell", Budget: budget}
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: upstream.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	request, _ := http.NewRequest(http.MethodPost, upstream.URL, io.NopCloser(strings.NewReader("fixture")))
	request.ContentLength = -1
	request.Header.Set("Proxy-Authorization", "BotRange cell")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusForbidden || response.Header.Get("X-BotRange-Egress-Denial") != "scope" {
		t.Fatalf("status=%d denial=%q", response.StatusCode, response.Header.Get("X-BotRange-Egress-Denial"))
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("indeterminate body reached upstream %d times", upstreamCalls.Load())
	}
}

func TestGatewayRejectsConflictingLengthAndTransferEncoding(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	budget := model.Budget{Requests: 2, Bytes: 10000, Mutations: 2, Concurrency: 1, RatePerSec: 2, TimeoutSec: 10}
	cell := model.Cell{ID: "cell", Budget: budget}
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: upstream.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	proxyAddress := strings.TrimPrefix(proxy.URL, "http://")
	connection, err := net.Dial("tcp", proxyAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	raw := "POST " + upstream.URL + "/ HTTP/1.1\r\nHost: " + strings.TrimPrefix(upstream.URL, "http://") + "\r\nProxy-Authorization: BotRange cell\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"
	if _, err := io.WriteString(connection, raw); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(connection), nil)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode < 400 {
		t.Fatalf("conflicting framing accepted with status %d", response.StatusCode)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("conflicting framing reached upstream %d times", upstreamCalls.Load())
	}
}

func TestGatewayRejectsBroaderAmbiguousRequestFraming(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	budget := model.Budget{Requests: 8, Bytes: 10000, Mutations: 8, Concurrency: 1, RatePerSec: 10, TimeoutSec: 10}
	cell := model.Cell{ID: "cell", Budget: budget}
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: upstream.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	host := strings.TrimPrefix(upstream.URL, "http://")
	cases := map[string]string{
		"different-content-lengths":   "Content-Length: 4\r\nContent-Length: 5\r\n\r\nhello",
		"unsupported-transfer-coding": "Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
		"folded-transfer-coding":      "Transfer-Encoding:\r\n chunked\r\n\r\n0\r\n\r\n",
		"invalid-content-length":      "Content-Length: +4\r\n\r\ntest",
	}
	for name, framing := range cases {
		t.Run(name, func(t *testing.T) {
			connection, err := net.Dial("tcp", strings.TrimPrefix(proxy.URL, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Close()
			_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
			raw := "POST " + upstream.URL + "/ HTTP/1.1\r\nHost: " + host + "\r\nProxy-Authorization: BotRange cell\r\nConnection: close\r\n" + framing
			if _, err := io.WriteString(connection, raw); err != nil {
				t.Fatal(err)
			}
			response, readErr := http.ReadResponse(bufio.NewReader(connection), nil)
			if readErr == nil {
				response.Body.Close()
				if response.StatusCode < 400 {
					t.Fatalf("ambiguous framing accepted with status %d", response.StatusCode)
				}
			}
		})
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("ambiguous framing reached upstream %d times", upstreamCalls.Load())
	}
}

func TestGatewayRejectsKnownResponseLargerThanBudgetBeforeBodyWrite(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 128)))
	}))
	defer upstream.Close()
	budget := model.Budget{Requests: 2, Bytes: 64, Mutations: 1, Concurrency: 1, RatePerSec: 2, TimeoutSec: 10}
	cell := model.Cell{ID: "cell", Budget: budget}
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: upstream.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	request, _ := http.NewRequest(http.MethodGet, upstream.URL, nil)
	request.Header.Set("Proxy-Authorization", "BotRange cell")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusForbidden || response.Header.Get("X-BotRange-Egress-Denial") != "budget" {
		t.Fatalf("status=%d denial=%q", response.StatusCode, response.Header.Get("X-BotRange-Egress-Denial"))
	}
}

func TestGatewayAcceptsBrowserCellHeaderAndStripsIt(t *testing.T) {
	var leaked string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("X-BotRange-Cell")
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	budget := model.Budget{Requests: 2, Bytes: 10000, Mutations: 1, Concurrency: 1, RatePerSec: 2, TimeoutSec: 10}
	cell := model.Cell{ID: "browser-cell", Budget: budget}
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: upstream.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	request, _ := http.NewRequest(http.MethodGet, upstream.URL, nil)
	request.Header.Set("X-BotRange-Cell", "browser-cell")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", response.StatusCode)
	}
	if leaked != "" {
		t.Fatalf("gateway identity header leaked upstream: %q", leaked)
	}
}

func TestGatewayHealthGuardKillsSubsequentTraffic(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }))
	defer upstream.Close()
	budget := model.Budget{Requests: 3, Bytes: 10000, Mutations: 1, Concurrency: 1, RatePerSec: 3, TimeoutSec: 10}
	cell := model.Cell{ID: "cell", Budget: budget}
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: upstream.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 1, MaxLatencyMs: 1000}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	request := func() *http.Response {
		r, _ := http.NewRequest(http.MethodGet, upstream.URL, nil)
		r.Header.Set("Proxy-Authorization", "BotRange cell")
		response, requestErr := client.Do(r)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		return response
	}
	first := request()
	first.Body.Close()
	if first.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("first status=%d", first.StatusCode)
	}
	second := request()
	second.Body.Close()
	if second.StatusCode != http.StatusForbidden || second.Header.Get("X-BotRange-Egress-Denial") != "health-kill" {
		t.Fatalf("second status=%d denial=%q", second.StatusCode, second.Header.Get("X-BotRange-Egress-Denial"))
	}
}

func TestGatewayScopesDetectorPollingSeparatelyAndChargesBudgets(t *testing.T) {
	targetCalls := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetCalls++
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	detectorCalls := 0
	detector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		detectorCalls++
		if r.URL.Path != "/api/organizations/00000000-0000-0000-0000-000000000001/detections" {
			t.Errorf("unexpected detector path %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Errorf("detector authorization was not forwarded")
		}
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-BotRange-Cell") != "" {
			t.Errorf("gateway control identity leaked to detector endpoint")
		}
		http.Error(w, "fixture failure", http.StatusServiceUnavailable)
	}))
	defer detector.Close()
	budget := model.Budget{Requests: 3, Bytes: 10000, Mutations: 0, Concurrency: 1, RatePerSec: 10, TimeoutSec: 10}
	cell := model.Cell{ID: "cell", Runtime: "R1", LabelMode: "blind", Budget: budget}
	endpoint := detector.URL + "/api/organizations/00000000-0000-0000-0000-000000000001/detections"
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: target.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 1, MaxRateLimits: 1, MaxLatencyMs: 1000}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), WithDetectorEndpoint(endpoint))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	poll, _ := http.NewRequest(http.MethodGet, endpoint+"?page=1", nil)
	poll.Header.Set("Proxy-Authorization", "BotRange cell")
	poll.Header.Set("X-BotRange-Cell", "cell")
	poll.Header.Set("Authorization", "Bearer fixture-token")
	response, err := client.Do(poll)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable || !strings.Contains(response.Header.Get("X-BotRange-Egress-Provenance"), "detector_request=true") {
		t.Fatalf("detector response status=%d provenance=%q", response.StatusCode, response.Header.Get("X-BotRange-Egress-Provenance"))
	}

	request, _ := http.NewRequest(http.MethodGet, target.URL+"/", nil)
	request.Header.Set("Proxy-Authorization", "BotRange cell")
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("detector 503 incorrectly tripped target health guard: %d", response.StatusCode)
	}

	escape, _ := http.NewRequest(http.MethodGet, detector.URL+"/not-the-configured-endpoint", nil)
	escape.Header.Set("Proxy-Authorization", "BotRange cell")
	response, err = client.Do(escape)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden || response.Header.Get("X-BotRange-Egress-Denial") != "scope" {
		t.Fatalf("detector path escape status=%d denial=%q", response.StatusCode, response.Header.Get("X-BotRange-Egress-Denial"))
	}
	if detectorCalls != 1 || targetCalls != 1 {
		t.Fatalf("scope escape reached a fixture: detector=%d target=%d", detectorCalls, targetCalls)
	}
	requests, _, _, _, _ := gateway.tracker.Snapshot("cell")
	if requests != 3 {
		t.Fatalf("detector polls and rejected path must spend request budget, got %d", requests)
	}
}

func TestDetectorEndpointModeKeepsLocalFixturePrivateAndDistinctVendorPublic(t *testing.T) {
	localTarget, _ := url.Parse("http://reference:8080")
	localDetector, _ := url.Parse("http://reference:8080/api/organizations/id/detections")
	if got := detectorEndpointMode(localTarget, localDetector, model.TargetLocal); got != model.TargetLocal {
		t.Fatalf("same-host local detector mode=%q", got)
	}
	publicDetector, _ := url.Parse("https://api.webdecoy.example/api/organizations/id/detections")
	if got := detectorEndpointMode(localTarget, publicDetector, model.TargetLocal); got != model.TargetExternal {
		t.Fatalf("distinct vendor detector mode=%q", got)
	}
	externalTarget, _ := url.Parse("https://owned.example")
	if got := detectorEndpointMode(externalTarget, externalTarget, model.TargetExternal); got != model.TargetExternal {
		t.Fatalf("external detector mode=%q", got)
	}
}

func TestPinnedTargetAddressesAreLimitedToLocalGatewayPolicy(t *testing.T) {
	budget := model.Budget{Requests: 1, Bytes: 4096, Mutations: 0, Concurrency: 1, RatePerSec: 1, TimeoutSec: 10}
	cell := model.Cell{ID: "cell", Budget: budget}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://reference:8080"}, budget, []model.Cell{cell}, model.HealthGuard{}, nil, logger, WithPinnedTargetAddresses([]string{"10.88.0.7"})); err != nil {
		t.Fatalf("local pinned gateway rejected: %v", err)
	}
	if _, err := New(model.TargetConfig{Mode: model.TargetExternal, BaseURL: "https://owned.example"}, budget, []model.Cell{cell}, model.HealthGuard{}, nil, logger, WithPinnedTargetAddresses([]string{"8.8.8.8"})); err == nil {
		t.Fatal("external gateway accepted an orchestrator-pinned address")
	}
}

func TestSameOriginIgnoresDefaultPortButNotHostSchemeOrOtherPorts(t *testing.T) {
	parse := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	configured := parse("https://api.webdecoy.example/mcp/v1/properties/id/detections")
	// A CONNECT authority always carries its port.
	if !sameOrigin(&url.URL{Scheme: "https", Host: "api.webdecoy.example:443"}, configured) {
		t.Fatal("CONNECT authority with the default port did not match the configured detector")
	}
	for _, other := range []string{"https://api.webdecoy.example:8443", "http://api.webdecoy.example", "https://evil.example:443", "https://api.webdecoy.example.evil.example"} {
		if sameOrigin(parse(other), configured) {
			t.Fatalf("%s matched the configured detector origin", other)
		}
	}
	if sameOrigin(nil, configured) {
		t.Fatal("nil origin matched")
	}
}
