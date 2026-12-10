package egress

import (
	"bufio"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/model"
)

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

func TestGatewayChainsCONNECTToPinnedDestination(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	targetDone := make(chan error, 1)
	go func() {
		connection, acceptErr := target.Accept()
		if acceptErr != nil {
			targetDone <- acceptErr
			return
		}
		defer connection.Close()
		payload := make([]byte, 4)
		if _, readErr := io.ReadFull(connection, payload); readErr != nil {
			targetDone <- readErr
			return
		}
		_, writeErr := connection.Write(payload)
		targetDone <- writeErr
	}()
	proxyTarget := make(chan string, 1)
	upstreamProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		proxyTarget <- r.Host
		destination, dialErr := net.Dial("tcp", r.Host)
		if dialErr != nil {
			http.Error(w, "dial failed", http.StatusBadGateway)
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
	targetURL := "https://localhost:" + strings.Split(target.Addr().String(), ":")[1]
	budget := model.Budget{Requests: 1, Bytes: 8, Mutations: 1, Concurrency: 1, RatePerSec: 1, TimeoutSec: 10}
	cell := model.Cell{ID: "cell", Budget: budget}
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: targetURL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, &model.UpstreamProxyConfig{URL: upstreamProxy.URL, Approved: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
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
	if _, err := io.WriteString(connection, "CONNECT "+strings.TrimPrefix(targetURL, "https://")+" HTTP/1.1\r\nHost: "+strings.TrimPrefix(targetURL, "https://")+"\r\nProxy-Authorization: BotRange cell\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(connection)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status=%d", response.StatusCode)
	}
	if _, err := connection.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(reader, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo=%q", echo)
	}
	if err := <-targetDone; err != nil {
		t.Fatal(err)
	}
	select {
	case value := <-proxyTarget:
		if strings.Contains(value, "localhost") || net.ParseIP(strings.Split(value, ":")[0]) == nil {
			t.Fatalf("upstream CONNECT was not pinned: %q", value)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("upstream proxy did not receive CONNECT")
	}
}

func TestGatewayCONNECTAccountsBothDirections(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverDone <- acceptErr
			return
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
		payload := make([]byte, 4)
		if _, readErr := io.ReadFull(connection, payload); readErr != nil {
			serverDone <- readErr
			return
		}
		_, writeErr := connection.Write(payload)
		serverDone <- writeErr
	}()
	budget := model.Budget{Requests: 1, Bytes: 8, Mutations: 1, Concurrency: 1, RatePerSec: 1, TimeoutSec: 10}
	cell := model.Cell{ID: "cell", Budget: budget}
	targetURL := "https://" + listener.Addr().String()
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: targetURL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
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
	if _, err := io.WriteString(connection, "CONNECT "+listener.Addr().String()+" HTTP/1.1\r\nHost: "+listener.Addr().String()+"\r\nProxy-Authorization: BotRange cell\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(connection)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status=%d", response.StatusCode)
	}
	if _, err := connection.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(reader, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo=%q", echo)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
	requests, bytesUsed, _, _, ok := gateway.tracker.Snapshot("cell")
	if !ok || requests != 1 || bytesUsed != 8 {
		t.Fatalf("requests=%d bytes=%d ok=%v", requests, bytesUsed, ok)
	}
}

func TestGatewayCONNECTStopsChunkBeforeByteCapIsExceeded(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	received := make(chan int, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			received <- -1
			return
		}
		defer connection.Close()
		_ = connection.SetReadDeadline(time.Now().Add(5 * time.Second))
		buffer := make([]byte, 32)
		count, _ := connection.Read(buffer)
		received <- count
	}()
	budget := model.Budget{Requests: 1, Bytes: 4, Mutations: 1, Concurrency: 1, RatePerSec: 1, TimeoutSec: 10}
	cell := model.Cell{ID: "cell", Budget: budget}
	targetURL := "https://" + listener.Addr().String()
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: targetURL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	connection, err := net.Dial("tcp", strings.TrimPrefix(proxy.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(connection, "CONNECT "+listener.Addr().String()+" HTTP/1.1\r\nHost: "+listener.Addr().String()+"\r\nProxy-Authorization: BotRange cell\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(connection)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status=%d", response.StatusCode)
	}
	if _, err := connection.Write([]byte("excess")); err != nil {
		t.Fatal(err)
	}
	_ = connection.Close()
	if count := <-received; count != 0 {
		t.Fatalf("over-budget tunnel forwarded %d bytes", count)
	}
	_, bytesUsed, _, _, _ := gateway.tracker.Snapshot("cell")
	if bytesUsed != 0 {
		t.Fatalf("rejected over-budget chunk charged %d bytes", bytesUsed)
	}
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
