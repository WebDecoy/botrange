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
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: upstream.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, slog.New(slog.NewTextHandler(io.Discard, nil)))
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

func TestGatewayRejectsIndeterminateRequestBodyBeforeUpstream(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	budget := model.Budget{Requests: 2, Bytes: 10000, Mutations: 2, Concurrency: 1, RatePerSec: 2, TimeoutSec: 10}
	cell := model.Cell{ID: "cell", Budget: budget}
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: upstream.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, slog.New(slog.NewTextHandler(io.Discard, nil)))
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
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: upstream.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, slog.New(slog.NewTextHandler(io.Discard, nil)))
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

func TestGatewayRejectsKnownResponseLargerThanBudgetBeforeBodyWrite(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 128)))
	}))
	defer upstream.Close()
	budget := model.Budget{Requests: 2, Bytes: 64, Mutations: 1, Concurrency: 1, RatePerSec: 2, TimeoutSec: 10}
	cell := model.Cell{ID: "cell", Budget: budget}
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: upstream.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, slog.New(slog.NewTextHandler(io.Discard, nil)))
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
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: upstream.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, slog.New(slog.NewTextHandler(io.Discard, nil)))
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
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: upstream.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 1, MaxLatencyMs: 1000}, slog.New(slog.NewTextHandler(io.Discard, nil)))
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
