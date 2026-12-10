package egress

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"sync/atomic"
	"time"

	"github.com/webdecoy/botrange/internal/model"
)

const PerformanceSchema = "egress-performance.v1"

type PerformanceResult struct {
	Schema                  string  `json:"schema"`
	Fixture                 string  `json:"fixture"`
	Samples                 int     `json:"samples"`
	WarmupSamples           int     `json:"warmup_samples"`
	DirectMedianMillis      float64 `json:"direct_median_millis"`
	GatewayMedianMillis     float64 `json:"gateway_median_millis"`
	MedianOverheadMillis    float64 `json:"median_overhead_millis"`
	P95OverheadMillis       float64 `json:"p95_overhead_millis"`
	RequiredMaximumMillis   float64 `json:"required_maximum_millis"`
	Pass                    bool    `json:"pass"`
	CaptureEnabled          bool    `json:"capture_enabled"`
	DetectorAdapterEnabled  bool    `json:"detector_adapter_enabled"`
	TargetRequests          int     `json:"target_requests"`
	IdentityLeakageObserved bool    `json:"identity_leakage_observed"`
	Limitation              string  `json:"limitation"`
}

func MeasureLocalPerformance(samples int) (PerformanceResult, error) {
	if samples < 20 || samples > 500 {
		return PerformanceResult{}, fmt.Errorf("performance samples must be between 20 and 500")
	}
	const warmup = 10
	var targetRequests atomic.Int64
	var identityLeak atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetRequests.Add(1)
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-BotRange-Cell") != "" {
			identityLeak.Store(true)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	requestLimit := samples + warmup
	budget := model.Budget{Requests: requestLimit, Bytes: 1 << 20, Mutations: 1, Concurrency: 1, RatePerSec: requestLimit, TimeoutSec: 30}
	cell := model.Cell{ID: "performance-fixture", Budget: budget}
	gateway, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: target.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 1, MaxRateLimits: 1, MaxLatencyMs: 1000}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		return PerformanceResult{}, err
	}
	proxy := httptest.NewServer(gateway)
	defer proxy.Close()
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		return PerformanceResult{}, err
	}
	directTransport := &http.Transport{Proxy: nil, DisableCompression: true, MaxIdleConns: 2, MaxIdleConnsPerHost: 2}
	defer directTransport.CloseIdleConnections()
	proxyTransport := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableCompression: true, MaxIdleConns: 2, MaxIdleConnsPerHost: 2}
	defer proxyTransport.CloseIdleConnections()
	directClient := &http.Client{Transport: directTransport, Timeout: 2 * time.Second}
	proxyClient := &http.Client{Transport: proxyTransport, Timeout: 2 * time.Second}

	request := func(client *http.Client, authenticated bool) (time.Duration, error) {
		req, err := http.NewRequest(http.MethodGet, target.URL+"/pass-through", nil)
		if err != nil {
			return 0, err
		}
		if authenticated {
			req.Header.Set("Proxy-Authorization", AuthScheme+" "+cell.ID)
		}
		started := time.Now()
		response, err := client.Do(req)
		elapsed := time.Since(started)
		if err != nil {
			return 0, err
		}
		_, readErr := io.Copy(io.Discard, response.Body)
		closeErr := response.Body.Close()
		if readErr != nil {
			return 0, readErr
		}
		if closeErr != nil {
			return 0, closeErr
		}
		if response.StatusCode != http.StatusNoContent {
			return 0, fmt.Errorf("fixture returned status %d", response.StatusCode)
		}
		if authenticated && response.Header.Get("X-BotRange-Egress-Provenance") == "" {
			return 0, fmt.Errorf("gateway response lacked provenance")
		}
		return elapsed, nil
	}
	for index := 0; index < warmup; index++ {
		if _, err := request(directClient, false); err != nil {
			return PerformanceResult{}, err
		}
		if _, err := request(proxyClient, true); err != nil {
			return PerformanceResult{}, err
		}
	}
	directValues := make([]float64, 0, samples)
	gatewayValues := make([]float64, 0, samples)
	overheads := make([]float64, 0, samples)
	for index := 0; index < samples; index++ {
		var directElapsed, gatewayElapsed time.Duration
		if index%2 == 0 {
			directElapsed, err = request(directClient, false)
			if err == nil {
				gatewayElapsed, err = request(proxyClient, true)
			}
		} else {
			gatewayElapsed, err = request(proxyClient, true)
			if err == nil {
				directElapsed, err = request(directClient, false)
			}
		}
		if err != nil {
			return PerformanceResult{}, err
		}
		directMillis := float64(directElapsed) / float64(time.Millisecond)
		gatewayMillis := float64(gatewayElapsed) / float64(time.Millisecond)
		directValues = append(directValues, directMillis)
		gatewayValues = append(gatewayValues, gatewayMillis)
		overheads = append(overheads, gatewayMillis-directMillis)
	}
	result := PerformanceResult{
		Schema: PerformanceSchema, Fixture: "in-process-loopback-http-pass-through", Samples: samples, WarmupSamples: warmup,
		DirectMedianMillis: percentile(directValues, 0.5), GatewayMedianMillis: percentile(gatewayValues, 0.5), MedianOverheadMillis: percentile(overheads, 0.5), P95OverheadMillis: percentile(overheads, 0.95),
		RequiredMaximumMillis: 5, CaptureEnabled: false, DetectorAdapterEnabled: false, TargetRequests: int(targetRequests.Load()), IdentityLeakageObserved: identityLeak.Load(),
		Limitation: "This bounded same-process loopback fixture measures HTTP pass-through overhead on one host. It is not an external-network, container-boundary or capacity benchmark.",
	}
	result.Pass = result.MedianOverheadMillis < result.RequiredMaximumMillis && !result.IdentityLeakageObserved
	return result, nil
}

func percentile(values []float64, quantile float64) float64 {
	ordered := append([]float64(nil), values...)
	sort.Float64s(ordered)
	index := int(float64(len(ordered)-1) * quantile)
	return ordered[index]
}
