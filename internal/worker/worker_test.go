package worker

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/webdecoy/botrange/internal/egress"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/reference"
)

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
	gateway, err := egress.New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: target.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 3, MaxLatencyMs: 1000}, slog.New(slog.NewTextHandler(io.Discard, nil)))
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
	gateway, err := egress.New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: target.URL}, budget, []model.Cell{cell}, model.HealthGuard{MaxServerErrors: 3, MaxRateLimits: 20, MaxLatencyMs: 1000}, log)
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
	cfg := model.Config{Detector: model.DetectorConfig{Adapter: "reference-response"}, Evidence: model.EvidenceConfig{PrivateKeyFile: keyPath, RedactHeaders: []string{"proxy-authorization"}}}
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
