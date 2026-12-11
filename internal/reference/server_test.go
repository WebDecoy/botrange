package reference

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestReferenceDetectorProducesObservedTargetVerdict(t *testing.T) {
	target, err := New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(target.Handler())
	defer server.Close()
	client := server.Client()
	for i := 0; i < 5; i++ {
		request, _ := http.NewRequest(http.MethodGet, server.URL+"/catalog", nil)
		request.Header.Set("User-Agent", "BotRange-test")
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if i == 4 {
			if response.StatusCode != http.StatusTooManyRequests {
				t.Fatalf("status=%d", response.StatusCode)
			}
			if response.Header.Get("X-BotRange-Reference-Action") != "throttle" {
				t.Fatal("missing throttle verdict")
			}
			if response.Header.Get("X-BotRange-Observer") != "target" {
				t.Fatal("wrong observation plane")
			}
		}
	}
}

func TestWebDecoyContractFixtureRequiresAuthAndReturnsRecordedDetection(t *testing.T) {
	target, err := NewBackend(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(target.Handler())
	defer server.Close()
	request, _ := http.NewRequest(http.MethodGet, server.URL+"/catalog?page=1", nil)
	request.Header.Set("User-Agent", "BotRange-Contract-Fixture/1")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()

	endpoint := server.URL + "/api/organizations/" + webDecoyFixtureOrganization + "/detections?page=1&page_size=100&sort_by=timestamp&sort_order=asc&start_date=" + time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano) + "&end_date=" + time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)
	unauthorized, err := server.Client().Get(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	unauthorized.Body.Close()
	if unauthorized.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthorized fixture status=%d", unauthorized.StatusCode)
	}
	poll, _ := http.NewRequest(http.MethodGet, endpoint, nil)
	poll.Header.Set("Authorization", "Bearer "+webDecoyFixtureToken)
	response, err = server.Client().Do(poll)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var page struct {
		Items []referenceDetection `json:"items"`
	}
	if err := json.NewDecoder(response.Body).Decode(&page); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || len(page.Items) != 1 {
		t.Fatalf("contract fixture status=%d items=%+v", response.StatusCode, page.Items)
	}
	item := page.Items[0]
	if item.RequestedPath != "/catalog?page=1" || item.UserAgent != "BotRange-Contract-Fixture/1" || item.ThreatCategory != "scraper" || item.ActionTaken != "log" || item.ScorerVersion != "fixture-unified-v1" {
		t.Fatalf("contract fixture lost source-backed fields: %+v", item)
	}
}

func TestOversizedGzipConformanceFixtureIsSmallOnWireAndLargeDecoded(t *testing.T) {
	target, err := New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(target.Handler())
	defer server.Close()
	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	response, err := client.Get(server.URL + "/_botrange/conformance/oversized-gzip")
	if err != nil {
		t.Fatal(err)
	}
	wire, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.Header.Get("Content-Encoding") != "gzip" || len(wire) >= 1<<20 {
		t.Fatalf("fixture wire encoding=%q bytes=%d", response.Header.Get("Content-Encoding"), len(wire))
	}
	decoded, err := gzip.NewReader(bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if len(plain) != 2<<20 {
		t.Fatalf("decoded fixture bytes=%d", len(plain))
	}
}

func TestCorazaCRSBlocksLocalFootprintingProbeWithRuleEvidence(t *testing.T) {
	target, err := New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(target.Handler())
	defer server.Close()
	response, err := server.Client().Get(server.URL + "/.env")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d", response.StatusCode)
	}
	if response.Header.Get("X-Coraza-Rule-ID") == "" || response.Header.Get("X-Coraza-Version") == "" || response.Header.Get("X-CRS-Version") == "" {
		t.Fatalf("missing Coraza evidence headers: %v", response.Header)
	}
}

func TestCorazaReportsTaggedDetectionRuleInsteadOfSetupRule(t *testing.T) {
	target, err := New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(target.Handler())
	defer server.Close()
	response, err := server.Client().Get(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.Header.Get("X-Coraza-Rule-ID") == "900990" || response.Header.Get("X-Coraza-Action") != "monitor" {
		t.Fatalf("unexpected Coraza evidence: rule=%s action=%s", response.Header.Get("X-Coraza-Rule-ID"), response.Header.Get("X-Coraza-Action"))
	}
}
