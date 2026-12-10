package reference

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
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
