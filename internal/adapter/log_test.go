package adapter

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/model"
)

func logObservation(now time.Time) model.HTTPObservation {
	return model.HTTPObservation{
		Sequence: 1, ScenarioAction: "fetch-catalog", Method: http.MethodGet,
		URL: "https://shop.fixture/catalog?page=1", RequestHeaders: model.NewHeaders(http.Header{"User-Agent": {"BotRange-Fixture/1"}}),
		StartedAt: now, FinishedAt: now.Add(10 * time.Millisecond), ResponseStatus: http.StatusOK,
	}
}

func TestWebDecoyLogUsesOwnedContractAndExplicitFields(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	t.Setenv("BOTRANGE_TEST_WEBDECOY_TOKEN", "fixture-secret")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-secret" {
			t.Fatalf("authorization was not supplied to the contract fixture")
		}
		for _, key := range []string{"page", "page_size", "start_date", "end_date", "sort_by", "sort_order"} {
			if r.URL.Query().Get(key) == "" {
				t.Errorf("missing bounded WebDecoy query parameter %s", key)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{map[string]any{
			"id": "detection-fixture", "timestamp": now.Add(5 * time.Millisecond), "user_agent": "BotRange-Fixture/1",
			"requested_path": "/catalog?page=1", "unified_score": 91, "threat_category": "scraper", "threat_level": "HIGH",
			"action_taken": "rate_limit", "scorer_version": "unified-v9", "evidence_completeness": 0.75,
			"metadata": map[string]any{"cryptographic_verification": map[string]any{"signature": map[string]any{"verified": true}}},
		}}})
	}))
	defer server.Close()

	instance, err := New("webdecoy-log", map[string]string{"endpoint": server.URL, "token_env": "BOTRANGE_TEST_WEBDECOY_TOKEN", "max_polls": "1"})
	if err != nil {
		t.Fatal(err)
	}
	verdict := instance.Evaluate(model.Cell{ID: "cell"}, []model.HTTPObservation{logObservation(now)})
	if verdict.State != "observed" || verdict.Classification != "automation" || verdict.Identity != "verified" || verdict.Action != "throttle" {
		t.Fatalf("unexpected WebDecoy verdict: %+v", verdict)
	}
	if verdict.RawScore == nil || *verdict.RawScore != 91 || !strings.Contains(verdict.Signal, "scorer_version=unified-v9") || verdict.Provenance.ImplementationVer != webDecoyContractVersion {
		t.Fatalf("WebDecoy score or provenance missing: %+v", verdict)
	}
	requests, bytes := instance.(interface{ Usage() (int, int64) }).Usage()
	if requests != 1 || bytes < 1 {
		t.Fatalf("adapter usage was not exposed to the cell result: requests=%d bytes=%d", requests, bytes)
	}
}

func TestWebDecoyLogDelayedMissingErrorAmbiguousAndIdentitySemantics(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	t.Setenv("BOTRANGE_TEST_WEBDECOY_TOKEN", "fixture-secret")
	event := func(identity any) map[string]any {
		metadata := map[string]any{}
		if identity != nil {
			metadata["cryptographic_verification"] = map[string]any{"signature": map[string]any{"verified": identity}}
		}
		return map[string]any{"id": "d1", "timestamp": now.Add(time.Millisecond), "user_agent": "BotRange-Fixture/1", "requested_path": "/catalog?page=1", "threat_category": "legitimate", "metadata": metadata}
	}

	t.Run("delayed", func(t *testing.T) {
		var polls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			items := []any{}
			if polls.Add(1) == 2 {
				items = append(items, event(false))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
		}))
		defer server.Close()
		instance, _ := New("webdecoy-log", map[string]string{"endpoint": server.URL, "token_env": "BOTRANGE_TEST_WEBDECOY_TOKEN", "max_polls": "2", "poll_interval_ms": "25"})
		verdict := instance.Evaluate(model.Cell{ID: "cell"}, []model.HTTPObservation{logObservation(now)})
		if verdict.State != "observed" || verdict.Identity != "invalid" || verdict.Classification != "human" || polls.Load() != 2 {
			t.Fatalf("delayed verdict=%+v polls=%d", verdict, polls.Load())
		}
	})

	t.Run("missing", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"items":[]}`)) }))
		defer server.Close()
		instance, _ := New("webdecoy-log", map[string]string{"endpoint": server.URL, "token_env": "BOTRANGE_TEST_WEBDECOY_TOKEN", "max_polls": "1"})
		verdict := instance.Evaluate(model.Cell{ID: "cell"}, []model.HTTPObservation{logObservation(now)})
		if verdict.State != "unavailable" || verdict.Applicable {
			t.Fatalf("missing detection did not remain unavailable: %+v", verdict)
		}
	})

	t.Run("http-error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "fixture unavailable", http.StatusServiceUnavailable)
		}))
		defer server.Close()
		instance, _ := New("webdecoy-log", map[string]string{"endpoint": server.URL, "token_env": "BOTRANGE_TEST_WEBDECOY_TOKEN", "max_polls": "1"})
		verdict := instance.Evaluate(model.Cell{ID: "cell"}, []model.HTTPObservation{logObservation(now)})
		if verdict.State != "adapter_error" || verdict.Action != "unknown" || !strings.Contains(verdict.Reason, "no detector verdict was inferred") {
			t.Fatalf("HTTP error was misinterpreted: %+v", verdict)
		}
	})

	t.Run("ambiguous", func(t *testing.T) {
		second := event(nil)
		second["id"] = "d2"
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{event(nil), second}})
		}))
		defer server.Close()
		instance, _ := New("webdecoy-log", map[string]string{"endpoint": server.URL, "token_env": "BOTRANGE_TEST_WEBDECOY_TOKEN", "max_polls": "1"})
		verdict := instance.Evaluate(model.Cell{ID: "cell"}, []model.HTTPObservation{logObservation(now)})
		if verdict.State != "adapter_error" || !strings.Contains(verdict.Reason, "ambiguous") {
			t.Fatalf("ambiguous correlation was accepted: %+v", verdict)
		}
	})

	t.Run("not-presented", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{event(nil)}})
		}))
		defer server.Close()
		instance, _ := New("webdecoy-log", map[string]string{"endpoint": server.URL, "token_env": "BOTRANGE_TEST_WEBDECOY_TOKEN", "max_polls": "1"})
		verdict := instance.Evaluate(model.Cell{ID: "cell"}, []model.HTTPObservation{logObservation(now)})
		if verdict.State != "observed" || verdict.Identity != "not_presented" {
			t.Fatalf("identity absence was fabricated: %+v", verdict)
		}
	})
}

func TestGenericLogRequiresVersionedExplicitVerdictAndUniqueCorrelation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"schema": "botrange.generic-log.v1", "implementation": "fixture-detector", "implementation_version": "2.3.4",
			"events": []any{map[string]any{"id": "event-1", "observed_at": now.Add(time.Millisecond), "method": "GET", "path": "/catalog?page=1", "user_agent": "BotRange-Fixture/1", "classification": "automation", "identity": "unresolved", "action": "challenge", "raw_score": 0.8, "threshold": 0.7, "signal": "fixture explicit result"}},
		})
	}))
	defer server.Close()
	instance, err := New("generic-log", map[string]string{"endpoint": server.URL, "max_polls": "1"})
	if err != nil {
		t.Fatal(err)
	}
	verdict := instance.Evaluate(model.Cell{ID: "cell"}, []model.HTTPObservation{logObservation(now)})
	if verdict.State != "observed" || verdict.Action != "challenge" || verdict.Provenance.Implementation != "fixture-detector" || verdict.Provenance.ImplementationVer != "2.3.4" {
		t.Fatalf("generic log explicit verdict was not preserved: %+v", verdict)
	}

	invalid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"schema":"invented","events":[]}`))
	}))
	defer invalid.Close()
	bad, _ := New("generic-log", map[string]string{"endpoint": invalid.URL, "max_polls": "1"})
	badVerdict := bad.Evaluate(model.Cell{ID: "cell"}, []model.HTTPObservation{logObservation(now)})
	if badVerdict.State != "adapter_error" {
		t.Fatalf("unversioned generic contract was accepted: %+v", badVerdict)
	}
}

func TestLogPollRetriesRateRefusalAndNamesEgressAndCutOffResponses(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch calls.Add(1) {
		case 1:
			// The egress boundary, not the detector, wrote this response.
			w.Header().Set("X-BotRange-Egress-Denial", "budget")
			w.WriteHeader(http.StatusForbidden)
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"schema": "botrange.generic-log.v1", "implementation": "fixture", "implementation_version": "1", "events": []any{}})
		}
	}))
	defer server.Close()
	adapt, err := New("generic-log", map[string]string{"endpoint": server.URL + "/events", "poll_interval_ms": "25", "max_polls": "2"})
	if err != nil {
		t.Fatal(err)
	}
	got := adapt.(*genericLog).EvaluateContext(t.Context(), model.Cell{ID: "cell"}, []model.HTTPObservation{logObservation(now)})
	if calls.Load() != 2 || got.State == "adapter_error" {
		t.Fatalf("rate refusal was not retried: calls=%d verdict=%+v", calls.Load(), got)
	}

	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-BotRange-Egress-Denial", "scope")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer refusing.Close()
	adapt, _ = New("generic-log", map[string]string{"endpoint": refusing.URL + "/events", "poll_interval_ms": "25", "max_polls": "2"})
	got = adapt.(*genericLog).EvaluateContext(t.Context(), model.Cell{ID: "cell"}, []model.HTTPObservation{logObservation(now)})
	if got.State != "adapter_error" || !strings.Contains(got.Reason, "egress boundary refused the detector poll (scope)") {
		t.Fatalf("egress refusal was not named: %+v", got)
	}

	cutOff := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer cutOff.Close()
	adapt, _ = New("generic-log", map[string]string{"endpoint": cutOff.URL + "/events", "poll_interval_ms": "25", "max_polls": "1"})
	got = adapt.(*genericLog).EvaluateContext(t.Context(), model.Cell{ID: "cell"}, []model.HTTPObservation{logObservation(now)})
	if got.State != "adapter_error" || !strings.Contains(got.Reason, "cut off") {
		t.Fatalf("cut-off response was not named: %+v", got)
	}
}
