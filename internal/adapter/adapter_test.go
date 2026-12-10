package adapter

import (
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/model"
)

func TestUnavailableIsNeverConvertedToPassOrMiss(t *testing.T) {
	cell := model.Cell{ID: "c", Runtime: "R2", OAT: []string{"OAT-018"}}
	for _, name := range []string{"reference-response", "coraza-crs-response", "botd-response"} {
		value, err := New(name, nil)
		if err != nil {
			t.Fatal(err)
		}
		verdict := value.Evaluate(cell, nil)
		if verdict.State != "unavailable" {
			t.Errorf("%s state=%s", name, verdict.State)
		}
		if verdict.Action != "unknown" || verdict.Classification != "unknown" || verdict.Applicable {
			t.Errorf("%s fabricated outcome: %#v", name, verdict)
		}
	}
}

func TestReferenceAdapterUsesTargetObservedEvidence(t *testing.T) {
	value, _ := New("reference-response", nil)
	now := time.Now()
	headers := model.NewHeaders(map[string][]string{"X-BotRange-Reference-Classification": {"automation"}, "X-BotRange-Reference-Action": {"throttle"}, "X-BotRange-Reference-Score": {"0.97"}, "X-BotRange-Reference-Signal": {"bounded-request-burst"}})
	verdict := value.Evaluate(model.Cell{ID: "c"}, []model.HTTPObservation{{Sequence: 3, ResponseHeaders: headers, StartedAt: now, FinishedAt: now.Add(time.Millisecond)}})
	if verdict.State != "observed" || verdict.Action != "throttle" || verdict.RequestsToFirst == nil || *verdict.RequestsToFirst != 3 {
		t.Fatalf("%#v", verdict)
	}
}

func TestReferenceAdapterReportsAcceptedChallengeReplayFinalOutcome(t *testing.T) {
	now := time.Now().UTC()
	value, _ := New("reference-response", nil)
	challengeHeaders := model.NewHeaders(map[string][]string{
		"X-BotRange-Reference-Classification": {"automation"},
		"X-BotRange-Reference-Action":         {"challenge"},
		"X-BotRange-Reference-Signal":         {"synthetic-challenge-issued"},
		"X-BotRange-Reference-Score":          {"0.99"},
	})
	acceptedHeaders := model.NewHeaders(map[string][]string{
		"X-BotRange-Reference-Classification": {"automation"},
		"X-BotRange-Reference-Action":         {"monitor"},
		"X-BotRange-Reference-Signal":         {"synthetic-challenge-token-replayed"},
		"X-BotRange-Reference-Score":          {"0.99"},
	})
	verdict := value.Evaluate(model.Cell{ID: "c", OAT: []string{"OAT-009"}}, []model.HTTPObservation{
		{Sequence: 4, ResponseHeaders: challengeHeaders, StartedAt: now.Add(-2 * time.Millisecond), FinishedAt: now.Add(-time.Millisecond)},
		{Sequence: 5, ResponseHeaders: acceptedHeaders, StartedAt: now.Add(-time.Millisecond), FinishedAt: now},
	})
	if verdict.Action != "monitor" || verdict.Signal != "synthetic-challenge-token-replayed" || verdict.RequestsToFirst == nil || *verdict.RequestsToFirst != 4 {
		t.Fatalf("challenge replay outcome was not preserved: %+v", verdict)
	}
}

func TestReferenceAdapterKeepsIdentitySeparateFromPolicy(t *testing.T) {
	value, _ := New("reference-response", nil)
	now := time.Now()
	headers := model.NewHeaders(map[string][]string{
		"X-BotRange-Reference-Classification":  {"automation"},
		"X-BotRange-Reference-Identity":        {"verified"},
		"X-BotRange-Reference-Identity-Signal": {"web-bot-auth-verified"},
		"X-BotRange-Reference-Action":          {"monitor"},
		"X-BotRange-Reference-Score":           {"0.8"},
		"X-BotRange-Reference-Signal":          {"automation-user-agent"},
	})
	verdict := value.Evaluate(model.Cell{ID: "signed", Identity: "validly_signed"}, []model.HTTPObservation{{Sequence: 1, ResponseHeaders: headers, StartedAt: now, FinishedAt: now.Add(time.Millisecond)}})
	if verdict.State != "observed" || verdict.Identity != "verified" || verdict.Classification != "automation" || verdict.Action != "monitor" {
		t.Fatalf("identity changed classification or policy semantics: %+v", verdict)
	}
}

func TestReferenceAdapterIgnoresControlPlaneHeaders(t *testing.T) {
	value, _ := New("reference-response", nil)
	headers := model.NewHeaders(map[string][]string{
		"X-BotRange-Reference-Classification": {"unknown"},
		"X-BotRange-Reference-Action":         {"allow"},
		"X-BotRange-Reference-Signal":         {"control-plane"},
	})
	verdict := value.Evaluate(model.Cell{ID: "c"}, []model.HTTPObservation{{ResponseHeaders: headers}})
	if verdict.State != "unavailable" || verdict.Reason == "" {
		t.Fatalf("control-plane headers became detector evidence: %+v", verdict)
	}
}

func TestBotDAdapterUsesDetectorSignalWithoutInventingMitigation(t *testing.T) {
	value, _ := New("botd-response", nil)
	now := time.Now()
	signal := model.DetectorSignal{Detector: "@fingerprintjs/botd", Version: "2.0.0", Classification: "automation", Identity: "unresolved", Action: "unknown", Signal: "headless_chrome", ObservedAt: now, Provenance: model.Provenance{Observer: model.PlaneDetector, Implementation: "@fingerprintjs/botd", ImplementationVer: "2.0.0", CapturedAt: now}}
	verdict := value.Evaluate(model.Cell{ID: "c", Runtime: "R2"}, []model.HTTPObservation{{Sequence: 2, StartedAt: now.Add(-time.Millisecond), DetectorSignals: []model.DetectorSignal{signal}}})
	if verdict.State != "observed" || verdict.Classification != "automation" || verdict.Action != "unknown" || verdict.Signal != "headless_chrome" {
		t.Fatalf("%#v", verdict)
	}
}

func TestCorazaAdapterUsesCaddyInterruptionEvidence(t *testing.T) {
	value, err := New("coraza-crs-response", nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	headers := model.NewHeaders(map[string][]string{
		"X-Coraza-Interruption": {"interruption triggered"},
		"X-Coraza-Action":       {"deny"},
	})
	verdict := value.Evaluate(model.Cell{ID: "c", OAT: []string{"OAT-018"}}, []model.HTTPObservation{{Sequence: 1, ResponseStatus: 403, ResponseHeaders: headers, StartedAt: now.Add(-time.Millisecond), FinishedAt: now}})
	if verdict.State != "observed" || verdict.Signal != "Caddy Coraza CRS interruption" || verdict.Action != "block" {
		t.Fatalf("unexpected Caddy Coraza verdict: %+v", verdict)
	}
}
