package adapter

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/model"
)

type Declaration struct {
	Schema                      string   `json:"schema"`
	ID                          string   `json:"id"`
	Version                     string   `json:"version"`
	Capabilities                []string `json:"capabilities"`
	EvidencePlanes              []string `json:"evidence_planes"`
	ApplicableRuntimes          []string `json:"applicable_runtimes"`
	ApplicableOAT               []string `json:"applicable_oat"`
	ClassificationVocabulary    []string `json:"classification_vocabulary,omitempty"`
	ActionVocabulary            []string `json:"action_vocabulary,omitempty"`
	RawScoreSemantics           string   `json:"raw_score_semantics,omitempty"`
	VerdictWindowMillis         int64    `json:"verdict_window_millis,omitempty"`
	PollIntervalMillis          int64    `json:"poll_interval_millis,omitempty"`
	MaxPolls                    int      `json:"max_polls,omitempty"`
	InstrumentationRequirements []string `json:"instrumentation_requirements,omitempty"`
}

type Adapter interface {
	Declaration() Declaration
	Evaluate(model.Cell, []model.HTTPObservation) model.Verdict
}

func New(name string, options map[string]string) (Adapter, error) {
	switch name {
	case "reference-response":
		return referenceResponse{}, nil
	case "coraza-crs-response":
		return corazaResponse{}, nil
	case "botd-response":
		return botDResponse{}, nil
	case "fcaptcha-response":
		return fcaptchaResponse{}, nil
	case "generic-response":
		return genericResponse{options: options}, nil
	case "webdecoy-log":
		return newWebDecoyLog(options)
	case "generic-log":
		return newGenericLog(options)
	case "grpc-oci":
		return newGRPCAdapter(options)
	default:
		return nil, fmt.Errorf("unknown detector adapter %q", name)
	}
}

type referenceResponse struct{}

func (referenceResponse) Declaration() Declaration {
	return Declaration{Schema: "detector.v1", ID: "reference-response", Version: "4", Capabilities: []string{"classification", "identity", "action", "target-observed-signal", "synchronous"}, EvidencePlanes: []string{"target"}, ApplicableRuntimes: []string{"R0", "R1", "R2", "R3"}, ApplicableOAT: []string{"OAT-001", "OAT-002", "OAT-004", "OAT-005", "OAT-006", "OAT-007", "OAT-008", "OAT-009", "OAT-011", "OAT-014", "OAT-015", "OAT-017", "OAT-018", "OAT-019"}}
}
func (referenceResponse) Evaluate(cell model.Cell, observations []model.HTTPObservation) model.Verdict {
	base := baseVerdict(cell, "reference target response headers")
	challengeReplay := contains(cell.OAT, "OAT-009")
	var requestsToFirst *int
	for _, observation := range observations {
		classification := observation.ResponseHeaders.Get("X-BotRange-Reference-Classification")
		action := observation.ResponseHeaders.Get("X-BotRange-Reference-Action")
		signal := observation.ResponseHeaders.Get("X-BotRange-Reference-Signal")
		identity := observation.ResponseHeaders.Get("X-BotRange-Reference-Identity")
		identitySignal := observation.ResponseHeaders.Get("X-BotRange-Reference-Identity-Signal")
		if classification == "" || action == "" || signal == "control-plane" {
			continue
		}
		score := parseFloat(observation.ResponseHeaders.Get("X-BotRange-Reference-Score"))
		threshold := 0.95
		requests := observation.Sequence
		latency := observation.FinishedAt.Sub(observation.StartedAt).Milliseconds()
		at := observation.FinishedAt
		base.Classification, base.Action, base.State, base.Applicable = classification, action, "observed", true
		if slices.Contains([]string{"not_presented", "verified", "invalid", "unresolved"}, identity) {
			base.Identity = identity
		}
		if identitySignal != "" {
			signal += "; " + identitySignal
		}
		base.RawScore, base.Threshold, base.Signal, base.ObservedAt, base.LatencyMillis = score, &threshold, signal, &at, &latency
		if action != "allow" && action != "monitor" && requestsToFirst == nil {
			first := requests
			requestsToFirst = &first
		}
		base.RequestsToFirst = requestsToFirst
		if action != "allow" && action != "monitor" && !challengeReplay {
			return base
		}
	}
	if len(observations) > 0 && base.State == "observed" {
		return base
	}
	base.State, base.Reason = "unavailable", "reference target verdict headers were not observed"
	return base
}

type corazaResponse struct{}

func (corazaResponse) Declaration() Declaration {
	return Declaration{Schema: "detector.v1", ID: "coraza-crs-response", Version: "caddy-v2.11.9+coraza-caddy-v2.6.2+coraza-v3.8.1+crs-v4.25.0+adapter.2", Capabilities: []string{"classification", "action", "crs-interruption", "synchronous"}, EvidencePlanes: []string{"detector"}, ApplicableRuntimes: []string{"R0", "R1", "R2", "R3"}, ApplicableOAT: []string{"OAT-018"}}
}
func (corazaResponse) Evaluate(cell model.Cell, observations []model.HTTPObservation) model.Verdict {
	base := baseVerdict(cell, "Coraza CRS response integration")
	if !contains(cell.OAT, "OAT-018") {
		base.State, base.Reason = "not_applicable", "alpha CRS capability is declared only for OAT-018"
		return base
	}
	var monitored *model.Verdict
	for _, observation := range observations {
		signal := corazaSignal(observation.ResponseHeaders)
		if signal == "" {
			continue
		}
		at := observation.FinishedAt
		latency := at.Sub(observation.StartedAt).Milliseconds()
		requests := observation.Sequence
		action := actionFromStatus(observation.ResponseStatus)
		if raw := strings.ToLower(observation.ResponseHeaders.Get("X-Coraza-Action")); raw == "monitor" {
			action = "monitor"
		} else if raw == "deny" {
			action = "block"
		}
		base.State, base.Applicable, base.Classification, base.Action = "observed", true, "automation", action
		base.Signal, base.ObservedAt, base.LatencyMillis, base.RequestsToFirst = signal, &at, &latency, &requests
		if slices.Contains([]string{"challenge", "throttle", "block"}, action) {
			return base
		}
		candidate := base
		monitored = &candidate
	}
	if monitored != nil {
		return *monitored
	}
	base.State, base.Reason = "unavailable", "no target- or detector-observed Coraza/CRS rule header was present; no CRS result inferred from status alone"
	return base
}

var corazaInterruptionRule = regexp.MustCompile(`(?i)interruption triggered by rule ([0-9]+)\b`)

func corazaSignal(headers model.Headers) string {
	if explicit := first(headers.Get("X-Coraza-Rule-ID"), headers.Get("X-CRS-Rule-ID")); explicit != "" {
		return "CRS rule " + explicit
	}
	interruption := headers.Get("X-Coraza-Interruption")
	match := corazaInterruptionRule.FindStringSubmatch(interruption)
	if len(match) == 2 {
		return "CRS rule " + match[1]
	}
	if strings.HasPrefix(strings.ToLower(interruption), "interruption triggered") && strings.EqualFold(headers.Get("X-Coraza-Action"), "deny") {
		return "Caddy Coraza CRS interruption"
	}
	return ""
}

type botDResponse struct{}

func (botDResponse) Declaration() Declaration {
	return Declaration{Schema: "detector.v1", ID: "botd-response", Version: "botd-v2.0.0+adapter.1", Capabilities: []string{"browser-classification", "synchronous"}, EvidencePlanes: []string{"detector"}, ApplicableRuntimes: []string{"R2", "R3"}, ApplicableOAT: []string{"OAT-008", "OAT-011", "OAT-018"}}
}
func (botDResponse) Evaluate(cell model.Cell, observations []model.HTTPObservation) model.Verdict {
	base := baseVerdict(cell, "BotD browser instrumentation response")
	if cell.Runtime != "R2" && cell.Runtime != "R3" {
		base.State, base.Reason = "not_applicable", "BotD requires a browser runtime"
		return base
	}
	for _, observation := range observations {
		for _, signal := range observation.DetectorSignals {
			if signal.Detector != "@fingerprintjs/botd" {
				continue
			}
			at := signal.ObservedAt
			latency := at.Sub(observation.StartedAt).Milliseconds()
			requests := observation.Sequence
			base.State, base.Applicable = "observed", true
			base.Classification, base.Identity, base.Action, base.Signal = signal.Classification, signal.Identity, signal.Action, signal.Signal
			base.ObservedAt, base.LatencyMillis, base.RequestsToFirst = &at, &latency, &requests
			base.Provenance = signal.Provenance
			return base
		}
		result := strings.ToLower(observation.ResponseHeaders.Get("X-BotD-Result"))
		if result == "" {
			continue
		}
		at := observation.FinishedAt
		base.State, base.Applicable, base.ObservedAt, base.Action, base.Signal = "observed", true, &at, "unknown", observation.ResponseHeaders.Get("X-BotD-Detector")
		if result == "bot" {
			base.Classification = "automation"
		} else if result == "notbot" {
			base.Classification = "human"
		} else {
			base.Classification = "unknown"
		}
		return base
	}
	base.State, base.Reason = "unavailable", "no result from real BotD browser instrumentation was observed"
	return base
}

type genericResponse struct{ options map[string]string }

func (genericResponse) Declaration() Declaration {
	return Declaration{Schema: "detector.v1", ID: "generic-response", Version: "1", Capabilities: []string{"action", "synchronous"}, EvidencePlanes: []string{"worker"}, ApplicableRuntimes: []string{"R0", "R1", "R2", "R3"}}
}
func (g genericResponse) Evaluate(cell model.Cell, observations []model.HTTPObservation) model.Verdict {
	base := baseVerdict(cell, "generic HTTP response status")
	if len(observations) == 0 {
		base.State, base.Reason = "unavailable", "no HTTP observations"
		return base
	}
	base.State, base.Applicable, base.Classification = "observed", true, "unknown"
	for _, observation := range observations {
		action := actionFromStatus(observation.ResponseStatus)
		if action != "allow" {
			at := observation.FinishedAt
			requests := observation.Sequence
			base.Action, base.ObservedAt, base.RequestsToFirst, base.Signal = action, &at, &requests, "HTTP status "+strconv.Itoa(observation.ResponseStatus)
			return base
		}
	}
	base.Action = "allow"
	at := observations[len(observations)-1].FinishedAt
	base.ObservedAt = &at
	return base
}

func baseVerdict(cell model.Cell, implementation string) model.Verdict {
	return model.Verdict{Schema: model.VerdictSchema, CellID: cell.ID, Classification: "unknown", Identity: "not_presented", Action: "unknown", BusinessEffect: "unobserved", State: "unavailable", Applicable: false, Provenance: model.Provenance{Observer: model.PlaneDetector, Implementation: implementation, ImplementationVer: "1", CapturedAt: time.Now().UTC(), TransportAttribution: "none"}}
}
func actionFromStatus(status int) string {
	switch {
	case status == 403:
		return "block"
	case status == 429:
		return "throttle"
	case status == 401:
		return "challenge"
	default:
		return "allow"
	}
}
func parseFloat(raw string) *float64 {
	value, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return nil
	}
	return &value
}
func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
func first(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
