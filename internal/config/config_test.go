package config

import (
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/model"
)

func TestBodyCaptureRequiresRedactionFields(t *testing.T) {
	cfg := model.Config{
		Schema:     model.ConfigSchema,
		Target:     model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:8787", InternalBaseURL: "http://reference:8080"},
		Detector:   model.DetectorConfig{Adapter: "reference-response"},
		Selection:  model.Selection{Scenarios: []string{"oat-011-catalog-scraping"}},
		Dimensions: model.Dimensions{Runtimes: []string{"R0"}},
		Posture:    "observe", LabelMode: "blind",
		Budgets:   model.Budget{Requests: 10, Bytes: 1024, Mutations: 1, Concurrency: 1, RatePerSec: 1, TimeoutSec: 10},
		Health:    model.HealthGuard{MaxServerErrors: 1, MaxRateLimits: 1, MaxLatencyMs: 1000},
		Evidence:  model.EvidenceConfig{PrivateKeyFile: "key", CaptureBodies: true, RetentionHours: 1, MaxCapturedBodyByte: 1024},
		Isolation: model.Isolation{Mode: "oci", OCICommand: "docker", Image: "botrange:dev"},
	}
	err := Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "requires evidence.redact_body_fields") {
		t.Fatalf("expected body redaction field error, got %v", err)
	}
}

func TestBodyCaptureAcceptsBoundedRedactionConfiguration(t *testing.T) {
	cfg := model.Config{
		Schema:     model.ConfigSchema,
		Target:     model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:8787", InternalBaseURL: "http://reference:8080"},
		Detector:   model.DetectorConfig{Adapter: "reference-response"},
		Selection:  model.Selection{Scenarios: []string{"oat-011-catalog-scraping"}},
		Dimensions: model.Dimensions{Runtimes: []string{"R0"}},
		Posture:    "observe", LabelMode: "blind",
		Budgets:   model.Budget{Requests: 10, Bytes: 1024, Mutations: 1, Concurrency: 1, RatePerSec: 1, TimeoutSec: 10},
		Health:    model.HealthGuard{MaxServerErrors: 1, MaxRateLimits: 1, MaxLatencyMs: 1000},
		Evidence:  model.EvidenceConfig{PrivateKeyFile: "key", CaptureBodies: true, RedactBodyFields: []string{"password", "token"}, RetentionHours: 1, MaxCapturedBodyByte: 1024},
		Isolation: model.Isolation{Mode: "oci", OCICommand: "docker", Image: "botrange:dev"},
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("valid bounded body capture rejected: %v", err)
	}
}
