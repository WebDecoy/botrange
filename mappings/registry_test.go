package owaspmap

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/schemaio"
)

func TestRegistryIsCompleteStrictAndPinsASVSFive(t *testing.T) {
	registry, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	if registry.Schema != Schema || registry.Version != "2026.12.10.1" || registry.SHA256 == "" || len(registry.Mappings) != 21 {
		t.Fatalf("incomplete registry metadata: %+v", registry)
	}
	for _, mapping := range registry.Mappings {
		for _, reference := range mapping.ASVS {
			if !strings.HasPrefix(reference, "ASVS-5.0.0-") || strings.Contains(reference, "4.0.3") {
				t.Fatalf("stale ASVS reference %q in %s", reference, mapping.OAT)
			}
		}
	}
	if err := schemaio.ValidateFile(filepath.Join("..", "schemas", "owasp-mapping-registry.v1.schema.json"), "owasp-mapping-registry.v1.json"); err != nil {
		t.Fatal(err)
	}
}

func TestRegistryRejectsMissingReviewGateAndOAT(t *testing.T) {
	registry, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	registry.IndependentReview = "complete"
	registry.Mappings = registry.Mappings[:20]
	if err := Validate(registry); err == nil || !strings.Contains(err.Error(), "review") || !strings.Contains(err.Error(), "want 21") {
		t.Fatalf("invalid registry accepted: %v", err)
	}
}

func TestCurrentReturnsAnImmutableSnapshot(t *testing.T) {
	first, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	first.Mappings[0].ASVS[0] = "mutated"
	second, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	if second.Mappings[0].ASVS[0] == "mutated" {
		t.Fatal("caller mutation changed the embedded registry")
	}
}
