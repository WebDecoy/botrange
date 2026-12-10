package scenario

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestContributorExamplePassesFileValidationAndTrailingDocumentFails(t *testing.T) {
	value, digest, err := LoadFile("../../docs/examples/scenario-read-only.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if value.ID != "contributor-catalog-read" || len(digest) != 64 {
		t.Fatalf("unexpected contributor example: id=%q digest=%q", value.ID, digest)
	}

	data, err := os.ReadFile("../../docs/examples/scenario-read-only.yaml")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "multiple.yaml")
	if err := os.WriteFile(path, append(data, []byte("\n---\nschema: scenario.v1\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadFile(path); err == nil || !strings.Contains(err.Error(), "multiple YAML documents") {
		t.Fatalf("trailing YAML document was accepted: %v", err)
	}
}

func TestScenarioRejectsRegistryOwnedOWASPReferences(t *testing.T) {
	values, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	fixture := values[0]
	for _, reference := range []string{"ASVS-5.0.0-V6.3.1", "API2:2023"} {
		fixture.OWASP = []string{reference}
		err := Validate(fixture)
		if err == nil || !strings.Contains(err.Error(), "versioned mapping registry") {
			t.Fatalf("registry-owned reference %q was accepted: %v", reference, err)
		}
	}
}

func TestCatalogIsValidAndRetainsAlphaScope(t *testing.T) {
	values, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]bool{"OAT-008": false, "OAT-011": false, "OAT-018": false}
	attackCount := 0
	for _, value := range values {
		if err := Validate(value); err != nil {
			t.Fatalf("%s: %v", value.ID, err)
		}
		if len(value.OutcomeAssertions) == 0 {
			t.Fatalf("%s has no target outcome assertion", value.ID)
		}
		if value.Kind == "attack" {
			attackCount++
		}
		for _, oat := range value.OAT {
			if _, ok := expected[oat]; ok {
				expected[oat] = true
			}
		}
	}
	if attackCount != 14 {
		t.Fatalf("got %d attack scenarios, want 14 implemented alpha and v1 scenarios", attackCount)
	}
	for oat, found := range expected {
		if !found {
			t.Errorf("missing %s", oat)
		}
	}
}

func TestScenarioOutcomeAssertionsMustBindStepsAndUseDisjointStatuses(t *testing.T) {
	values, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	fixture := values[0]
	fixture.OutcomeAssertions[0].Action = "not-a-step"
	if err := Validate(fixture); err == nil || !strings.Contains(err.Error(), "is not a scenario step") {
		t.Fatalf("unknown assertion action accepted: %v", err)
	}
	fixture = values[0]
	fixture.OutcomeAssertions[0].PreventedStatuses = append(fixture.OutcomeAssertions[0].PreventedStatuses, fixture.OutcomeAssertions[0].CompletedStatuses[0])
	if err := Validate(fixture); err == nil || !strings.Contains(err.Error(), "appears in completed and prevented") {
		t.Fatalf("overlapping assertion status accepted: %v", err)
	}
}
