package scenario

import (
	"strings"
	"testing"
)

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
