package scenario

import "testing"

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
	if attackCount != 13 {
		t.Fatalf("got %d attack scenarios, want 13 implemented alpha and v1 scenarios", attackCount)
	}
	for oat, found := range expected {
		if !found {
			t.Errorf("missing %s", oat)
		}
	}
}
