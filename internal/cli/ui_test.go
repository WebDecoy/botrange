package cli

import "testing"

func TestUnifiedUIFlags(t *testing.T) {
	if newUI().Flags().Lookup("health") != nil {
		t.Fatal("site checks should be available in the default UI")
	}
}
