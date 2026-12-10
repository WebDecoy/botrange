package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestPostureConfirmationSupportsExactFlagOrInteractivePrompt(t *testing.T) {
	if err := confirmPosture(strings.NewReader(""), &bytes.Buffer{}, "standard", "standard", "run", false); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := confirmPosture(strings.NewReader("standard\n"), &output, "standard", "", "run", true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `typing "standard"`) {
		t.Fatalf("interactive confirmation prompt missing: %q", output.String())
	}
}

func TestPostureConfirmationFailsClosedWithoutExactConsent(t *testing.T) {
	for _, test := range []struct {
		name        string
		input       string
		provided    string
		interactive bool
	}{
		{"non-terminal", "", "", false},
		{"mismatched-flag", "", "aggressive", false},
		{"mismatched-prompt", "observe\n", "", true},
		{"whitespace-is-not-exact", " standard \n", "", true},
		{"oversized-prompt", strings.Repeat("a", 129), "", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := confirmPosture(strings.NewReader(test.input), &bytes.Buffer{}, "standard", test.provided, "run", test.interactive); err == nil {
				t.Fatal("missing or mismatched confirmation was accepted")
			}
		})
	}
}
