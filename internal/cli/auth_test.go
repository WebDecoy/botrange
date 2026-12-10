package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestAuthSecretsCheckPrintsAvailabilityButNotValues(t *testing.T) {
	t.Setenv("BOTRANGE_AUTH_USERNAME", "synthetic-auth")
	t.Setenv("BOTRANGE_AUTH_PASSWORD", "fixture-password")
	command := newAuthSecretsCheck()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetArgs([]string{"--config", "../../testdata/authenticated-flow-config.yaml"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	for _, expected := range []string{"secrets=available", "count=2", "providers=environment", "values_printed=false", "traffic_sent=false"} {
		if !strings.Contains(text, expected) {
			t.Fatalf("missing %q in %q", expected, text)
		}
	}
	if strings.Contains(text, "synthetic-auth") || strings.Contains(text, "fixture-password") {
		t.Fatalf("secret value was printed: %q", text)
	}
}
