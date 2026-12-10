package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestScenarioValidateCommandReportsExactSourceDigest(t *testing.T) {
	command := newScenarioValidate()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetArgs([]string{"../../docs/examples/scenario-read-only.yaml"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"scenario_validation=passed", "schema=scenario.v1", "id=contributor-catalog-read", "version=1", "sha256="} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("output %q is missing %q", output.String(), expected)
		}
	}
}
