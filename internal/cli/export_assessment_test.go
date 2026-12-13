package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportAssessmentSARIFCLIUsesLogicalLocationsOnly(t *testing.T) {
	output := filepath.Join(t.TempDir(), "assessment.sarif.json")
	command := newRoot()
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&stdout)
	command.SetArgs([]string{"export", "sarif", "--report", filepath.Join("..", "..", "ui", "public", "samples", "commerce.json"), "--output", output})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "format=sarif-2.1.0") || !strings.Contains(stdout.String(), "findings=1") {
		t.Fatalf("unexpected export summary: %s", stdout.String())
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Runs []struct {
			Results []struct {
				LogicalLocations []struct {
					Kind string `json:"kind"`
				} `json:"logicalLocations"`
				Properties struct {
					LocationStatus string `json:"location_status"`
				} `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	result := document.Runs[0].Results[0]
	if result.LogicalLocations[0].Kind != "workflow" || result.Properties.LocationStatus != "not_provided" {
		t.Fatalf("untruthful SARIF location: %+v", result)
	}
	for _, forbidden := range []string{"physicalLocation", "artifactLocation", "startLine", "file://"} {
		if bytes.Contains(data, []byte(forbidden)) {
			t.Fatalf("invented source location %q", forbidden)
		}
	}
}
