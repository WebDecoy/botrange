package investigation

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/webdecoy/botrange/internal/schemaio"
)

func TestPublishedInvestigationSchemasValidateOwnedProfileAndArtifact(t *testing.T) {
	profile, _, err := ReadProfile(filepath.Join("..", "..", "testdata", "investigation-profile.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	profileData, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(profilePath, profileData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "investigation-profile.v1.schema.json"), profilePath); err != nil {
		t.Fatal(err)
	}

	agent := &scriptedAgent{decisions: []AgentDecision{{Proposal: followupProposal()}, {Stop: true, StopReason: "The relevant authorized hypothesis was tested."}}}
	artifact, err := Run(context.Background(), EngineInput{InvestigationID: "schema-contract", Profile: fixtureProfile(), Provider: ProviderProvenance{Provider: "fixture", Model: "deterministic", Adapter: "fake-provider-v1", Mode: "deterministic_test"}, Agent: agent, Executor: &fixtureExecutor{}})
	if err != nil {
		t.Fatal(err)
	}
	artifactPath := filepath.Join(t.TempDir(), "investigation.json")
	if err := WriteArtifact(artifactPath, artifact); err != nil {
		t.Fatal(err)
	}
	if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "investigation.v1.schema.json"), artifactPath); err != nil {
		t.Fatal(err)
	}
}
