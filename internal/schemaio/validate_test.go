package schemaio

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestValidateFileResolvesSiblingReferences(t *testing.T) {
	dir := t.TempDir()
	write := func(name, contents string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("child.json", `{"$id":"https://botrange.dev/schemas/child.json","type":"string","pattern":"^ok$"}`)
	schema := write("root.json", `{"$id":"https://botrange.dev/schemas/root.json","type":"object","required":["value"],"properties":{"value":{"$ref":"child.json"}}}`)
	valid := write("valid.document", `{"value":"ok"}`)
	invalid := write("invalid.document", `{"value":"not-ok"}`)
	if err := ValidateFile(schema, valid); err != nil {
		t.Fatalf("valid document rejected: %v", err)
	}
	if err := ValidateFile(schema, invalid); err == nil {
		t.Fatal("invalid document accepted")
	}
}

func TestFailureTaxonomyGoldenFixtures(t *testing.T) {
	schemas := filepath.Join("..", "..", "schemas")
	verdicts, err := filepath.Glob(filepath.Join("testdata", "verdict-states", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(verdicts)
	if len(verdicts) != 7 {
		t.Fatalf("verdict golden fixtures=%d, want 7", len(verdicts))
	}
	for _, fixture := range verdicts {
		t.Run(filepath.Base(fixture), func(t *testing.T) {
			if err := ValidateFile(filepath.Join(schemas, "verdict.v1.schema.json"), fixture); err != nil {
				t.Fatal(err)
			}
		})
	}
	if err := ValidateFile(filepath.Join(schemas, "report.v1.schema.json"), filepath.Join("testdata", "report-all-failure-states.json")); err != nil {
		t.Fatal(err)
	}
}

func TestVerdictBusinessOutcomeCarriesIndependentProvenanceAndCounts(t *testing.T) {
	dir := t.TempDir()
	valid := filepath.Join(dir, "verdict.json")
	document := `{"schema":"verdict.v1","cell_id":"cell","classification":"automation","identity":"not_presented","action":"block","business_effect":"completed","business_outcome":{"effect":"completed","assertions":[{"id":"checkout","action":"synthetic-checkout","attempts":2,"completed":1,"partially_completed":0,"prevented":1,"unobserved":0}],"provenance":{"observer":"worker","implementation":"scenario target-outcome evaluator","implementation_version":"1","connection_altered":true,"connection_altered_by":"BotRange egress boundary","captured_at":"2026-12-10T00:00:00Z","transport_attribution":"HTTP response status observed by the target runner; detector action was not used"}},"state":"observed","observed_at":"2026-12-10T00:00:00Z","applicable":true,"provenance":{"observer":"detector","implementation":"fixture detector","implementation_version":"1","connection_altered":false,"captured_at":"2026-12-10T00:00:00Z","transport_attribution":"none"}}`
	if err := os.WriteFile(valid, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateFile(filepath.Join("..", "..", "schemas", "verdict.v1.schema.json"), valid); err != nil {
		t.Fatal(err)
	}
}

func TestPublishedSchemasCompile(t *testing.T) {
	schemas, err := filepath.Glob(filepath.Join("..", "..", "schemas", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(schemas) == 0 {
		t.Fatal("no published schemas found")
	}
	document := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(document, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, schema := range schemas {
		t.Run(filepath.Base(schema), func(t *testing.T) {
			err := ValidateFile(schema, document)
			if err != nil && strings.Contains(err.Error(), "compile schema") {
				t.Fatal(err)
			}
		})
	}
}
