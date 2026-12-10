package schemaio

import (
	"os"
	"path/filepath"
	"sort"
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
