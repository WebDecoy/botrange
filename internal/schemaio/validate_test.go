package schemaio

import (
	"os"
	"path/filepath"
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
