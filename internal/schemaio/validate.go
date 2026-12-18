package schemaio

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/webdecoy/botrange/internal/coverage"
)

// ValidateFile validates one JSON document against a schema and resolves
// relative references from sibling JSON schema files in the same directory.
func ValidateFile(schemaPath, documentPath string) error {
	schemaPath, err := filepath.Abs(schemaPath)
	if err != nil {
		return err
	}
	documentPath, err = filepath.Abs(documentPath)
	if err != nil {
		return err
	}
	entries, err := filepath.Glob(filepath.Join(filepath.Dir(schemaPath), "*.json"))
	if err != nil {
		return err
	}
	sort.Strings(entries)
	compiler := jsonschema.NewCompiler()
	for _, entry := range entries {
		raw, readErr := os.ReadFile(entry)
		if readErr != nil {
			return readErr
		}
		document, decodeErr := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
		if decodeErr != nil {
			return fmt.Errorf("decode schema %s: %w", entry, decodeErr)
		}
		if addErr := compiler.AddResource(filepath.Base(entry), document); addErr != nil {
			return fmt.Errorf("register schema %s: %w", entry, addErr)
		}
		var metadata struct {
			ID string `json:"$id"`
		}
		if decodeErr := json.Unmarshal(raw, &metadata); decodeErr != nil {
			return fmt.Errorf("decode schema metadata %s: %w", entry, decodeErr)
		}
		if metadata.ID != "" {
			canonical, canonicalErr := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
			if canonicalErr != nil {
				return fmt.Errorf("decode canonical schema %s: %w", entry, canonicalErr)
			}
			if addErr := compiler.AddResource(metadata.ID, canonical); addErr != nil {
				return fmt.Errorf("register canonical schema %s: %w", entry, addErr)
			}
		}
	}
	compiled, err := compiler.Compile(filepath.Base(schemaPath))
	if err != nil {
		return fmt.Errorf("compile schema %s: %w", schemaPath, err)
	}
	raw, err := os.ReadFile(documentPath)
	if err != nil {
		return err
	}
	document, err := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
	if err != nil {
		return fmt.Errorf("decode document %s: %w", documentPath, err)
	}
	if err := compiled.Validate(document); err != nil {
		return fmt.Errorf("validate %s: %w", documentPath, err)
	}
	if compiled.ID == "https://botrange.dev/schemas/coverage-review.v1.schema.json" {
		var review coverage.Review
		if err := json.Unmarshal(raw, &review); err != nil {
			return fmt.Errorf("decode coverage review: %w", err)
		}
		if err := review.ValidateTotals(); err != nil {
			return fmt.Errorf("validate %s: %w", documentPath, err)
		}
	}
	return nil
}
