package uiserver

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/webdecoy/botrange/internal/assessment"
	"github.com/webdecoy/botrange/internal/evidencebundle"
	"github.com/webdecoy/botrange/internal/scoring"
)

const maxReport = 16 << 20
const maxLibrary = 48 << 20

type validators map[string]*jsonschema.Schema

func compileSchemas(dir fs.FS) (validators, error) {
	c := jsonschema.NewCompiler()
	v := validators{}
	ids := map[string]string{}
	for _, k := range []string{"report", "assessment", "manifest", "verdict"} {
		name := k + ".v1.schema.json"
		b, err := fs.ReadFile(dir, name)
		if err != nil {
			return nil, err
		}
		obj, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		metadata, _ := obj.(map[string]any)
		id, _ := metadata["$id"].(string)
		if id == "" {
			return nil, fmt.Errorf("%s has no schema ID", name)
		}
		if err := c.AddResource(id, obj); err != nil {
			return nil, err
		}
		if k == "assessment" || k == "report" || k == "manifest" {
			// Defer compilation until every local reference is registered.
			ids[k+".v1"] = id
		}
	}
	for schema, id := range ids {
		var err error
		v[schema], err = c.Compile(id)
		if err != nil {
			return nil, err
		}
	}
	return v, nil
}

func (v validators) validateDocument(b []byte, schema string) error {
	if len(b) > maxReport || v[schema] == nil {
		return invalid
	}
	obj, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil || v[schema].Validate(obj) != nil {
		return invalid
	}
	return nil
}

var invalid = errors.New("expected a valid assessment.v1 or report.v1 JSON file, up to 16 MiB")

func (v validators) check(b []byte) error {
	if len(b) > maxReport {
		return invalid
	}
	var meta struct {
		Schema string `json:"schema"`
	}
	if json.Unmarshal(b, &meta) != nil || (meta.Schema != "assessment.v1" && meta.Schema != "report.v1") || v[meta.Schema] == nil {
		return invalid
	}
	if v.validateDocument(b, meta.Schema) != nil {
		return invalid
	}
	if meta.Schema == "assessment.v1" {
		var r assessment.Report
		if json.Unmarshal(b, &r) != nil || assessment.Validate(r) != nil {
			return invalid
		}
		return nil
	}
	var r scoring.Report
	if json.Unmarshal(b, &r) != nil || len(r.CellMatrix) != r.Coverage.Planned {
		return invalid
	}
	seen := map[string]bool{}
	for _, cell := range r.CellMatrix {
		if seen[cell.CellID] {
			return invalid
		}
		seen[cell.CellID] = true
	}
	return nil
}

func verifiedBundle(result evidencebundle.Result) libraryItem {
	item := libraryItem{Report: string(result.Assessment), BundleIntegrity: "verified", BundleAuthentication: result.Status}
	if result.Status == "verified" {
		item.BundleIdentity = result.Inventory.Authentication.Identity
	}
	return item
}

func (v validators) load(files fs.FS, paths []string, trustedPublicKey string) ([]libraryItem, error) {
	if len(paths) > 20 {
		return nil, errors.New("at most 20 reports can be preloaded")
	}
	var library []libraryItem
	size := 0
	add := func(b []byte, item libraryItem) error {
		size += len(b)
		if size > maxLibrary {
			return errors.New("preloaded reports exceed 48 MiB")
		}
		if err := v.check(b); err != nil {
			return err
		}
		item.Report = string(b)
		library = append(library, item)
		return nil
	}
	if len(paths) == 0 {
		for _, name := range []string{"commerce", "commerce-prior", "scheduling-prior", "matrix"} {
			b, err := fs.ReadFile(files, "samples/"+name+".json")
			if err != nil {
				return nil, err
			}
			if err := add(b, libraryItem{}); err != nil {
				return nil, fmt.Errorf("sample %s: %w", name, err)
			}
		}
	}
	for _, path := range paths {
		archive := strings.HasSuffix(strings.ToLower(path), ".brbundle") || strings.HasSuffix(strings.ToLower(path), ".zip")
		info, err := os.Lstat(path)
		limit := int64(maxReport)
		if archive {
			limit = evidencebundle.MaxArchiveBytes
		}
		if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
			return nil, invalid
		}
		if archive {
			result, err := evidencebundle.ReadTrusted(path, trustedPublicKey)
			if err != nil {
				return nil, err
			}
			if err := add(result.Assessment, verifiedBundle(result)); err != nil {
				return nil, err
			}
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		actual, err := f.Stat()
		if err != nil || !os.SameFile(info, actual) {
			f.Close()
			return nil, invalid
		}
		data, err := io.ReadAll(io.LimitReader(f, maxReport+1))
		f.Close()
		if err != nil {
			return nil, err
		}
		if err := add(data, libraryItem{}); err != nil {
			return nil, err
		}
	}
	return library, nil
}

type selection struct {
	Baseline string `json:"baseline"`
	SHA      string `json:"sha"`
	Current  string `json:"current"`
	Revision bool   `json:"revision"`
}

func (v validators) compare(s selection) (*assessment.Comparison, error) {
	var a, b assessment.Report
	for k, entry := range []string{s.Baseline, s.Current} {
		data := []byte(entry)
		if v.check(data) != nil {
			return nil, invalid
		}
		r := []*assessment.Report{&a, &b}[k]
		if json.Unmarshal(data, r) != nil || r.Schema != "assessment.v1" || len(r.IntegrityErrors) > 0 {
			return nil, invalid
		}
	}
	if fmt.Sprintf("%x", sha256.Sum256([]byte(s.Baseline))) != s.SHA || s.Baseline == s.Current {
		return nil, invalid
	}
	if err := assessment.CompareReports(&b, a, s.Revision); err != nil {
		return nil, err
	}
	return b.Comparison, nil
}
