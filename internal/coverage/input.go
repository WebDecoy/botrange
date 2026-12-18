// Package coverage compares redacted, owner-supplied automation observations
// with a separate policy. It never contacts a target or verifies a client.
package coverage

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/webdecoy/botrange/schemas"
)

type policy struct {
	Suite string `json:"suite"`
	Cases []rule `json:"cases"`
}

type rule struct {
	ID       string      `json:"id"`
	Purpose  string      `json:"purpose"`
	Identity string      `json:"identity"`
	Expect   string      `json:"expect"`
	Compare  *comparison `json:"compare"`
}

type comparison struct {
	Context   viewContext `json:"context"`
	Required  []string    `json:"required"`
	Forbidden []string    `json:"forbidden"`
}

type viewContext struct {
	Item     string `json:"item"`
	Role     string `json:"role"`
	Revision string `json:"revision"`
}

// Evidence holds redacted observations for one policy revision.
type Evidence struct {
	Schema       string            `json:"schema"`
	Unavailable  map[string]string `json:"unavailable,omitempty"`
	Suite        string            `json:"suite"`
	Source       string            `json:"source"`
	Observations []Observation     `json:"observations"`
}

// Observation records one attempted visit. HTTP and detector evidence are
// optional and independent of the policy outcome.
type Observation struct {
	HTTPStatus     int        `json:"http_status,omitempty"`
	DetectorAction string     `json:"detector_action,omitempty"`
	ID             string     `json:"id"`
	Purpose        string     `json:"purpose"`
	Identity       string     `json:"identity"`
	Outcome        string     `json:"outcome"`
	Invitation     Invitation `json:"invitation,omitzero"`
	HTML           *view      `json:"html,omitempty"`
	Markdown       *view      `json:"markdown,omitempty"`
}

type Invitation struct {
	SessionCreated *bool `json:"session_created,omitempty"`
	Consumed       *bool `json:"consumed,omitempty"`
	UserConfirmed  *bool `json:"user_confirmed,omitempty"`
}

type view struct {
	Context viewContext       `json:"context"`
	Facts   map[string]string `json:"facts"`
}

const maxBytes = 1 << 20

var contracts = sync.OnceValues(func() (map[string]*jsonschema.Schema, error) {
	compiler := jsonschema.NewCompiler()
	const name = "coverage.v1.schema.json"
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(schemas.Coverage))
	if err != nil {
		return nil, err
	}
	if err := compiler.AddResource(name, doc); err != nil {
		return nil, err
	}
	out := make(map[string]*jsonschema.Schema)
	for _, kind := range []string{"policy", "observations"} {
		out[kind], err = compiler.Compile(name + "#/$defs/" + kind)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
})

func read(path, kind string, dest any) error {
	data, err := readInput(path, kind)
	if err != nil {
		return err
	}
	return decode(data, kind, dest)
}

func readInput(path, kind string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a readable local regular file", kind)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open %s", kind)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read %s", kind)
	}
	return data, nil
}

func decode(data []byte, kind string, dest any) error {
	if len(data) > maxBytes {
		return fmt.Errorf("%s exceeds 1 MiB", kind)
	}
	if !jsontext.Value(data).IsValid() {
		return fmt.Errorf("%s must contain one valid JSON document with unique keys", kind)
	}
	c, err := contracts()
	if err != nil {
		return fmt.Errorf("compile coverage schema: %w", err)
	}
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("invalid JSON in %s", kind)
	}
	if err := c[kind].Validate(doc); err != nil {
		// Do not include raw evidence, keys or values from a validation error.
		var failure *jsonschema.ValidationError
		if errors.As(err, &failure) {
			for len(failure.Causes) > 0 {
				failure = failure.Causes[0]
			}
			if loc := failure.InstanceLocation; len(loc) >= 2 {
				if index, e := strconv.Atoi(loc[1]); e == nil {
					return fmt.Errorf("invalid coverage-%s.v1 at entry %d (see coverage.v1.schema.json)", kind, index+1)
				}
			}
		}
		return fmt.Errorf("invalid coverage-%s.v1 (see coverage.v1.schema.json)", kind)
	}
	return json.Unmarshal(data, dest)
}

// EvaluateFiles rejects ambiguous joins before producing any results.
func EvaluateFiles(policyPath, evidencePath string) (Report, error) {
	var p policy
	if err := read(policyPath, "policy", &p); err != nil {
		return Report{}, err
	}
	report, _, err := evaluateRecording(p, evidencePath)
	return report, err
}

// EvaluateRecording checks a saved observation file against an embedded
// policy, retaining the original observation order for fixture replay.
func EvaluateRecording(policyJSON []byte, path string) (Report, Evidence, error) {
	var p policy
	if err := decode(policyJSON, "policy", &p); err != nil {
		return Report{}, Evidence{}, err
	}
	return evaluateRecording(p, path)
}

func evaluateRecording(p policy, path string) (Report, Evidence, error) {
	var e Evidence
	if err := read(path, "observations", &e); err != nil {
		return Report{}, Evidence{}, err
	}
	report, err := compare(p, e)
	if err != nil {
		return Report{}, Evidence{}, err
	}
	return report, e, nil
}

// EvaluateJSON applies the same validation to in-memory fixture documents
// as to files supplied to the offline coverage command.
func EvaluateJSON(policyJSON, evidenceJSON []byte) (Report, error) {
	var p policy
	var e Evidence
	if err := decode(policyJSON, "policy", &p); err != nil {
		return Report{}, err
	}
	if err := decode(evidenceJSON, "observations", &e); err != nil {
		return Report{}, err
	}
	return compare(p, e)
}

func compare(p policy, e Evidence) (Report, error) {
	if p.Suite != e.Suite {
		return Report{}, errors.New("coverage suite revisions differ")
	}
	rules := make(map[string]rule)
	for _, r := range p.Cases {
		if _, ok := rules[r.ID]; ok {
			return Report{}, fmt.Errorf("duplicate policy case %s", r.ID)
		}
		if r.Compare != nil {
			for _, field := range r.Compare.Required {
				if slices.Contains(r.Compare.Forbidden, field) {
					return Report{}, fmt.Errorf("case %s both requires and forbids a field", r.ID)
				}
			}
		}
		rules[r.ID] = r
	}
	observations := make(map[string]Observation)
	for i, o := range e.Observations {
		r, ok := rules[o.ID]
		if !ok || r.Purpose != o.Purpose {
			return Report{}, fmt.Errorf("observation %d does not match a policy case and purpose", i+1)
		}
		if _, dup := observations[o.ID]; dup {
			return Report{}, fmt.Errorf("duplicate observation for %s", r.ID)
		}
		if r.Compare == nil && (o.HTML != nil || o.Markdown != nil) {
			return Report{}, fmt.Errorf("unexpected content evidence for %s", r.ID)
		}
		observations[o.ID] = o
	}
	for id := range e.Unavailable {
		if r, ok := rules[id]; !ok || r.Purpose != "qa-browser" {
			return Report{}, errors.New("browser unavailable reason requires a planned QA browser case")
		}
		if _, ok := observations[id]; ok {
			return Report{}, fmt.Errorf("case %s cannot be both observed and unavailable", id)
		}
	}
	report := Report{Schema: "coverage-report.v1", Suite: p.Suite, Source: e.Source}
	for _, r := range p.Cases {
		result := evaluate(r, observations[r.ID])
		if reason := e.Unavailable[r.ID]; reason != "" {
			result.Reasons = []string{reason}
		}
		report.Results = append(report.Results, result)
		report.Total.add(result.Status)
		if r.Expect == "served" {
			report.ServedControls.add(result.Status)
		} else {
			report.Restrictions.add(result.Status)
		}
	}
	return report, nil
}
