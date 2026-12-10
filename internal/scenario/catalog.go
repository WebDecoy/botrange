package scenario

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/webdecoy/botrange/internal/config"
	"github.com/webdecoy/botrange/internal/model"
	"gopkg.in/yaml.v3"
)

//go:embed catalog/*.yaml scenario.schema.json
var catalogFS embed.FS

var compiledSchema struct {
	once  sync.Once
	value *jsonschema.Schema
	err   error
}

var oatPattern = regexp.MustCompile(`^OAT-(00[1-9]|0[12][0-9])$`)
var registryOwnedOWASPPattern = regexp.MustCompile(`^API[0-9]+:`)
var outcomeAssertionIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

const maxScenarioFileBytes = 256 << 10

var supportedActions = map[string]bool{
	"reset-reference":             true,
	"seed-synthetic-accounts":     true,
	"remove-synthetic-accounts":   true,
	"assert-clean-reference":      true,
	"submit-login":                true,
	"fetch-catalog":               true,
	"fetch-product":               true,
	"fetch-api-product":           true,
	"probe-public-path":           true,
	"benign-browse":               true,
	"synthetic-checkout":          true,
	"guess-synthetic-coupons":     true,
	"reserve-synthetic-inventory": true,
	"synthetic-expedite":          true,
	"credential-spray":            true,
	"rate-capped-search":          true,
	"synthetic-contact":           true,
	"synthetic-signup-burst":      true,
	"solve-synthetic-challenge":   true,
}

func LoadCatalog() ([]model.Scenario, error) {
	entries, err := fs.ReadDir(catalogFS, "catalog")
	if err != nil {
		return nil, err
	}
	var out []model.Scenario
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		data, err := catalogFS.ReadFile("catalog/" + entry.Name())
		if err != nil {
			return nil, err
		}
		s, err := decode(data)
		if err != nil {
			return nil, fmt.Errorf("catalog/%s: %w", entry.Name(), err)
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// LoadFile validates one contributor scenario without adding it to the
// embedded catalog or sending traffic. The returned digest identifies the
// exact reviewed source bytes.
func LoadFile(path string) (model.Scenario, string, error) {
	var empty model.Scenario
	info, err := os.Stat(path)
	if err != nil {
		return empty, "", err
	}
	if !info.Mode().IsRegular() {
		return empty, "", fmt.Errorf("scenario path is not a regular file")
	}
	if info.Size() > maxScenarioFileBytes {
		return empty, "", fmt.Errorf("scenario file exceeds %d bytes", maxScenarioFileBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return empty, "", err
	}
	value, err := decode(data)
	if err != nil {
		return empty, "", err
	}
	digest := sha256.Sum256(data)
	return value, hex.EncodeToString(digest[:]), nil
}

func decode(data []byte) (model.Scenario, error) {
	var s model.Scenario
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return s, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("multiple YAML documents are not allowed")
		}
		return s, err
	}
	if err := validatePublishedSchema(s); err != nil {
		return s, fmt.Errorf("published JSON Schema validation: %w", err)
	}
	return s, Validate(s)
}

func validatePublishedSchema(value model.Scenario) error {
	compiledSchema.once.Do(func() {
		raw, err := catalogFS.ReadFile("scenario.schema.json")
		if err != nil {
			compiledSchema.err = err
			return
		}
		doc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
		if err != nil {
			compiledSchema.err = err
			return
		}
		compiler := jsonschema.NewCompiler()
		if err := compiler.AddResource("scenario.schema.json", doc); err != nil {
			compiledSchema.err = err
			return
		}
		compiledSchema.value, compiledSchema.err = compiler.Compile("scenario.schema.json")
	})
	if compiledSchema.err != nil {
		return compiledSchema.err
	}
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	instance, err := jsonschema.UnmarshalJSON(strings.NewReader(string(data)))
	if err != nil {
		return err
	}
	return compiledSchema.value.Validate(instance)
}

func Validate(s model.Scenario) error {
	var problems []error
	if s.Schema != model.ScenarioSchema {
		problems = append(problems, fmt.Errorf("schema must be %q", model.ScenarioSchema))
	}
	if s.ID == "" || s.Version < 1 || s.Title == "" {
		problems = append(problems, errors.New("id, positive version, and title are required"))
	}
	if !slices.Contains([]string{"attack", "baseline"}, s.Kind) {
		problems = append(problems, errors.New("kind must be attack or baseline"))
	}
	if len(s.OAT) == 0 {
		problems = append(problems, errors.New("at least one OAT ID is required"))
	}
	for _, id := range s.OAT {
		if !oatPattern.MatchString(id) {
			problems = append(problems, fmt.Errorf("invalid OAT ID %q", id))
		}
	}
	for _, reference := range s.OWASP {
		if strings.HasPrefix(reference, "ASVS-") || registryOwnedOWASPPattern.MatchString(reference) {
			problems = append(problems, fmt.Errorf("OWASP reference %q belongs in the versioned mapping registry, not a scenario", reference))
		}
	}
	if !slices.Contains([]string{"observe", "standard", "aggressive"}, s.MinimumPosture) {
		problems = append(problems, errors.New("min_posture must be observe, standard, or aggressive"))
	}
	if s.Target.Selector == "" || s.SafetyClass == "" || s.ResetAssertion == "" {
		problems = append(problems, errors.New("target.selector, safety_class, and reset_assertion are required"))
	}
	problems = append(problems, validateScenarioBudget(s.Budgets)...)
	if len(s.Runtimes) == 0 || len(s.Controllers) == 0 || len(s.Identities) == 0 {
		problems = append(problems, errors.New("runtime, controller, and identity dimensions must not be empty"))
	}
	for _, identity := range s.Identities {
		if !slices.Contains([]string{"undeclared", "declared", "validly_signed"}, identity) {
			problems = append(problems, fmt.Errorf("unsupported identity %q", identity))
		}
	}
	for _, step := range append(append(slices.Clone(s.Setup), s.Steps...), s.Cleanup...) {
		if !supportedActions[step.Action] {
			problems = append(problems, fmt.Errorf("unsupported action %q", step.Action))
		}
		if step.Repeat < 0 {
			problems = append(problems, fmt.Errorf("action %q repeat cannot be negative", step.Action))
		}
		for key, value := range step.Params {
			lower := strings.ToLower(key + "=" + value)
			if strings.Contains(lower, "password=") || strings.Contains(lower, "authorization=") || strings.Contains(lower, "cookie=") || strings.Contains(lower, "token=") {
				problems = append(problems, fmt.Errorf("action %q contains a literal secret-like parameter", step.Action))
			}
		}
	}
	stepActions := map[string]bool{}
	for _, step := range s.Steps {
		stepActions[step.Action] = true
	}
	nonStepActions := map[string]bool{}
	for _, step := range append(slices.Clone(s.Setup), s.Cleanup...) {
		nonStepActions[step.Action] = true
	}
	assertionIDs := map[string]bool{}
	for _, assertion := range s.OutcomeAssertions {
		if !outcomeAssertionIDPattern.MatchString(assertion.ID) || assertionIDs[assertion.ID] {
			problems = append(problems, fmt.Errorf("outcome assertion ID %q is invalid or duplicated", assertion.ID))
		}
		assertionIDs[assertion.ID] = true
		if !stepActions[assertion.Action] {
			problems = append(problems, fmt.Errorf("outcome assertion %q action %q is not a scenario step", assertion.ID, assertion.Action))
		}
		if nonStepActions[assertion.Action] {
			problems = append(problems, fmt.Errorf("outcome assertion %q action %q is ambiguous because setup or cleanup also uses it", assertion.ID, assertion.Action))
		}
		statuses := map[int]string{}
		categories := []struct {
			label  string
			values []int
		}{{"completed", assertion.CompletedStatuses}, {"partially_completed", assertion.PartiallyCompletedStatuses}, {"prevented", assertion.PreventedStatuses}}
		for _, category := range categories {
			for _, status := range category.values {
				if status < 100 || status > 599 {
					problems = append(problems, fmt.Errorf("outcome assertion %q status %d is invalid", assertion.ID, status))
				}
				if previous := statuses[status]; previous != "" {
					problems = append(problems, fmt.Errorf("outcome assertion %q status %d appears in %s and %s", assertion.ID, status, previous, category.label))
				}
				statuses[status] = category.label
			}
		}
		if len(assertion.CompletedStatuses) == 0 {
			problems = append(problems, fmt.Errorf("outcome assertion %q requires at least one completed status", assertion.ID))
		}
	}
	return errors.Join(problems...)
}

func validateScenarioBudget(b model.Budget) []error {
	var problems []error
	if b.Requests <= 0 || b.Requests > config.MaxRequests {
		problems = append(problems, fmt.Errorf("budgets.requests must be 1..%d", config.MaxRequests))
	}
	if b.Bytes <= 0 || b.Bytes > config.MaxBytes {
		problems = append(problems, fmt.Errorf("budgets.bytes must be 1..%d", config.MaxBytes))
	}
	if b.Mutations < 0 || b.Mutations > config.MaxMutations {
		problems = append(problems, fmt.Errorf("budgets.mutations must be 0..%d", config.MaxMutations))
	}
	if b.Concurrency <= 0 || b.Concurrency > config.MaxConcurrency {
		problems = append(problems, fmt.Errorf("budgets.concurrency must be 1..%d", config.MaxConcurrency))
	}
	if b.RatePerSec <= 0 || b.RatePerSec > config.MaxRatePerSec {
		problems = append(problems, fmt.Errorf("budgets.rate_per_second must be 1..%d", config.MaxRatePerSec))
	}
	if b.TimeoutSec <= 0 || b.TimeoutSec > config.MaxTimeoutSec {
		problems = append(problems, fmt.Errorf("budgets.timeout_seconds must be 1..%d", config.MaxTimeoutSec))
	}
	return problems
}

func Select(all []model.Scenario, ids []string) ([]model.Scenario, error) {
	byID := make(map[string]model.Scenario, len(all))
	for _, s := range all {
		byID[s.ID] = s
	}
	var selected []model.Scenario
	for _, id := range ids {
		s, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("unknown scenario %q", id)
		}
		selected = append(selected, s)
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i].ID < selected[j].ID })
	return selected, nil
}

func WithBaseline(all, selected []model.Scenario) ([]model.Scenario, error) {
	out := slices.Clone(selected)
	for _, value := range all {
		if value.Kind == "baseline" {
			return append(out, value), nil
		}
	}
	return nil, errors.New("versioned legitimate baseline is missing from catalog")
}
