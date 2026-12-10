package owaspmap

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"sync"
)

const Schema = "owasp-mapping-registry.v1"

//go:embed owasp-mapping-registry.v1.json
var registryFS embed.FS

type Source struct {
	Kind      string `json:"kind"`
	Version   string `json:"version"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Retrieved string `json:"retrieved_at"`
}

type Mapping struct {
	OAT               string   `json:"oat"`
	Name              string   `json:"name"`
	ASVS              []string `json:"asvs"`
	APISecurityTop10  []string `json:"api_security_top_10"`
	RelatedReferences []string `json:"related_references"`
	Rationale         string   `json:"rationale"`
}

type Registry struct {
	Schema             string    `json:"schema"`
	Version            string    `json:"version"`
	ASVSVersion        string    `json:"asvs_version"`
	APISecurityVersion string    `json:"api_security_version"`
	OATOntologyVersion string    `json:"oat_ontology_version"`
	IndependentReview  string    `json:"independent_review"`
	Sources            []Source  `json:"sources"`
	Mappings           []Mapping `json:"mappings"`
	Limitation         string    `json:"limitation"`
	SHA256             string    `json:"-"`
}

var loaded struct {
	sync.Once
	registry Registry
	err      error
}

var (
	oatID  = regexp.MustCompile(`^OAT-(00[1-9]|0[12][0-9])$`)
	asvsID = regexp.MustCompile(`^ASVS-5\.0\.0-V[0-9]+\.[0-9]+\.[0-9]+$`)
	apiID  = regexp.MustCompile(`^API(?:10|[1-9]):2023$`)
	hexID  = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

var sourcePins = map[string]struct {
	version string
	url     string
	sha256  string
}{
	"api-security":      {"2023 at 33cea37b2ffde3e2e62f6b5d79a029a22a846633", "https://raw.githubusercontent.com/OWASP/API-Security/33cea37b2ffde3e2e62f6b5d79a029a22a846633/editions/2023/en/0x11-t10.md", "c396a9fc70a64ea6bccba608b482a99750f00f0ad6c283d6fbdd5c4d936040a3"},
	"asvs-mapping":      {"4.0.3 to 5.0.0 at v5.0.0_release", "https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0_release/5.0/mappings/mapping_v4.0.3_to_v5.0.0.yml", "6c906ac81c73b4fa3a065ac95fa776544bb6c237790bc76ebf23de430da88864"},
	"asvs-requirements": {"5.0.0 at v5.0.0_release", "https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0_release/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json", "8201b20eec2908c3380ac600c91c8ba746346fbb808859366abb232027532311"},
	"oat-ontology":      {"21-event ontology at 14da2ff2ca1f430b8c9d8742396fbc433a7240e6", "https://raw.githubusercontent.com/OWASP/www-project-automated-threats-to-web-applications/14da2ff2ca1f430b8c9d8742396fbc433a7240e6/tab_ontology.md", "a81b44cbfc9fb7de0284c16974c8995ea9e9e13575d02d2eb53929b0eec13568"},
}

func Current() (Registry, error) {
	loaded.Do(func() {
		raw, err := registryFS.ReadFile("owasp-mapping-registry.v1.json")
		if err != nil {
			loaded.err = err
			return
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&loaded.registry); err != nil {
			loaded.err = fmt.Errorf("decode OWASP mapping registry: %w", err)
			return
		}
		if err := rejectTrailingJSON(decoder); err != nil {
			loaded.err = err
			return
		}
		digest := sha256.Sum256(raw)
		loaded.registry.SHA256 = hex.EncodeToString(digest[:])
		loaded.err = Validate(loaded.registry)
	})
	return cloneRegistry(loaded.registry), loaded.err
}

func cloneRegistry(registry Registry) Registry {
	registry.Sources = slices.Clone(registry.Sources)
	registry.Mappings = slices.Clone(registry.Mappings)
	for index := range registry.Mappings {
		registry.Mappings[index].ASVS = slices.Clone(registry.Mappings[index].ASVS)
		registry.Mappings[index].APISecurityTop10 = slices.Clone(registry.Mappings[index].APISecurityTop10)
		registry.Mappings[index].RelatedReferences = slices.Clone(registry.Mappings[index].RelatedReferences)
	}
	return registry
}

func rejectTrailingJSON(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("decode OWASP mapping registry: trailing JSON value")
		}
		return fmt.Errorf("decode OWASP mapping registry trailing data: %w", err)
	}
	return nil
}

func Validate(registry Registry) error {
	var problems []error
	if registry.Schema != Schema || registry.Version == "" {
		problems = append(problems, errors.New("mapping registry schema and version are required"))
	}
	if registry.ASVSVersion != "5.0.0" || registry.APISecurityVersion != "2023" || registry.OATOntologyVersion == "" {
		problems = append(problems, errors.New("mapping registry source versions are not the pinned v1 set"))
	}
	if registry.IndependentReview != "pending" {
		problems = append(problems, errors.New("independent review must remain pending until a real review is recorded in a successor registry"))
	}
	if len(registry.Sources) != 4 {
		problems = append(problems, errors.New("mapping registry requires four pinned authoritative sources"))
	}
	sourceKinds := map[string]bool{}
	for _, source := range registry.Sources {
		if !slices.Contains([]string{"api-security", "asvs-mapping", "asvs-requirements", "oat-ontology"}, source.Kind) || sourceKinds[source.Kind] {
			problems = append(problems, fmt.Errorf("invalid or duplicate mapping source %q", source.Kind))
		}
		sourceKinds[source.Kind] = true
		if source.Version == "" || source.Retrieved == "" || !regexp.MustCompile(`^https://`).MatchString(source.URL) || !hexID.MatchString(source.SHA256) {
			problems = append(problems, fmt.Errorf("mapping source %q is not fully pinned", source.Kind))
		}
		pin, ok := sourcePins[source.Kind]
		if !ok || source.Version != pin.version || source.URL != pin.url || source.SHA256 != pin.sha256 {
			problems = append(problems, fmt.Errorf("mapping source %q differs from the reviewed v1 source pin", source.Kind))
		}
	}
	if len(registry.Mappings) != 21 {
		problems = append(problems, fmt.Errorf("mapping registry has %d OAT entries, want 21", len(registry.Mappings)))
	}
	seen := map[string]bool{}
	for index, mapping := range registry.Mappings {
		want := fmt.Sprintf("OAT-%03d", index+1)
		if mapping.OAT != want || !oatID.MatchString(mapping.OAT) || seen[mapping.OAT] {
			problems = append(problems, fmt.Errorf("mapping %d has invalid, duplicate, or unsorted OAT ID %q", index, mapping.OAT))
		}
		seen[mapping.OAT] = true
		if mapping.Name == "" || mapping.Rationale == "" {
			problems = append(problems, fmt.Errorf("mapping %s requires a name and rationale", mapping.OAT))
		}
		problems = append(problems, validateReferences(mapping.OAT, "ASVS", mapping.ASVS, asvsID)...)
		problems = append(problems, validateReferences(mapping.OAT, "API Security", mapping.APISecurityTop10, apiID)...)
		if !sortedUnique(mapping.RelatedReferences) {
			problems = append(problems, fmt.Errorf("mapping %s related references must be sorted and unique", mapping.OAT))
		}
	}
	if registry.Limitation == "" {
		problems = append(problems, errors.New("mapping registry limitation is required"))
	}
	return errors.Join(problems...)
}

func validateReferences(oat, kind string, values []string, pattern *regexp.Regexp) []error {
	if !sortedUnique(values) {
		return []error{fmt.Errorf("mapping %s %s references must be sorted and unique", oat, kind)}
	}
	var problems []error
	for _, value := range values {
		if !pattern.MatchString(value) {
			problems = append(problems, fmt.Errorf("mapping %s has invalid %s reference %q", oat, kind, value))
		}
	}
	return problems
}

func sortedUnique(values []string) bool {
	return sort.StringsAreSorted(values) && len(values) == len(slices.Compact(slices.Clone(values)))
}
