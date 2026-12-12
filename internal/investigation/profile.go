package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/webdecoy/botrange/internal/model"
	"gopkg.in/yaml.v3"
)

const ProfileSchema = "investigation-profile.v1"

const maxRoutes = 32
const maxAliases = 8
const maxVariants = 16

var identifierPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
var revisionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,255}$`)
var templatePattern = regexp.MustCompile(`\{([a-z][a-z0-9_-]{0,63})\}`)

type Profile struct {
	Schema            string              `yaml:"schema" json:"schema"`
	ID                string              `yaml:"id" json:"id"`
	Objective         string              `yaml:"objective" json:"objective"`
	Target            Target              `yaml:"target" json:"target"`
	SyntheticAccounts []SyntheticAccount  `yaml:"synthetic_accounts" json:"synthetic_accounts"`
	Routes            []Route             `yaml:"routes" json:"routes"`
	InitialScript     []ActionSelection   `yaml:"initial_script" json:"initial_script"`
	Lifecycle         Lifecycle           `yaml:"lifecycle" json:"lifecycle"`
	Budget            InvestigationBudget `yaml:"budget" json:"budget"`
	SourceSHA256      string              `yaml:"-" json:"source_sha256"`
}

type Target struct {
	Origin   string `yaml:"origin" json:"origin"`
	Revision string `yaml:"revision" json:"revision"`
	Source   string `yaml:"source" json:"source"`
}

type SyntheticAccount struct {
	Alias       string `yaml:"alias" json:"alias"`
	Description string `yaml:"description" json:"description"`
}

type Route struct {
	Browser          *BrowserWorkflow `yaml:"browser,omitempty" json:"browser,omitempty"`
	ID               string           `yaml:"id" json:"id"`
	Method           string           `yaml:"method" json:"method"`
	Path             string           `yaml:"path" json:"path"`
	Effect           string           `yaml:"effect" json:"effect"`
	Purpose          string           `yaml:"purpose" json:"purpose"`
	Source           string           `yaml:"source" json:"source"`
	BoundedImpact    string           `yaml:"bounded_impact" json:"bounded_impact"`
	Severity         string           `yaml:"severity" json:"severity"`
	Remediation      string           `yaml:"remediation" json:"remediation"`
	RetestGuidance   string           `yaml:"retest_guidance" json:"retest_guidance"`
	Accounts         []string         `yaml:"accounts" json:"accounts"`
	Variants         []Variant        `yaml:"variants" json:"variants"`
	ExpectedBehavior ExpectedBehavior `yaml:"expected_behavior" json:"expected_behavior"`
}

type Variant struct {
	ID    string            `yaml:"id" json:"id"`
	Query map[string]string `yaml:"query,omitempty" json:"query,omitempty"`
	Form  map[string]string `yaml:"form,omitempty" json:"form,omitempty"`
}

type ExpectedBehavior struct {
	Outcome          string `yaml:"outcome" json:"outcome"`
	Statuses         []int  `yaml:"statuses" json:"statuses"`
	JSONField        string `yaml:"json_field" json:"json_field"`
	Equals           string `yaml:"equals" json:"equals"`
	ConfusingSuccess bool   `yaml:"confusing_success" json:"confusing_success"`
}

type ActionSelection struct {
	ActionID     string `yaml:"action_id" json:"action_id"`
	AccountAlias string `yaml:"account_alias" json:"account_alias"`
	VariantID    string `yaml:"variant_id" json:"variant_id"`
}

type Lifecycle struct {
	Mode           string `yaml:"mode" json:"mode"`
	ResetAfterEach bool   `yaml:"reset_after_each" json:"reset_after_each"`
	ResumeMutation bool   `yaml:"resume_mutation" json:"resume_mutation"`
}

type InvestigationBudget struct {
	Traffic      model.Budget `yaml:"traffic" json:"traffic"`
	MaxTurns     int          `yaml:"max_turns" json:"max_turns"`
	MaxFollowups int          `yaml:"max_followups" json:"max_followups"`
}

func ReadProfile(filename string) (Profile, []byte, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return Profile{}, nil, err
	}
	var profile Profile
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&profile); err != nil {
		return Profile{}, nil, fmt.Errorf("decode investigation profile: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); err == nil {
		return Profile{}, nil, errors.New("investigation profile contains multiple YAML documents")
	}
	digest := sha256.Sum256(data)
	profile.SourceSHA256 = hex.EncodeToString(digest[:])
	if err := ValidateProfile(profile); err != nil {
		return Profile{}, nil, err
	}
	return profile, data, nil
}

func ValidateProfile(profile Profile) error {
	var problems []error
	if profile.Schema != ProfileSchema || !identifierPattern.MatchString(profile.ID) {
		problems = append(problems, errors.New("investigation profile requires schema and a bounded id"))
	}
	if !safeText(profile.Objective, 1024) {
		problems = append(problems, errors.New("investigation objective must be bounded public text"))
	}
	if err := validateTarget(profile.Target); err != nil {
		problems = append(problems, err)
	}
	if len(profile.SyntheticAccounts) == 0 || len(profile.SyntheticAccounts) > maxAliases {
		problems = append(problems, fmt.Errorf("investigation profile requires 1..%d synthetic account aliases", maxAliases))
	}
	aliases := map[string]bool{}
	for _, account := range profile.SyntheticAccounts {
		if !identifierPattern.MatchString(account.Alias) || aliases[account.Alias] || !safeText(account.Description, 256) {
			problems = append(problems, errors.New("synthetic account aliases and descriptions must be unique bounded public values"))
		}
		aliases[account.Alias] = true
	}
	if len(profile.Routes) == 0 || len(profile.Routes) > maxRoutes {
		problems = append(problems, fmt.Errorf("investigation profile requires 1..%d routes", maxRoutes))
	}
	routes := map[string]Route{}
	for _, route := range profile.Routes {
		if err := validateRoute(route, aliases); err != nil {
			problems = append(problems, fmt.Errorf("route %q: %w", route.ID, err))
		}
		if _, exists := routes[route.ID]; exists {
			problems = append(problems, fmt.Errorf("duplicate route id %q", route.ID))
		}
		routes[route.ID] = route
	}
	if len(profile.InitialScript) == 0 || len(profile.InitialScript) > profile.Budget.MaxTurns {
		problems = append(problems, errors.New("initial script must be nonempty and fit within the investigation turn budget"))
	}
	seenInitial := map[string]bool{}
	for _, selection := range profile.InitialScript {
		if _, err := Resolve(profile, selection); err != nil {
			problems = append(problems, fmt.Errorf("initial script: %w", err))
		}
		key := selectionKey(selection)
		if seenInitial[key] {
			problems = append(problems, errors.New("initial script contains a duplicate action selection"))
		}
		seenInitial[key] = true
	}
	if profile.Lifecycle.Mode != "read_only" && profile.Lifecycle.Mode != "managed" {
		problems = append(problems, errors.New("investigation lifecycle mode must be read_only or managed"))
	}
	if profile.Lifecycle.ResumeMutation {
		problems = append(problems, errors.New("investigation profiles cannot automatically resume mutations"))
	}
	if profile.Lifecycle.Mode == "read_only" {
		for _, route := range profile.Routes {
			if route.Effect == "mutation" {
				problems = append(problems, errors.New("read_only investigation profile contains a mutation route"))
				break
			}
		}
	}
	for _, route := range profile.Routes {
		if route.Browser != nil && (profile.Lifecycle.Mode != "managed" || !profile.Lifecycle.ResetAfterEach) {
			problems = append(problems, errors.New("browser investigations require managed lifecycle with reset_after_each"))
		}
	}
	if err := validateBudget(profile.Budget); err != nil {
		problems = append(problems, err)
	}
	return errors.Join(problems...)
}

func validateTarget(target Target) error {
	parsed, err := url.Parse(target.Origin)
	if err != nil || !slices.Contains([]string{"http", "https"}, parsed.Scheme) || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return errors.New("investigation target origin must be an absolute HTTP or HTTPS origin")
	}
	if !revisionPattern.MatchString(target.Revision) || !safeText(target.Source, 512) {
		return errors.New("investigation target requires a pinned revision and source")
	}
	return nil
}

func validateRoute(route Route, aliases map[string]bool) error {
	if !identifierPattern.MatchString(route.ID) || !slices.Contains([]string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}, route.Method) {
		return errors.New("id or method is invalid")
	}
	if route.Effect != "read" && route.Effect != "mutation" {
		return errors.New("effect must be read or mutation")
	}
	if route.Effect == "read" && route.Method != http.MethodGet && route.Method != http.MethodHead {
		return errors.New("read routes must use GET or HEAD")
	}
	if route.Effect == "mutation" && (route.Method == http.MethodGet || route.Method == http.MethodHead) {
		return errors.New("mutation routes must not use GET or HEAD")
	}
	if !validPathTemplate(route.Path) || !safeText(route.Purpose, 512) || !safeText(route.Source, 512) || !safeText(route.BoundedImpact, 512) || !slices.Contains([]string{"informational", "low", "medium", "high", "critical"}, route.Severity) || !safeText(route.Remediation, 1024) || !safeText(route.RetestGuidance, 512) {
		return errors.New("path, purpose, or source is invalid")
	}
	for _, match := range templatePattern.FindAllStringSubmatch(route.Path, -1) {
		if match[1] != "account" {
			return errors.New("only the synthetic {account} path template is supported")
		}
	}
	if strings.Contains(route.Path, "{account}") && len(route.Accounts) == 0 {
		return errors.New("account-templated routes require allowed aliases")
	}
	seenAccounts := map[string]bool{}
	for _, alias := range route.Accounts {
		if !aliases[alias] || seenAccounts[alias] {
			return errors.New("route contains an unknown or duplicate synthetic alias")
		}
		seenAccounts[alias] = true
	}
	if len(route.Variants) == 0 || len(route.Variants) > maxVariants {
		return fmt.Errorf("route requires 1..%d variants", maxVariants)
	}
	seenVariants := map[string]bool{}
	for _, variant := range route.Variants {
		if !identifierPattern.MatchString(variant.ID) || seenVariants[variant.ID] || !validFixedValues(variant.Query) || !validFixedValues(variant.Form) || len(variant.Query)+len(variant.Form) > 16 {
			return errors.New("route variant is invalid")
		}
		if route.Method == http.MethodGet && len(variant.Form) != 0 {
			return errors.New("GET variants cannot contain a form body")
		}
		seenVariants[variant.ID] = true
	}
	if route.Browser != nil {
		if route.Method != "POST" || route.Effect != "mutation" || len(route.Accounts) != 0 || len(route.Variants) != 1 || len(route.Variants[0].Query)+len(route.Variants[0].Form) != 0 {
			return errors.New("browser actions require POST mutation, no accounts, and one empty variant")
		}
		if err := ValidateBrowserWorkflow(*route.Browser); err != nil {
			return err
		}
	}
	return validateExpected(route.ExpectedBehavior)
}

func validateExpected(expected ExpectedBehavior) error {
	if !slices.Contains([]string{"allowed", "denied", "not_found", "unchanged", "changed"}, expected.Outcome) || len(expected.Statuses) == 0 || len(expected.Statuses) > 16 || !safeJSONField(expected.JSONField) || !safeText(expected.Equals, 256) {
		return errors.New("expected behavior is invalid")
	}
	for _, status := range expected.Statuses {
		if status < 100 || status > 599 {
			return errors.New("expected status is invalid")
		}
	}
	if expected.ConfusingSuccess && !slices.Contains(expected.Statuses, http.StatusOK) {
		return errors.New("confusing_success requires HTTP 200 in expected statuses")
	}
	return nil
}

func validateBudget(budget InvestigationBudget) error {
	traffic := budget.Traffic
	if traffic.Requests < 1 || traffic.Requests > 100 || traffic.Bytes < 1 || traffic.Bytes > 8<<20 || traffic.Mutations < 0 || traffic.Mutations > 20 || traffic.Concurrency < 1 || traffic.Concurrency > 2 || traffic.RatePerSec < 1 || traffic.RatePerSec > 5 || traffic.TimeoutSec < 1 || traffic.TimeoutSec > 180 || budget.MaxTurns < 1 || budget.MaxTurns > 19 || budget.MaxFollowups < 0 || budget.MaxFollowups > 12 {
		return errors.New("investigation budget exceeds compiled investigative ceilings")
	}
	return nil
}

type ResolvedAction struct {
	Selection ActionSelection
	Route     Route
	Variant   Variant
	Path      string
}

func Resolve(profile Profile, selection ActionSelection) (ResolvedAction, error) {
	var route Route
	found := false
	for _, candidate := range profile.Routes {
		if candidate.ID == selection.ActionID {
			route, found = candidate, true
			break
		}
	}
	if !found {
		return ResolvedAction{}, errors.New("action_id is outside the authorized profile")
	}
	if len(route.Accounts) == 0 {
		if selection.AccountAlias != "none" {
			return ResolvedAction{}, errors.New("action does not accept an account alias")
		}
	} else if !slices.Contains(route.Accounts, selection.AccountAlias) {
		return ResolvedAction{}, errors.New("account alias is outside the authorized route")
	}
	var variant Variant
	found = false
	for _, candidate := range route.Variants {
		if candidate.ID == selection.VariantID {
			variant, found = candidate, true
			break
		}
	}
	if !found {
		return ResolvedAction{}, errors.New("variant_id is outside the authorized route")
	}
	resolvedPath := strings.ReplaceAll(route.Path, "{account}", url.PathEscape(selection.AccountAlias))
	if !validResolvedPath(resolvedPath) {
		return ResolvedAction{}, errors.New("resolved route path is invalid")
	}
	return ResolvedAction{Selection: selection, Route: route, Variant: variant, Path: resolvedPath}, nil
}

func validPathTemplate(value string) bool {
	if value == "" || len(value) > 1024 || !strings.HasPrefix(value, "/") || strings.ContainsAny(value, "?#\\\x00\r\n") {
		return false
	}
	probe := templatePattern.ReplaceAllString(value, "synthetic")
	return validResolvedPath(probe)
}

func validResolvedPath(value string) bool {
	clean := path.Clean(value)
	return strings.HasPrefix(value, "/") && clean == value && !strings.Contains(value, "..")
}

func validFixedValues(values map[string]string) bool {
	for key, value := range values {
		if !identifierPattern.MatchString(key) || !safeText(value, 256) || strings.Contains(strings.ToLower(key), "password") || strings.Contains(strings.ToLower(key), "token") || strings.Contains(strings.ToLower(key), "secret") {
			return false
		}
	}
	return true
}

func safeJSONField(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, part := range strings.Split(value, ".") {
		if !identifierPattern.MatchString(part) {
			return false
		}
	}
	return true
}

func safeText(value string, limit int) bool {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > limit {
		return false
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

func CanonicalJSON(profile Profile) ([]byte, error) {
	return json.Marshal(profile)
}
