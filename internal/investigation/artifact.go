package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const ArtifactSchema = "investigation.v1"

type Artifact struct {
	Schema          string              `json:"schema"`
	InvestigationID string              `json:"investigation_id"`
	ProfileID       string              `json:"profile_id"`
	ProfileSHA256   string              `json:"profile_sha256"`
	Objective       string              `json:"objective"`
	Target          Target              `json:"target"`
	Provider        ProviderProvenance  `json:"provider"`
	StartedAt       time.Time           `json:"started_at"`
	FinishedAt      time.Time           `json:"finished_at"`
	State           string              `json:"state"`
	Plan            []PlanEntry         `json:"plan"`
	ToolActivity    []ToolActivity      `json:"tool_activity"`
	Observations    []Observation       `json:"observations"`
	Hypotheses      []Hypothesis        `json:"hypotheses"`
	PolicyDecisions []PolicyRecord      `json:"policy_decisions"`
	Evidence        []EvidenceReference `json:"evidence"`
	Findings        []Finding           `json:"findings"`
	CoverageGaps    []string            `json:"coverage_gaps"`
	RuledOut        []string            `json:"ruled_out_hypotheses"`
	Limitations     []string            `json:"limitations"`
	Costs           Costs               `json:"costs"`
}

type ProviderProvenance struct {
	ReasoningEffort string `json:"reasoning_effort,omitempty"`
	Provider        string `json:"provider"`
	Model           string `json:"model"`
	Adapter         string `json:"adapter"`
	Mode            string `json:"mode"`
}

type PlanEntry struct {
	Sequence    int             `json:"sequence"`
	Kind        string          `json:"kind"`
	Selection   ActionSelection `json:"selection"`
	Explanation string          `json:"explanation"`
}

type ToolActivity struct {
	Sequence    int             `json:"sequence"`
	Selection   ActionSelection `json:"selection"`
	PolicyState string          `json:"policy_state"`
	Execution   string          `json:"execution"`
	Observation string          `json:"observation_id,omitempty"`
}

type Context struct {
	Untrusted   bool   `json:"untrusted"`
	ContentType string `json:"content_type"`
	Text        string `json:"text"`
	SHA256      string `json:"sha256"`
	Redacted    bool   `json:"redacted"`
	Truncated   bool   `json:"truncated"`
}

type Observation struct {
	ID               string           `json:"id"`
	Selection        ActionSelection  `json:"selection"`
	Status           int              `json:"status"`
	ExpectedBehavior ExpectedBehavior `json:"expected_behavior"`
	ObservedBehavior string           `json:"observed_behavior"`
	Evaluation       string           `json:"evaluation"`
	Explanation      string           `json:"explanation"`
	Context          Context          `json:"context"`
	EvidenceRefs     []string         `json:"evidence_refs"`
}

type Hypothesis struct {
	ID               string          `json:"id"`
	Statement        string          `json:"statement"`
	Expected         string          `json:"expected"`
	Explanation      string          `json:"explanation"`
	BasedOn          []string        `json:"based_on_observations"`
	ProposedFollowup ActionSelection `json:"proposed_follow_up"`
	State            string          `json:"state"`
}

type PolicyRecord struct {
	Sequence int      `json:"sequence"`
	Proposal Proposal `json:"proposal"`
	Allowed  bool     `json:"allowed"`
	Reason   string   `json:"reason"`
}

type EvidenceReference struct {
	ID       string `json:"id"`
	CellID   string `json:"cell_id"`
	Kind     string `json:"kind"`
	Path     string `json:"path"`
	SHA256   string `json:"sha256"`
	Sequence int    `json:"sequence"`
}

type Finding struct {
	ID                   string            `json:"id"`
	State                string            `json:"state"`
	Title                string            `json:"title"`
	Action               ActionSelection   `json:"action"`
	EvidenceRefs         []string          `json:"evidence_refs"`
	ReproductionRefs     []string          `json:"reproduction_evidence_refs"`
	ExpectedBehavior     string            `json:"expected_behavior"`
	ObservedBehavior     string            `json:"observed_behavior"`
	Prerequisites        []string          `json:"prerequisites"`
	MinimalReproduction  []ActionSelection `json:"minimal_reproduction"`
	Impact               string            `json:"bounded_impact"`
	Severity             string            `json:"severity"`
	SeverityRationale    string            `json:"severity_rationale"`
	Remediation          string            `json:"remediation"`
	Retest               string            `json:"retest_guidance"`
	Limitations          []string          `json:"limitations"`
	ReproductionVerified bool              `json:"reproduction_verified"`
}

type Costs struct {
	Requests      int   `json:"requests"`
	ResponseBytes int64 `json:"response_bytes"`
	Mutations     int   `json:"mutations"`
	Turns         int   `json:"turns"`
	InputTokens   int   `json:"input_tokens"`
	OutputTokens  int   `json:"output_tokens"`
	LatencyMS     int64 `json:"latency_ms"`
}

func Evaluate(route Route, status int, body []byte, contentType string, redactFields []string) Observation {
	context := RedactContext(body, contentType, redactFields, 2048)
	observation := Observation{Status: status, ExpectedBehavior: route.ExpectedBehavior, Context: context, Evaluation: "inconclusive", ObservedBehavior: "business behavior could not be established", Explanation: "HTTP status alone is not treated as business success"}
	statusMatched := slices.Contains(route.ExpectedBehavior.Statuses, status)
	var decoded any
	decodedOK := json.Unmarshal(body, &decoded) == nil
	actual, found := lookupJSONField(decoded, route.ExpectedBehavior.JSONField)
	if !statusMatched {
		observation.Evaluation = "deviated"
		observation.ObservedBehavior = fmt.Sprintf("HTTP %d was outside the expected statuses", status)
		if decodedOK && found {
			observation.ObservedBehavior = fmt.Sprintf("HTTP %d; %s=%s", status, route.ExpectedBehavior.JSONField, bounded(fmt.Sprint(actual), 256))
		}
		observation.Explanation = "status evidence contradicted the pinned expectation"
		return observation
	}
	if !decodedOK {
		observation.Explanation = "the bounded response was not valid JSON for the required business assertion"
		return observation
	}
	if !found {
		observation.Explanation = "the required business assertion field was absent"
		return observation
	}
	actualText := fmt.Sprint(actual)
	observation.ObservedBehavior = route.ExpectedBehavior.JSONField + "=" + bounded(actualText, 256)
	if actualText == route.ExpectedBehavior.Equals {
		observation.Evaluation = "matched"
		observation.Explanation = "status and independent business assertion matched the pinned expectation"
	} else {
		observation.Evaluation = "deviated"
		observation.Explanation = "the independent business assertion contradicted the pinned expectation"
	}
	return observation
}

func RedactContext(body []byte, contentType string, redactFields []string, limit int) Context {
	original := append([]byte(nil), body...)
	digest := sha256.Sum256(body)
	result := Context{Untrusted: true, ContentType: bounded(contentType, 128), SHA256: hex.EncodeToString(digest[:])}
	var decoded any
	if json.Unmarshal(body, &decoded) == nil {
		redacted := map[string]bool{"password": true, "token": true, "secret": true, "authorization": true, "cookie": true, "email": true}
		for _, field := range redactFields {
			redacted[strings.ToLower(field)] = true
		}
		decoded = redactJSON(decoded, redacted)
		if encoded, err := json.Marshal(decoded); err == nil {
			body = encoded
		}
	} else if isTextualContent(contentType) {
		body = redactUnstructured(body)
	} else {
		body = []byte("[NON_TEXT_CONTENT_OMITTED]")
	}
	result.Redacted = !bytes.Equal(original, body)
	if limit < 1 {
		limit = 1
	}
	if len(body) > limit {
		body = body[:limit]
		result.Truncated = true
	}
	result.Text = string(body)
	return result
}

var authorizationSecretPattern = regexp.MustCompile(`(?i)(authorization\s*[=:]\s*)(?:bearer\s+)?[^\s"'&;<>]+`)
var structuredSecretPattern = regexp.MustCompile(`(?i)(password|passcode|token|secret|cookie|api[_-]?key|session)(\s*[=:]\s*["']?)[^\s"'&;<>]+`)
var bearerSecretPattern = regexp.MustCompile(`(?i)bearer\s+[a-z0-9._~+/=-]{8,}`)
var emailPattern = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)

func redactUnstructured(body []byte) []byte {
	redacted := authorizationSecretPattern.ReplaceAll(body, []byte("$1[REDACTED]"))
	redacted = structuredSecretPattern.ReplaceAll(redacted, []byte("$1$2[REDACTED]"))
	redacted = bearerSecretPattern.ReplaceAll(redacted, []byte("Bearer [REDACTED]"))
	return emailPattern.ReplaceAll(redacted, []byte("[REDACTED_EMAIL]"))
}

func isTextualContent(contentType string) bool {
	contentType = strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	return strings.HasPrefix(contentType, "text/") || slices.Contains([]string{"application/xhtml+xml", "application/xml", "application/javascript", "application/x-www-form-urlencoded"}, contentType)
}

func ValidateArtifact(artifact Artifact) error {
	if artifact.Schema != ArtifactSchema || !identifierPattern.MatchString(artifact.InvestigationID) || !identifierPattern.MatchString(artifact.ProfileID) || !validDigest(artifact.ProfileSHA256) || !safeText(artifact.Objective, 1024) || artifact.StartedAt.IsZero() || artifact.FinishedAt.Before(artifact.StartedAt) || !slices.Contains([]string{"completed", "cancelled", "timeout", "provider_error", "policy_stopped", "reset_failed", "health_stopped", "crashed"}, artifact.State) {
		return errors.New("investigation artifact header is invalid")
	}
	if err := validateTarget(artifact.Target); err != nil {
		return err
	}
	if artifact.Provider.Provider == "codex" && (artifact.Provider.ReasoningEffort == "" || artifact.Provider.Adapter != "codex-cli-v1" || artifact.Provider.Mode != "interactive_host") {
		return errors.New("Codex provenance requires explicit reasoning effort and adapter")
	}
	if artifact.Provider.ReasoningEffort != "" && !slices.Contains([]string{"low", "medium", "high"}, artifact.Provider.ReasoningEffort) {
		return errors.New("invalid provider reasoning effort")
	}
	if !safeText(artifact.Provider.Provider, 128) || !safeText(artifact.Provider.Model, 256) || !safeText(artifact.Provider.Adapter, 128) || !safeText(artifact.Provider.Mode, 128) {
		return errors.New("investigation artifact provider provenance is incomplete")
	}
	plans := map[int]PlanEntry{}
	for _, entry := range artifact.Plan {
		if entry.Sequence < 1 || plans[entry.Sequence].Sequence != 0 || !slices.Contains([]string{"initial", "follow_up", "trusted_reproduction"}, entry.Kind) || !validSelection(entry.Selection) || !safeText(entry.Explanation, 512) {
			return errors.New("investigation plan entry is invalid")
		}
		plans[entry.Sequence] = entry
	}
	evidence := map[string]EvidenceReference{}
	for _, reference := range artifact.Evidence {
		if !identifierPattern.MatchString(reference.ID) || reference.CellID == "" || reference.Kind == "" || !safeRelativePath(reference.Path) || !validDigest(reference.SHA256) || reference.Sequence < 1 || evidence[reference.ID].ID != "" {
			return errors.New("investigation evidence reference is invalid")
		}
		evidence[reference.ID] = reference
	}
	observations := map[string]Observation{}
	for _, observation := range artifact.Observations {
		if !identifierPattern.MatchString(observation.ID) || !validSelection(observation.Selection) || observation.Status < 100 || observation.Status > 599 || !slices.Contains([]string{"matched", "deviated", "inconclusive"}, observation.Evaluation) || !safeText(observation.ObservedBehavior, 512) || !safeText(observation.Explanation, 512) || len(observation.EvidenceRefs) == 0 || !refsExist(observation.EvidenceRefs, evidence) || !observation.Context.Untrusted || !validDigest(observation.Context.SHA256) || len(observation.Context.Text) > 2048 || observations[observation.ID].ID != "" {
			return errors.New("investigation observation is invalid")
		}
		observations[observation.ID] = observation
	}
	activity := map[int]ToolActivity{}
	for _, record := range artifact.ToolActivity {
		_, planned := plans[record.Sequence]
		if record.Sequence < 1 || !planned || activity[record.Sequence].Sequence != 0 || !validSelection(record.Selection) || !slices.Contains([]string{"allowed", "denied"}, record.PolicyState) || !slices.Contains([]string{"executed", "not_executed", "failed", "budget_stopped"}, record.Execution) {
			return errors.New("investigation tool activity is invalid")
		}
		if record.Execution == "executed" {
			if observations[record.Observation].ID == "" {
				return errors.New("investigation tool activity references an unknown observation")
			}
		} else if record.Observation != "" {
			return errors.New("unexecuted investigation tool activity claims an observation")
		}
		activity[record.Sequence] = record
	}
	policy := map[int]PolicyRecord{}
	for _, record := range artifact.PolicyDecisions {
		_, planned := plans[record.Sequence]
		if record.Sequence < 1 || !planned || policy[record.Sequence].Sequence != 0 || !validProposal(record.Proposal) || !safeText(record.Reason, 512) {
			return errors.New("investigation policy record is invalid")
		}
		policy[record.Sequence] = record
	}
	if len(plans) != len(activity) || len(plans) != len(policy) {
		return errors.New("investigation plan, policy, and tool activity do not reconcile")
	}
	for sequence, plan := range plans {
		record := policy[sequence]
		tool := activity[sequence]
		selection := ActionSelection{ActionID: record.Proposal.ActionID, AccountAlias: record.Proposal.AccountAlias, VariantID: record.Proposal.VariantID}
		if plan.Selection != selection || tool.Selection != selection || plan.Explanation != record.Proposal.Explanation {
			return errors.New("investigation plan, policy, and tool selections do not reconcile")
		}
		if record.Allowed != (tool.PolicyState == "allowed") || (!record.Allowed && tool.Execution != "not_executed") || (record.Allowed && tool.Execution == "not_executed") {
			return errors.New("investigation policy decision and tool execution do not reconcile")
		}
		if tool.Execution == "executed" && observations[tool.Observation].Selection != tool.Selection {
			return errors.New("investigation tool activity and observation selection do not reconcile")
		}
	}
	for _, hypothesis := range artifact.Hypotheses {
		if !identifierPattern.MatchString(hypothesis.ID) || !validSelection(hypothesis.ProposedFollowup) || !safeText(hypothesis.Statement, 512) || !safeText(hypothesis.Expected, 512) || !safeText(hypothesis.Explanation, 512) || len(hypothesis.BasedOn) == 0 || !slices.Contains([]string{"proposed", "tested", "ruled_out", "inconclusive", "out_of_scope"}, hypothesis.State) {
			return errors.New("investigation hypothesis is invalid")
		}
		for _, observationID := range hypothesis.BasedOn {
			if observations[observationID].ID == "" {
				return errors.New("investigation hypothesis references an unknown observation")
			}
		}
	}
	findingIDs := map[string]bool{}
	for _, finding := range artifact.Findings {
		if findingIDs[finding.ID] {
			return errors.New("investigation finding id is duplicated")
		}
		if err := validateFinding(finding, evidence, observations); err != nil {
			return err
		}
		findingIDs[finding.ID] = true
	}
	for _, values := range [][]string{artifact.CoverageGaps, artifact.RuledOut, artifact.Limitations} {
		for _, value := range values {
			if !safeText(value, 1024) {
				return errors.New("investigation coverage or limitation text is invalid")
			}
		}
	}
	if artifact.Costs.Requests < 0 || artifact.Costs.ResponseBytes < 0 || artifact.Costs.Mutations < 0 || artifact.Costs.Turns < 0 || artifact.Costs.InputTokens < 0 || artifact.Costs.OutputTokens < 0 || artifact.Costs.LatencyMS < 0 {
		return errors.New("investigation costs are invalid")
	}
	return nil
}

func WriteArtifact(filename string, artifact Artifact) error {
	if err := ValidateArtifact(artifact); err != nil {
		return err
	}
	if _, err := os.Stat(filename); err == nil {
		return errors.New("refusing to overwrite investigation artifact")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	data, err := json.MarshalIndent(artifact, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(filename), 0o750); err != nil {
		return err
	}
	return os.WriteFile(filename, data, 0o640)
}

func validateFinding(finding Finding, evidence map[string]EvidenceReference, observations map[string]Observation) error {
	if !identifierPattern.MatchString(finding.ID) || !validSelection(finding.Action) || !slices.Contains([]string{"confirmed_behavior", "confirmed_weakness", "not_reproduced", "inconclusive", "out_of_scope"}, finding.State) || !safeText(finding.Title, 256) || !safeText(finding.ExpectedBehavior, 512) || !safeText(finding.ObservedBehavior, 512) || !safeText(finding.Impact, 512) || !slices.Contains([]string{"informational", "low", "medium", "high", "critical"}, finding.Severity) || !safeText(finding.SeverityRationale, 512) || !safeText(finding.Remediation, 1024) || !safeText(finding.Retest, 512) || len(finding.Prerequisites) == 0 || len(finding.MinimalReproduction) == 0 || len(finding.Limitations) == 0 {
		return errors.New("investigation finding is incomplete")
	}
	for _, selection := range finding.MinimalReproduction {
		if !validSelection(selection) {
			return errors.New("investigation finding reproduction is invalid")
		}
	}
	for _, values := range [][]string{finding.Prerequisites, finding.Limitations} {
		for _, value := range values {
			if !safeText(value, 1024) {
				return errors.New("investigation finding text is invalid")
			}
		}
	}
	if len(finding.EvidenceRefs) == 0 || !refsExist(finding.EvidenceRefs, evidence) {
		return errors.New("investigation finding has an unknown evidence reference")
	}
	var initial *Observation
	for _, observation := range observations {
		candidate := observation
		if candidate.Selection == finding.Action && intersects(candidate.EvidenceRefs, finding.EvidenceRefs) {
			initial = &candidate
			break
		}
	}
	if initial == nil || finding.ObservedBehavior != initial.ObservedBehavior {
		return errors.New("investigation finding does not match its referenced observation")
	}
	if finding.State == "confirmed_weakness" {
		if !finding.ReproductionVerified || len(finding.ReproductionRefs) == 0 || !refsExist(finding.ReproductionRefs, evidence) || overlaps(finding.EvidenceRefs, finding.ReproductionRefs) || len(finding.MinimalReproduction) == 0 {
			return errors.New("confirmed weakness lacks an independent trusted reproduction")
		}
		var reproduction *Observation
		for _, observation := range observations {
			candidate := observation
			if candidate.Selection == finding.Action && intersects(candidate.EvidenceRefs, finding.ReproductionRefs) {
				reproduction = &candidate
				break
			}
		}
		if initial.Evaluation != "deviated" || reproduction == nil || reproduction.Evaluation != "deviated" || reproduction.Status != initial.Status || reproduction.ObservedBehavior != initial.ObservedBehavior {
			return errors.New("confirmed weakness lacks a matching referenced deviating reproduction")
		}
	} else if finding.ReproductionVerified {
		return errors.New("only a confirmed weakness may claim verified reproduction")
	}
	return nil
}

func validSelection(selection ActionSelection) bool {
	return identifierPattern.MatchString(selection.ActionID) && (selection.AccountAlias == "none" || identifierPattern.MatchString(selection.AccountAlias)) && identifierPattern.MatchString(selection.VariantID)
}

func validProposal(proposal Proposal) bool {
	return validSelection(ActionSelection{ActionID: proposal.ActionID, AccountAlias: proposal.AccountAlias, VariantID: proposal.VariantID}) && safeText(proposal.Hypothesis, 512) && safeText(proposal.Expected, 512) && safeText(proposal.Explanation, 512)
}

func lookupJSONField(value any, field string) (any, bool) {
	current := value
	for _, part := range strings.Split(field, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = object[part]
		if !ok {
			return nil, false
		}
	}
	return current, true
}

func redactJSON(value any, fields map[string]bool) any {
	switch current := value.(type) {
	case map[string]any:
		for key, item := range current {
			if fields[strings.ToLower(key)] {
				current[key] = "[REDACTED]"
			} else {
				current[key] = redactJSON(item, fields)
			}
		}
	case []any:
		for index := range current {
			current[index] = redactJSON(current[index], fields)
		}
	}
	return value
}

func bounded(value string, limit int) string {
	value = strings.TrimSpace(value)
	if len(value) > limit {
		return value[:limit]
	}
	return value
}

func validDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func safeRelativePath(value string) bool {
	return value != "" && !filepath.IsAbs(value) && filepath.Clean(value) == value && value != "." && !strings.HasPrefix(value, "..")
}

func refsExist(refs []string, evidence map[string]EvidenceReference) bool {
	if len(refs) != len(slices.Compact(slices.Clone(refs))) {
		return false
	}
	for _, reference := range refs {
		if evidence[reference].ID == "" {
			return false
		}
	}
	return true
}

func overlaps(left, right []string) bool { return intersects(left, right) }
func intersects(left, right []string) bool {
	for _, value := range left {
		if slices.Contains(right, value) {
			return true
		}
	}
	return false
}
