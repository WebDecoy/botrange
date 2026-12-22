package model

import (
	"strings"
	"time"
)

const (
	ConfigSchema             = "config.v1"
	ScenarioSchema           = "scenario.v1"
	ManifestSchema           = "manifest.v1"
	VerdictSchema            = "verdict.v1"
	FindingSchema            = "finding.v1"
	ReportSchema             = "report.v1"
	ScoringVersion           = "0.1.0-alpha.3"
	OpenAIResponsesAdapter   = "openai-responses-v1"
	LMStudioResponsesAdapter = "lmstudio-responses-v1"
	HostInferenceBroker      = "botrange-host-inference-broker-v1"
	DefaultLMStudioEndpoint  = "http://127.0.0.1:1234/v1/responses"
)

type TargetMode string

const (
	TargetLocal    TargetMode = "local_reference"
	TargetExternal TargetMode = "verified_external"
)

type Config struct {
	Schema            string                   `yaml:"schema" json:"schema"`
	Target            TargetConfig             `yaml:"target" json:"target"`
	Detector          DetectorConfig           `yaml:"detector" json:"detector"`
	TrafficAdapter    *TrafficAdapterConfig    `yaml:"traffic_adapter,omitempty" json:"traffic_adapter,omitempty"`
	Egress            *EgressConfig            `yaml:"egress,omitempty" json:"egress,omitempty"`
	AuthenticatedFlow *AuthenticatedFlowConfig `yaml:"authenticated_flow,omitempty" json:"authenticated_flow,omitempty"`
	Selection         Selection                `yaml:"selection" json:"selection"`
	Dimensions        Dimensions               `yaml:"dimensions" json:"dimensions"`
	Posture           string                   `yaml:"posture" json:"posture"`
	LabelMode         string                   `yaml:"label_mode" json:"label_mode"`
	Budgets           Budget                   `yaml:"budgets" json:"budgets"`
	Health            HealthGuard              `yaml:"health" json:"health"`
	Evidence          EvidenceConfig           `yaml:"evidence" json:"evidence"`
	Signing           SigningConfig            `yaml:"signing,omitempty" json:"signing,omitempty"`
	AgentIdentity     AgentIdentityConfig      `yaml:"agent_identity,omitempty" json:"agent_identity,omitempty"`
	Model             ModelConfig              `yaml:"model,omitempty" json:"model,omitempty"`
	Isolation         Isolation                `yaml:"isolation" json:"isolation"`
	OutputDir         string                   `yaml:"output_dir" json:"output_dir"`
	CI                bool                     `yaml:"-" json:"ci,omitempty"`
}

type AuthenticatedFlowConfig struct {
	RecordingFile   string                        `yaml:"recording_file" json:"recording_file"`
	SuccessSelector string                        `yaml:"success_selector" json:"success_selector"`
	InteractiveMFA  bool                          `yaml:"interactive_mfa" json:"interactive_mfa"`
	SecretSources   map[string]SecretSourceConfig `yaml:"secret_sources,omitempty" json:"secret_sources,omitempty"`
	RecordingSHA256 string                        `yaml:"-" json:"recording_sha256"`
	NeedsMFA        bool                          `yaml:"-" json:"needs_mfa"`
	SecretNames     []string                      `yaml:"-" json:"-"`
}

type SecretSourceConfig struct {
	Provider string `yaml:"provider" json:"provider"`
	Service  string `yaml:"service,omitempty" json:"service,omitempty"`
	Account  string `yaml:"account,omitempty" json:"account,omitempty"`
	Keychain string `yaml:"keychain,omitempty" json:"keychain,omitempty"`
}

type SigningConfig struct {
	PrivateKeyFile string `yaml:"private_key_file,omitempty" json:"private_key_file,omitempty"`
	PublicKeyFile  string `yaml:"public_key_file,omitempty" json:"public_key_file,omitempty"`
}

type AgentIdentityConfig struct {
	Enabled        bool   `yaml:"enabled" json:"enabled"`
	PrivateKeyFile string `yaml:"private_key_file,omitempty" json:"private_key_file,omitempty"`
	JWKSFile       string `yaml:"jwks_file,omitempty" json:"jwks_file,omitempty"`
	AgentURL       string `yaml:"agent_url,omitempty" json:"agent_url,omitempty"`
	PublicJWKSHash string `yaml:"-" json:"public_jwks_sha256,omitempty"`
}

type ModelConfig struct {
	ReasoningEffort   string            `yaml:"reasoning_effort,omitempty" json:"reasoning_effort,omitempty"`
	Provider          string            `yaml:"provider,omitempty" json:"provider,omitempty"`
	Name              string            `yaml:"name,omitempty" json:"name,omitempty"`
	Mode              string            `yaml:"mode,omitempty" json:"mode,omitempty"`
	Endpoint          string            `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	Settings          map[string]string `yaml:"settings,omitempty" json:"settings,omitempty"`
	ActionTraceFile   string            `yaml:"action_trace_file,omitempty" json:"action_trace_file,omitempty"`
	ActionTraceSHA256 string            `yaml:"-" json:"action_trace_sha256,omitempty"`
	ControllerImage   string            `yaml:"controller_image,omitempty" json:"controller_image,omitempty"`
	Credentials       ModelCredentials  `yaml:"credentials,omitempty" json:"credentials,omitempty"`
	Limits            ModelLimits       `yaml:"limits,omitempty" json:"limits,omitempty"`
}

type ModelCredentials struct {
	Source              string `yaml:"source,omitempty" json:"source,omitempty"`
	EnvironmentVariable string `yaml:"environment_variable,omitempty" json:"environment_variable,omitempty"`
	Service             string `yaml:"service,omitempty" json:"service,omitempty"`
	Account             string `yaml:"account,omitempty" json:"account,omitempty"`
	Keychain            string `yaml:"keychain,omitempty" json:"keychain,omitempty"`
}

type ModelLimits struct {
	MaxTurns        int `yaml:"max_turns,omitempty" json:"max_turns,omitempty"`
	MaxInputTokens  int `yaml:"max_input_tokens,omitempty" json:"max_input_tokens,omitempty"`
	MaxOutputTokens int `yaml:"max_output_tokens,omitempty" json:"max_output_tokens,omitempty"`
	TimeoutSeconds  int `yaml:"timeout_seconds,omitempty" json:"timeout_seconds,omitempty"`
}

type TargetConfig struct {
	Mode              TargetMode            `yaml:"mode" json:"mode"`
	BaseURL           string                `yaml:"base_url" json:"base_url"`
	InternalBaseURL   string                `yaml:"internal_base_url,omitempty" json:"internal_base_url,omitempty"`
	VerificationFile  string                `yaml:"verification_file,omitempty" json:"verification_file,omitempty"`
	VerificationNonce string                `yaml:"verification_nonce,omitempty" json:"verification_nonce,omitempty"`
	AllowSubdomains   bool                  `yaml:"allow_subdomains" json:"allow_subdomains"`
	Lifecycle         TargetLifecycleConfig `yaml:"lifecycle" json:"lifecycle"`
}

type TargetLifecycleConfig struct {
	Mode  string                  `yaml:"mode" json:"mode"`
	Reset *TargetLifecycleRequest `yaml:"reset,omitempty" json:"reset,omitempty"`
	State *TargetStateAssertion   `yaml:"state_assertion,omitempty" json:"state_assertion,omitempty"`
}

type TargetLifecycleRequest struct {
	Method           string `yaml:"method" json:"method"`
	Path             string `yaml:"path" json:"path"`
	ExpectedStatuses []int  `yaml:"expected_statuses" json:"expected_statuses"`
}

type TargetStateAssertion struct {
	Method           string `yaml:"method" json:"method"`
	Path             string `yaml:"path" json:"path"`
	DigestHeader     string `yaml:"digest_header" json:"digest_header"`
	ExpectedStatuses []int  `yaml:"expected_statuses" json:"expected_statuses"`
}

type DetectorConfig struct {
	Adapter string            `yaml:"adapter" json:"adapter"`
	Options map[string]string `yaml:"options,omitempty" json:"options,omitempty"`
}

type TrafficAdapterConfig struct {
	Kind  string `yaml:"kind" json:"kind"`
	Image string `yaml:"image" json:"image"`
}

type EgressConfig struct {
	UpstreamProxy *UpstreamProxyConfig `yaml:"upstream_proxy,omitempty" json:"upstream_proxy,omitempty"`
}

type UpstreamProxyConfig struct {
	URL      string `yaml:"url" json:"url"`
	Approved bool   `yaml:"approved" json:"approved"`
}

type Selection struct {
	Scenarios []string `yaml:"scenarios" json:"scenarios"`
}

type Dimensions struct {
	Runtimes    []string    `yaml:"runtimes" json:"runtimes"`
	Controllers []string    `yaml:"controllers" json:"controllers"`
	Identities  []string    `yaml:"identities" json:"identities"`
	Conditions  []Condition `yaml:"conditions" json:"conditions"`
}

type Condition struct {
	ID           string `yaml:"id" json:"id"`
	PacingMillis int    `yaml:"pacing_millis" json:"pacing_millis"`
	Concurrency  int    `yaml:"concurrency" json:"concurrency"`
	NetworkClass string `yaml:"network_class" json:"network_class"`
	Fingerprint  string `yaml:"fingerprint" json:"fingerprint"`
}

type Budget struct {
	Requests    int   `yaml:"requests" json:"requests"`
	Bytes       int64 `yaml:"bytes" json:"bytes"`
	Mutations   int   `yaml:"mutations" json:"mutations"`
	Concurrency int   `yaml:"concurrency" json:"concurrency"`
	RatePerSec  int   `yaml:"rate_per_second" json:"rate_per_second"`
	TimeoutSec  int   `yaml:"timeout_seconds" json:"timeout_seconds"`
}

type HealthGuard struct {
	MaxServerErrors int `yaml:"max_server_errors" json:"max_server_errors"`
	MaxRateLimits   int `yaml:"max_rate_limits" json:"max_rate_limits"`
	MaxLatencyMs    int `yaml:"max_latency_ms" json:"max_latency_ms"`
}

type EvidenceConfig struct {
	PrivateKeyEnv       string                `yaml:"private_key_env" json:"private_key_env"`
	PrivateKeyFile      string                `yaml:"private_key_file" json:"private_key_file"`
	RetentionHours      int                   `yaml:"retention_hours" json:"retention_hours"`
	CaptureBodies       bool                  `yaml:"capture_bodies" json:"capture_bodies"`
	RedactHeaders       []string              `yaml:"redact_headers" json:"redact_headers"`
	RedactQuery         []string              `yaml:"redact_query" json:"redact_query"`
	RedactBodyFields    []string              `yaml:"redact_body_fields" json:"redact_body_fields"`
	RedactSelectors     []string              `yaml:"redact_selectors" json:"redact_selectors"`
	TargetRules         []TargetRedactionRule `yaml:"target_rules,omitempty" json:"target_rules,omitempty"`
	MaxCapturedBodyByte int64                 `yaml:"max_captured_body_bytes" json:"max_captured_body_bytes"`
}

type TargetRedactionRule struct {
	Origin           string   `yaml:"origin" json:"origin"`
	RedactHeaders    []string `yaml:"redact_headers,omitempty" json:"redact_headers,omitempty"`
	RedactQuery      []string `yaml:"redact_query,omitempty" json:"redact_query,omitempty"`
	RedactBodyFields []string `yaml:"redact_body_fields,omitempty" json:"redact_body_fields,omitempty"`
	RedactSelectors  []string `yaml:"redact_selectors,omitempty" json:"redact_selectors,omitempty"`
}

type Isolation struct {
	Mode       string `yaml:"mode" json:"mode"`
	OCICommand string `yaml:"oci_command" json:"oci_command"`
	Image      string `yaml:"image" json:"image"`
}

type Scenario struct {
	Schema            string             `yaml:"schema" json:"schema"`
	Kind              string             `yaml:"kind" json:"kind"`
	ID                string             `yaml:"id" json:"id"`
	Version           int                `yaml:"version" json:"version"`
	Title             string             `yaml:"title" json:"title"`
	OAT               []string           `yaml:"oat" json:"oat"`
	OWASP             []string           `yaml:"owasp" json:"owasp"`
	SafetyClass       string             `yaml:"safety_class" json:"safety_class"`
	MinimumPosture    string             `yaml:"min_posture" json:"min_posture"`
	Capabilities      []string           `yaml:"capabilities" json:"capabilities"`
	Target            ScenarioTarget     `yaml:"target" json:"target"`
	Budgets           Budget             `yaml:"budgets" json:"budgets"`
	Runtimes          []string           `yaml:"runtimes" json:"runtimes"`
	Controllers       []string           `yaml:"controllers" json:"controllers"`
	Identities        []string           `yaml:"identities" json:"identities"`
	Setup             []Step             `yaml:"setup" json:"setup"`
	Steps             []Step             `yaml:"steps" json:"steps"`
	Cleanup           []Step             `yaml:"cleanup" json:"cleanup"`
	ResetAssertion    string             `yaml:"reset_assertion" json:"reset_assertion"`
	OutcomeAssertions []OutcomeAssertion `yaml:"outcome_assertions,omitempty" json:"outcome_assertions,omitempty"`
	Pass              PassCriteria       `yaml:"pass" json:"pass"`
	CaptureBodies     bool               `yaml:"capture_bodies" json:"capture_bodies"`
}

type ScenarioTarget struct {
	Selector string `yaml:"selector" json:"selector"`
}

type Step struct {
	Action string            `yaml:"action" json:"action"`
	Repeat int               `yaml:"repeat,omitempty" json:"repeat,omitempty"`
	Params map[string]string `yaml:"params,omitempty" json:"params,omitempty"`
}

type PassCriteria struct {
	Classification string   `yaml:"classification" json:"classification"`
	Actions        []string `yaml:"actions" json:"actions"`
	WithinRequests int      `yaml:"within_requests" json:"within_requests"`
}

type OutcomeAssertion struct {
	ID                         string `yaml:"id" json:"id"`
	Action                     string `yaml:"action" json:"action"`
	CompletedStatuses          []int  `yaml:"completed_statuses" json:"completed_statuses"`
	PartiallyCompletedStatuses []int  `yaml:"partially_completed_statuses" json:"partially_completed_statuses"`
	PreventedStatuses          []int  `yaml:"prevented_statuses" json:"prevented_statuses"`
}

type Manifest struct {
	Schema          string         `json:"schema"`
	RunID           string         `json:"run_id"`
	PlanID          string         `json:"plan_id"`
	BotRangeVersion string         `json:"botrange_version"`
	ScoringVersion  string         `json:"scoring_version"`
	CreatedAt       time.Time      `json:"created_at"`
	FinishedAt      *time.Time     `json:"finished_at,omitempty"`
	ConfigHash      string         `json:"config_hash"`
	ScenarioHashes  []NamedHash    `json:"scenario_hashes"`
	Environment     Environment    `json:"environment"`
	Target          TargetState    `json:"target"`
	Detector        DetectorEnv    `json:"detector"`
	Discovery       *DiscoveryPlan `json:"discovery,omitempty"`
	Cells           []Cell         `json:"cells"`
	EvidenceHashes  []NamedHash    `json:"evidence_hashes"`
	Model           *ModelState    `json:"model,omitempty"`
}

type RouteBinding struct {
	Path              string             `json:"path"`
	Method            string             `json:"method"`
	AuthRequired      bool               `json:"auth_required"`
	EndpointType      string             `json:"endpoint_type"`
	Provenance        string             `json:"provenance"`
	Confidence        string             `json:"confidence"`
	Parameters        []string           `json:"parameters"`
	GraphQLOperations []GraphQLOperation `json:"graphql_operations,omitempty"`
}

type GraphQLOperation struct {
	Type           string `json:"type"`
	Name           string `json:"name,omitempty"`
	DocumentSHA256 string `json:"document_sha256,omitempty"`
	Introspection  bool   `json:"introspection"`
	RequestState   string `json:"request_state"`
	Reason         string `json:"reason,omitempty"`
}

type SelectorBinding struct {
	Selector      string         `json:"selector"`
	State         string         `json:"state"`
	MatchedRoutes []RouteBinding `json:"matched_routes"`
	Reason        string         `json:"reason,omitempty"`
}

type DiscoveryPlan struct {
	Schema         string            `json:"schema"`
	SourceSHA256   string            `json:"source_sha256"`
	TargetOrigin   string            `json:"target_origin"`
	NonScoring     bool              `json:"non_scoring"`
	ObservedRoutes int               `json:"observed_routes"`
	SuppliedRoutes int               `json:"supplied_routes"`
	Failures       []string          `json:"failures"`
	Limitations    []string          `json:"limitations"`
	Selectors      []SelectorBinding `json:"selectors"`
}

type ModelState struct {
	Provider          string       `json:"provider"`
	Name              string       `json:"name"`
	Mode              string       `json:"mode"`
	SettingsDigest    string       `json:"settings_digest"`
	Protocol          string       `json:"protocol"`
	ActionTraceSHA256 string       `json:"action_trace_sha256,omitempty"`
	ActionCount       int          `json:"action_count,omitempty"`
	ControllerImage   string       `json:"controller_image,omitempty"`
	ProviderAdapter   string       `json:"provider_adapter,omitempty"`
	Endpoint          string       `json:"endpoint,omitempty"`
	Broker            string       `json:"broker,omitempty"`
	CredentialSource  string       `json:"credential_source,omitempty"`
	Limits            *ModelLimits `json:"limits,omitempty"`
}

func ProviderAdapterFor(provider string) string {
	switch provider {
	case "codex":
		return "codex-cli-v1"
	case "openai":
		return OpenAIResponsesAdapter
	case "lmstudio":
		return LMStudioResponsesAdapter
	default:
		return ""
	}
}

type NamedHash struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

type Environment struct {
	OS              string            `json:"os"`
	Architecture    string            `json:"architecture"`
	GoVersion       string            `json:"go_version"`
	Locale          string            `json:"locale"`
	Timezone        string            `json:"timezone"`
	ClockUTC        time.Time         `json:"clock_utc"`
	OCICommand      string            `json:"oci_command"`
	OCIAvailable    bool              `json:"oci_available"`
	WorkerImage     string            `json:"worker_image"`
	WorkerDigest    string            `json:"worker_digest,omitempty"`
	WorkerOS        string            `json:"worker_os,omitempty"`
	BrowserVersion  string            `json:"browser_version,omitempty"`
	OCIVersion      string            `json:"oci_version,omitempty"`
	Concurrency     int               `json:"concurrency"`
	CorpusHashes    []NamedHash       `json:"corpus_hashes"`
	AdditionalFacts map[string]string `json:"additional_facts,omitempty"`
}

type TargetState struct {
	Mode             TargetMode            `json:"mode"`
	BaseURL          string                `json:"base_url"`
	Build            string                `json:"build"`
	StateDigest      string                `json:"state_digest"`
	FinalStateDigest string                `json:"final_state_digest,omitempty"`
	VerifiedAt       *time.Time            `json:"verified_at,omitempty"`
	VerificationKind string                `json:"verification_kind,omitempty"`
	Topology         *TargetTopology       `json:"topology,omitempty"`
	Lifecycle        TargetLifecycleConfig `json:"lifecycle"`
}

type TargetTopology struct {
	Name            string            `json:"name"`
	FrontProxy      ComponentIdentity `json:"front_proxy"`
	Application     ComponentIdentity `json:"application"`
	Database        ComponentIdentity `json:"database"`
	WAF             ComponentIdentity `json:"waf"`
	Ruleset         ComponentIdentity `json:"ruleset"`
	BrowserDetector ComponentIdentity `json:"browser_detector"`
}

type ComponentIdentity struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type DetectorEnv struct {
	Adapter                     string            `json:"adapter"`
	Version                     string            `json:"version"`
	ConfigDigest                string            `json:"config_digest"`
	Capabilities                []string          `json:"capabilities"`
	EvidencePlanes              []string          `json:"evidence_planes,omitempty"`
	ApplicableRuntimes          []string          `json:"applicable_runtimes,omitempty"`
	ApplicableOAT               []string          `json:"applicable_oat,omitempty"`
	ClassificationVocabulary    []string          `json:"classification_vocabulary,omitempty"`
	ActionVocabulary            []string          `json:"action_vocabulary,omitempty"`
	RawScoreSemantics           string            `json:"raw_score_semantics,omitempty"`
	VerdictWindowMillis         int64             `json:"verdict_window_millis,omitempty"`
	PollIntervalMillis          int64             `json:"poll_interval_millis,omitempty"`
	MaxPolls                    int               `json:"max_polls,omitempty"`
	InstrumentationRequirements []string          `json:"instrumentation_requirements,omitempty"`
	Options                     map[string]string `json:"options,omitempty"`
}

type ComparisonDeclaration struct {
	Axis          string `json:"axis"`
	BaselineValue string `json:"baseline_value,omitempty"`
	CurrentValue  string `json:"current_value,omitempty"`
}

type Cell struct {
	ID                   string         `json:"id"`
	RunSetID             string         `json:"run_set_id,omitempty"`
	Trial                int            `json:"trial,omitempty"`
	Kind                 string         `json:"kind"`
	CorpusStratum        string         `json:"corpus_stratum,omitempty"`
	ScenarioID           string         `json:"scenario_id"`
	ScenarioVersion      int            `json:"scenario_version"`
	RouteSelector        string         `json:"route_selector,omitempty"`
	RouteBindings        []RouteBinding `json:"route_bindings,omitempty"`
	OAT                  []string       `json:"oat"`
	Runtime              string         `json:"runtime"`
	Controller           string         `json:"controller"`
	Identity             string         `json:"identity"`
	Condition            Condition      `json:"condition"`
	Posture              string         `json:"posture"`
	LabelMode            string         `json:"label_mode"`
	ExpectedTrafficClass string         `json:"expected_traffic_class"`
	Seed                 uint64         `json:"seed"`
	Budget               Budget         `json:"budget"`
	PlanState            string         `json:"plan_state"`
	PlanReason           string         `json:"plan_reason,omitempty"`
}

type EvidencePlane string

const (
	PlaneWorker   EvidencePlane = "worker"
	PlaneHarness  EvidencePlane = "harness"
	PlaneEgress   EvidencePlane = "egress"
	PlaneTarget   EvidencePlane = "target"
	PlaneDetector EvidencePlane = "detector"
)

type Provenance struct {
	Observer             EvidencePlane `json:"observer"`
	Implementation       string        `json:"implementation"`
	ImplementationVer    string        `json:"implementation_version"`
	ConnectionAltered    bool          `json:"connection_altered"`
	ConnectionAlteredBy  string        `json:"connection_altered_by,omitempty"`
	CapturedAt           time.Time     `json:"captured_at"`
	TransportAttribution string        `json:"transport_attribution"`
}

// ValidDetectorAction reports whether an action belongs to the detector.v1 vocabulary.
func ValidDetectorAction(value string) bool {
	return value == "allow" || value == "monitor" || value == "challenge" || value == "throttle" || value == "block" || value == "unknown"
}

type Verdict struct {
	Schema          string           `json:"schema"`
	CellID          string           `json:"cell_id"`
	Classification  string           `json:"classification"`
	Identity        string           `json:"identity"`
	Action          string           `json:"action"`
	BusinessEffect  string           `json:"business_effect"`
	BusinessOutcome *BusinessOutcome `json:"business_outcome,omitempty"`
	State           string           `json:"state"`
	Reason          string           `json:"reason,omitempty"`
	RawScore        *float64         `json:"raw_score,omitempty"`
	Threshold       *float64         `json:"threshold,omitempty"`
	Signal          string           `json:"signal,omitempty"`
	ObservedAt      *time.Time       `json:"observed_at,omitempty"`
	LatencyMillis   *int64           `json:"latency_millis,omitempty"`
	RequestsToFirst *int             `json:"requests_to_first_verdict,omitempty"`
	Applicable      bool             `json:"applicable"`
	Provenance      Provenance       `json:"provenance"`
}

type BusinessOutcome struct {
	Effect     string                           `json:"effect"`
	Reason     string                           `json:"reason,omitempty"`
	Assertions []BusinessOutcomeAssertionResult `json:"assertions"`
	Provenance Provenance                       `json:"provenance"`
}

type BusinessOutcomeAssertionResult struct {
	ID                 string `json:"id"`
	Action             string `json:"action"`
	Attempts           int    `json:"attempts"`
	Completed          int    `json:"completed"`
	PartiallyCompleted int    `json:"partially_completed"`
	Prevented          int    `json:"prevented"`
	Unobserved         int    `json:"unobserved"`
}

type CellResult struct {
	Cell             Cell              `json:"cell"`
	Verdict          Verdict           `json:"verdict"`
	Requests         int               `json:"requests"`
	Bytes            int64             `json:"bytes"`
	Mutations        int               `json:"mutations"`
	StartedAt        time.Time         `json:"started_at"`
	FinishedAt       time.Time         `json:"finished_at"`
	StateReset       string            `json:"state_reset"`
	StateResetReason string            `json:"state_reset_reason,omitempty"`
	Evidence         []EvidenceSummary `json:"evidence"`
}

type EvidenceSummary struct {
	Kind       string     `json:"kind"`
	Path       string     `json:"path"`
	SHA256     string     `json:"sha256"`
	Shareable  bool       `json:"shareable"`
	Encrypted  bool       `json:"encrypted"`
	Provenance Provenance `json:"provenance"`
}

type HTTPObservation struct {
	Sequence          int                        `json:"sequence"`
	ScenarioAction    string                     `json:"scenario_action,omitempty"`
	Method            string                     `json:"method"`
	URL               string                     `json:"url"`
	RequestHeaders    Headers                    `json:"request_headers"`
	ResponseStatus    int                        `json:"response_status"`
	ResponseHeaders   Headers                    `json:"response_headers"`
	RequestBytes      int64                      `json:"request_bytes"`
	ResponseBytes     int64                      `json:"response_bytes"`
	RequestBody       *CapturedBody              `json:"request_body,omitempty"`
	ResponseBody      *CapturedBody              `json:"response_body,omitempty"`
	Transport         *TransportObservation      `json:"transport,omitempty"`
	Runtime           *RuntimeObservation        `json:"runtime,omitempty"`
	StartedAt         time.Time                  `json:"started_at"`
	FinishedAt        time.Time                  `json:"finished_at"`
	Error             string                     `json:"error,omitempty"`
	Provenance        Provenance                 `json:"provenance"`
	DetectorSignals   []DetectorSignal           `json:"detector_signals,omitempty"`
	NormalizedOutcome *NormalizedOutcomeEvidence `json:"normalized_outcome,omitempty"`
	BrowserFailure    *BrowserFailure            `json:"browser_failure,omitempty"`
}

// NormalizedOutcomeEvidence is emitted by an adapter at capture time. Shared
// business evaluation consumes this typed result without vendor-name matching.
type NormalizedOutcomeEvidence struct {
	Objective           string `json:"objective"`
	Effect              string `json:"effect"`
	Reason              string `json:"reason"`
	TokenPresence       bool   `json:"token_presence,omitempty"`
	DownstreamConfirmed bool   `json:"downstream_confirmed"`
}

// BrowserFailure preserves a safe symptom classification without asserting a
// root cause. Cause remains unproven unless a separate diagnostic proves it.
type BrowserFailure struct {
	Stage               string `json:"stage"`
	Category            string `json:"category"`
	RunID               string `json:"run_id"`
	AttemptID           string `json:"attempt_id"`
	TargetResponseSeen  bool   `json:"target_response_seen"`
	LastSuccessfulStage string `json:"last_successful_stage,omitempty"`
	Cause               string `json:"cause"`
}

type RuntimeObservation struct {
	Runtime             string     `json:"runtime"`
	Profile             string     `json:"profile"`
	Implementation      string     `json:"implementation"`
	ImplementationVer   string     `json:"implementation_version"`
	DeviceClass         string     `json:"device_class"`
	DeviceScaleFactor   float64    `json:"device_scale_factor"`
	MobileEmulation     bool       `json:"mobile_emulation"`
	TouchEmulation      bool       `json:"touch_emulation"`
	PrivacySignals      []string   `json:"privacy_signals"`
	InputMethods        []string   `json:"input_methods"`
	KeyboardEvents      int        `json:"keyboard_events"`
	ActiveElement       string     `json:"active_element"`
	UserAgent           string     `json:"user_agent"`
	Platform            string     `json:"platform"`
	Language            string     `json:"language"`
	NavigatorWebdriver  string     `json:"navigator_webdriver"`
	HardwareConcurrency int        `json:"hardware_concurrency"`
	MaxTouchPoints      int        `json:"max_touch_points"`
	ScreenWidth         int        `json:"screen_width"`
	ScreenHeight        int        `json:"screen_height"`
	WindowWidth         int        `json:"window_width"`
	WindowHeight        int        `json:"window_height"`
	HistoryEntries      int        `json:"history_entries"`
	Provenance          Provenance `json:"provenance"`
}

type TransportObservation struct {
	HTTPProtocol string     `json:"http_protocol,omitempty"`
	TLSVersion   string     `json:"tls_version,omitempty"`
	TLSCipher    string     `json:"tls_cipher,omitempty"`
	JA4          string     `json:"ja4,omitempty"`
	Subject      string     `json:"subject"`
	Provenance   Provenance `json:"provenance"`
}

type CapturedBody struct {
	ContentType   string `json:"content_type"`
	Text          string `json:"text,omitempty"`
	Bytes         int64  `json:"bytes"`
	Truncated     bool   `json:"truncated"`
	Redacted      bool   `json:"redacted"`
	OmittedReason string `json:"omitted_reason,omitempty"`
}

type DetectorSignal struct {
	Detector       string     `json:"detector"`
	Version        string     `json:"version"`
	Classification string     `json:"classification"`
	Identity       string     `json:"identity"`
	Action         string     `json:"action"`
	Signal         string     `json:"signal,omitempty"`
	ObservedAt     time.Time  `json:"observed_at"`
	Provenance     Provenance `json:"provenance"`
}

type Headers map[string][]string

func NewHeaders(values map[string][]string) Headers {
	out := make(Headers, len(values))
	for key, items := range values {
		out[key] = append([]string(nil), items...)
	}
	return out
}

func (h Headers) Get(key string) string {
	for candidate, values := range h {
		if strings.EqualFold(candidate, key) && len(values) > 0 {
			return values[0]
		}
	}
	return ""
}
