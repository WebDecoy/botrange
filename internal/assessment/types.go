// Package assessment builds deterministic, offline interpretations of existing
// BotRange artifacts. It does not execute traffic or change source bundles.
package assessment

import "time"

const (
	ReportSchema      = "assessment.v1"
	ObservationSchema = "assessment-observations.v1"
	WorkflowSchema    = "assessment-workflows.v1"
)

type Report struct {
	MatchedControls  []MatchedControl  `json:"matched_controls,omitempty"`
	SourceModelCosts Costs             `json:"source_model_costs"`
	Schema           string            `json:"schema"`
	AssessmentID     string            `json:"assessment_id"`
	GeneratedAt      time.Time         `json:"generated_at"`
	ToolVersion      string            `json:"tool_version"`
	Headline         Headline          `json:"headline"`
	Target           TargetProvenance  `json:"target"`
	Inputs           []InputProvenance `json:"inputs"`
	Coverage         Coverage          `json:"coverage"`
	Observations     []Observation     `json:"observations"`
	Workflows        []WorkflowResult  `json:"workflows"`
	Issues           []Issue           `json:"unique_issues"`
	Controls         []Control         `json:"controls"`
	Inconclusive     []Inconclusive    `json:"inconclusive_observations"`
	ToolingFailures  []ToolingFailure  `json:"tooling_failures"`
	Evidence         []EvidenceRecord  `json:"evidence"`
	Actions          ActionQueues      `json:"actions"`
	Comparison       *Comparison       `json:"comparison,omitempty"`
	Interpretation   Interpretation    `json:"interpretation"`
	Costs            Costs             `json:"costs"`
	Limitations      []string          `json:"limitations"`
	IntegrityErrors  []string          `json:"integrity_errors"`
	CIPolicy         *PolicyEvaluation `json:"ci_policy,omitempty"`
}

type Headline struct {
	State               string `json:"state"`
	ConfirmedWeaknesses int    `json:"confirmed_weaknesses"`
	Title               string `json:"title"`
	Summary             string `json:"summary"`
	Effectiveness       string `json:"automation_effectiveness"`
	NextAction          string `json:"next_action"`
}

type TargetProvenance struct {
	Revision          string `json:"revision,omitempty" yaml:"revision,omitempty"`
	Environment       string `json:"environment,omitempty" yaml:"environment,omitempty"`
	SessionState      string `json:"session_state,omitempty" yaml:"session_state,omitempty"`
	ObservationWindow string `json:"observation_window,omitempty" yaml:"observation_window,omitempty"`
}

type InputProvenance struct {
	ID        string `json:"id"`
	Role      string `json:"role"`
	SHA256    string `json:"sha256"`
	Integrity string `json:"integrity"`
	Origin    string `json:"observed_origin,omitempty"`
}

type Coverage struct {
	Execution string            `json:"execution"`
	Routes    DimensionCoverage `json:"routes"`
	Workflows DimensionCoverage `json:"workflows"`
	Detector  DimensionCoverage `json:"detector"`
}

type DimensionCoverage struct {
	Observed    int    `json:"observed"`
	Total       *int   `json:"total,omitempty"`
	Percent     *int   `json:"percent,omitempty"`
	TotalKnown  bool   `json:"total_known"`
	Explanation string `json:"explanation"`
}

type Observation struct {
	ID                    string       `json:"id" yaml:"id"`
	SourceIDs             []string     `json:"source_ids" yaml:"-"`
	Execution             string       `json:"execution" yaml:"execution"`
	Observed              string       `json:"observed" yaml:"observed"`
	Status                int          `json:"status,omitempty" yaml:"status,omitempty"`
	Redirect              string       `json:"redirect,omitempty" yaml:"redirect,omitempty"`
	TraversalStopped      bool         `json:"traversal_stopped,omitempty" yaml:"traversal_stopped,omitempty"`
	WorkflowID            string       `json:"workflow_id,omitempty" yaml:"workflow_id,omitempty"`
	PolicyID              string       `json:"policy_id,omitempty" yaml:"policy_id,omitempty"`
	BusinessOutcome       string       `json:"business_outcome" yaml:"business_outcome"`
	BusinessOutcomeReason string       `json:"business_outcome_reason" yaml:"business_outcome_reason"`
	DetectorEvidence      string       `json:"detector_evidence" yaml:"detector_evidence"`
	DetectorReason        string       `json:"detector_reason" yaml:"detector_reason"`
	Expectation           *Expectation `json:"expectation,omitempty" yaml:"expectation,omitempty"`
	EvidenceRefs          []string     `json:"evidence_refs" yaml:"evidence_refs"`
	IndependentGroup      string       `json:"independent_group,omitempty" yaml:"independent_group,omitempty"`
	ChallengeTokenIssued  bool         `json:"challenge_token_issued,omitempty" yaml:"challenge_token_issued,omitempty"`
	DownstreamConfirmed   bool         `json:"downstream_confirmed,omitempty" yaml:"downstream_confirmed,omitempty"`
	Confirmation          string       `json:"confirmation" yaml:"-"`
	ConfirmationReason    string       `json:"confirmation_reason" yaml:"-"`
}

type Expectation struct {
	Outcome string `json:"outcome" yaml:"outcome"`
	Source  string `json:"source" yaml:"source"`
}

type Workflow struct {
	ID                   string   `json:"id" yaml:"id"`
	Objective            string   `json:"objective" yaml:"objective"`
	Owner                string   `json:"owner" yaml:"owner"`
	Importance           string   `json:"importance,omitempty" yaml:"importance,omitempty"`
	PolicyID             string   `json:"policy_id" yaml:"policy_id"`
	Policy               string   `json:"policy" yaml:"policy"`
	ExpectationSource    string   `json:"expectation_source" yaml:"expectation_source"`
	ExpectedOutcome      string   `json:"expected_outcome" yaml:"expected_outcome"`
	EvidenceRequirements []string `json:"evidence_requirements" yaml:"evidence_requirements"`
	ActionIDs            []string `json:"action_ids" yaml:"action_ids"`
	ObservationIDs       []string `json:"observation_ids" yaml:"observation_ids"`
	Prerequisites        []string `json:"prerequisites" yaml:"prerequisites"`
	BoundedImpact        string   `json:"bounded_impact,omitempty" yaml:"bounded_impact,omitempty"`
	RecommendedFix       string   `json:"recommended_fix,omitempty" yaml:"recommended_fix,omitempty"`
	RetestCondition      string   `json:"retest_condition,omitempty" yaml:"retest_condition,omitempty"`
}

type WorkflowFile struct {
	Schema    string           `json:"schema" yaml:"schema"`
	Target    TargetProvenance `json:"target" yaml:"target"`
	Workflows []Workflow       `json:"workflows" yaml:"workflows"`
}

type WorkflowResult struct {
	PolicyDigest      string   `json:"policy_digest,omitempty"`
	ID                string   `json:"id"`
	Objective         string   `json:"objective"`
	Owner             string   `json:"owner"`
	Importance        string   `json:"importance,omitempty"`
	PolicyID          string   `json:"policy_id"`
	ExpectedOutcome   string   `json:"expected_outcome"`
	ExpectationSource string   `json:"expectation_source"`
	ObservedOutcome   string   `json:"observed_outcome"`
	State             string   `json:"state"`
	Reason            string   `json:"reason"`
	ObservationRefs   []string `json:"observation_refs"`
	EvidenceRefs      []string `json:"evidence_refs"`
}

type Issue struct {
	ID                 string   `json:"id"`
	WorkflowID         string   `json:"workflow_id"`
	Operation          string   `json:"operation"`
	Owner              string   `json:"owner"`
	PolicyID           string   `json:"policy_id"`
	Policy             string   `json:"policy"`
	Prerequisites      []string `json:"prerequisites"`
	Expected           string   `json:"expected"`
	Observed           string   `json:"observed"`
	Impact             string   `json:"bounded_impact"`
	Severity           string   `json:"severity"`
	SeverityRationale  string   `json:"severity_rationale"`
	EvidenceConfidence string   `json:"evidence_confidence"`
	Uncertainty        string   `json:"uncertainty"`
	EvidenceRefs       []string `json:"evidence_refs"`
	ReproductionRefs   []string `json:"reproduction_refs"`
	RecommendedFix     string   `json:"recommended_fix"`
	RetestCondition    string   `json:"retest_condition"`
}

type Control struct {
	WorkflowID   string   `json:"workflow_id"`
	State        string   `json:"state"`
	EvidenceRefs []string `json:"evidence_refs"`
}

type Inconclusive struct {
	ObservationID string `json:"observation_id,omitempty"`
	WorkflowID    string `json:"workflow_id,omitempty"`
	Reason        string `json:"reason"`
}

type ToolingFailure struct {
	ID                  string   `json:"id" yaml:"id"`
	Stage               string   `json:"stage" yaml:"stage"`
	Category            string   `json:"category" yaml:"category"`
	Symptom             string   `json:"symptom" yaml:"symptom"`
	RunID               string   `json:"run_id,omitempty" yaml:"run_id,omitempty"`
	AttemptID           string   `json:"attempt_id,omitempty" yaml:"attempt_id,omitempty"`
	TargetResponseSeen  bool     `json:"target_response_seen" yaml:"target_response_seen"`
	LastSuccessfulStage string   `json:"last_successful_stage,omitempty" yaml:"last_successful_stage,omitempty"`
	SourceRefs          []string `json:"source_refs" yaml:"source_refs"`
	Cause               string   `json:"cause" yaml:"cause"`
}

type EvidenceInput struct {
	ID        string `json:"id" yaml:"id"`
	Kind      string `json:"kind" yaml:"kind"`
	Path      string `json:"path,omitempty" yaml:"path,omitempty"`
	SHA256    string `json:"sha256,omitempty" yaml:"sha256,omitempty"`
	Integrity string `json:"integrity" yaml:"integrity"`
}

type EvidenceRecord struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"`
	SourceID     string `json:"source_id"`
	SourceSHA256 string `json:"source_sha256,omitempty"`
	Integrity    string `json:"integrity"`
	BundlePath   string `json:"bundle_path"`
}

type Source struct {
	ID        string           `json:"id" yaml:"id"`
	Role      string           `json:"role" yaml:"role"`
	Integrity string           `json:"integrity" yaml:"integrity"`
	Origin    string           `json:"origin,omitempty" yaml:"origin,omitempty"`
	Target    TargetProvenance `json:"target" yaml:"target"`
}

type ObservationFile struct {
	Schema       string           `json:"schema" yaml:"schema"`
	Source       Source           `json:"source" yaml:"source"`
	Observations []Observation    `json:"observations" yaml:"observations"`
	Failures     []ToolingFailure `json:"tooling_failures" yaml:"tooling_failures"`
	Evidence     []EvidenceInput  `json:"evidence" yaml:"evidence"`
	Costs        Costs            `json:"costs" yaml:"costs"`
}

type ActionQueues struct {
	ProductRemediation []Action `json:"product_remediation"`
	AssessmentGaps     []Action `json:"assessment_gaps"`
	ToolingDefects     []Action `json:"tooling_defects"`
}

type Action struct {
	Owner  string `json:"owner"`
	Action string `json:"action"`
	Reason string `json:"reason"`
	Ref    string `json:"ref,omitempty"`
}

type Costs struct {
	MeasurementRequests int   `json:"measurement_requests" yaml:"measurement_requests"`
	MeasurementBytes    int64 `json:"measurement_bytes" yaml:"measurement_bytes"`
	ModelCalls          int   `json:"model_calls" yaml:"model_calls"`
	ModelFailures       int   `json:"model_failures" yaml:"model_failures"`
	ModelInputTokens    int   `json:"model_input_tokens" yaml:"model_input_tokens"`
	ModelOutputTokens   int   `json:"model_output_tokens" yaml:"model_output_tokens"`
	ModelLatencyMS      int64 `json:"model_latency_ms" yaml:"model_latency_ms"`
}

type Interpretation struct {
	Enabled        bool         `json:"enabled"`
	State          string       `json:"state"`
	FallbackReason string       `json:"fallback_reason,omitempty"`
	Suggestions    []Suggestion `json:"suggestions"`
	Provider       string       `json:"provider,omitempty"`
}

type Suggestion struct {
	ID           string   `json:"id" yaml:"id"`
	Text         string   `json:"text" yaml:"text"`
	EvidenceRefs []string `json:"evidence_refs" yaml:"evidence_refs"`
	HumanReview  bool     `json:"human_review" yaml:"human_review"`
}

type Comparison struct {
	Passing               int               `json:"passing"`
	RevisionChange        string            `json:"revision_change,omitempty"`
	Comparable            bool              `json:"comparable"`
	Reasons               []string          `json:"reasons"`
	BaselineID            string            `json:"baseline_assessment_id"`
	BaselineWorkflowTotal *int              `json:"baseline_workflow_total,omitempty"`
	BaselineTotalKnown    bool              `json:"baseline_total_known"`
	Entries               []ComparisonEntry `json:"entries"`
	New                   int               `json:"new"`
	Persistent            int               `json:"persistent"`
	Resolved              int               `json:"resolved"`
	Inconclusive          int               `json:"inconclusive"`
	CoverageLost          int               `json:"coverage_lost"`
	Incomparable          int               `json:"incomparable"`
}

type ComparisonEntry struct {
	WorkflowID string `json:"workflow_id"`
	State      string `json:"state"`
	Reason     string `json:"reason"`
}

type BuildOptions struct {
	ControlPath, ControlSHA256 string
	controlOnly                bool
	AllowRevisionChange        bool
	InvestigationPath          string
	DiscoveryPath              string
	EvidencePaths              []string
	WorkflowPath               string
	BaselinePath               string
	BaselineSHA256             string
	InterpretationPath         string
	Interpreter                Interpreter
	InterpretationTimeout      time.Duration
	InterpretationPreview      func(InterpretationFacts) error
	InputRoot                  string
	ToolVersion                string
	Now                        time.Time
}
