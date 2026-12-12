package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/webdecoy/botrange/internal/authflow"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/scope"
	"gopkg.in/yaml.v3"
)

const (
	MaxRequests          = 500
	MaxBytes             = 16 << 20
	MaxMutations         = 100
	MaxConcurrency       = 4
	MaxRatePerSec        = 10
	MaxTimeoutSec        = 300
	MaxModelTurns        = 19
	MaxModelInputTokens  = 100000
	MaxModelOutputTokens = 16000
)

func Load(path string) (model.Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return model.Config{}, fmt.Errorf("read config: %w", err)
	}
	var cfg model.Config
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return model.Config{}, fmt.Errorf("decode config: %w", err)
	}
	if cfg.OutputDir != "" && !filepath.IsAbs(cfg.OutputDir) {
		cfg.OutputDir = filepath.Join(filepath.Dir(path), cfg.OutputDir)
	}
	if cfg.Evidence.PrivateKeyFile != "" && !filepath.IsAbs(cfg.Evidence.PrivateKeyFile) {
		cfg.Evidence.PrivateKeyFile = filepath.Join(filepath.Dir(path), cfg.Evidence.PrivateKeyFile)
	}
	if cfg.Signing.PrivateKeyFile != "" && !filepath.IsAbs(cfg.Signing.PrivateKeyFile) {
		cfg.Signing.PrivateKeyFile = filepath.Join(filepath.Dir(path), cfg.Signing.PrivateKeyFile)
	}
	if cfg.Signing.PublicKeyFile != "" && !filepath.IsAbs(cfg.Signing.PublicKeyFile) {
		cfg.Signing.PublicKeyFile = filepath.Join(filepath.Dir(path), cfg.Signing.PublicKeyFile)
	}
	if cfg.AgentIdentity.PrivateKeyFile != "" && !filepath.IsAbs(cfg.AgentIdentity.PrivateKeyFile) {
		cfg.AgentIdentity.PrivateKeyFile = filepath.Join(filepath.Dir(path), cfg.AgentIdentity.PrivateKeyFile)
	}
	if cfg.AgentIdentity.JWKSFile != "" && !filepath.IsAbs(cfg.AgentIdentity.JWKSFile) {
		cfg.AgentIdentity.JWKSFile = filepath.Join(filepath.Dir(path), cfg.AgentIdentity.JWKSFile)
	}
	if cfg.Model.ActionTraceFile != "" && !filepath.IsAbs(cfg.Model.ActionTraceFile) {
		cfg.Model.ActionTraceFile = filepath.Join(filepath.Dir(path), cfg.Model.ActionTraceFile)
	}
	if cfg.Model.Credentials.Keychain != "" && !filepath.IsAbs(cfg.Model.Credentials.Keychain) {
		resolved, resolveErr := filepath.Abs(filepath.Join(filepath.Dir(path), cfg.Model.Credentials.Keychain))
		if resolveErr != nil {
			return model.Config{}, fmt.Errorf("resolve model credential keychain path: %w", resolveErr)
		}
		cfg.Model.Credentials.Keychain = resolved
	}
	if cfg.AuthenticatedFlow != nil && cfg.AuthenticatedFlow.RecordingFile != "" && !filepath.IsAbs(cfg.AuthenticatedFlow.RecordingFile) {
		resolved, resolveErr := filepath.Abs(filepath.Join(filepath.Dir(path), cfg.AuthenticatedFlow.RecordingFile))
		if resolveErr != nil {
			return model.Config{}, fmt.Errorf("resolve authenticated_flow recording: %w", resolveErr)
		}
		cfg.AuthenticatedFlow.RecordingFile = resolved
	}
	if cfg.AuthenticatedFlow != nil {
		recording, validation, readErr := authflow.Read(cfg.AuthenticatedFlow.RecordingFile, cfg.Target.BaseURL)
		if readErr != nil {
			return model.Config{}, fmt.Errorf("authenticated_flow recording: %w", readErr)
		}
		_ = recording
		data, readErr := os.ReadFile(cfg.AuthenticatedFlow.RecordingFile)
		if readErr != nil {
			return model.Config{}, fmt.Errorf("authenticated_flow recording digest: %w", readErr)
		}
		digest := sha256.Sum256(data)
		cfg.AuthenticatedFlow.RecordingSHA256 = hex.EncodeToString(digest[:])
		cfg.AuthenticatedFlow.NeedsMFA = validation.NeedsMFA
		cfg.AuthenticatedFlow.SecretNames = validation.SecretNames
		for name, source := range cfg.AuthenticatedFlow.SecretSources {
			if source.Keychain != "" && !filepath.IsAbs(source.Keychain) {
				resolved, resolveErr := filepath.Abs(filepath.Join(filepath.Dir(path), source.Keychain))
				if resolveErr != nil {
					return model.Config{}, fmt.Errorf("resolve keychain path for %s: %w", name, resolveErr)
				}
				source.Keychain = resolved
				cfg.AuthenticatedFlow.SecretSources[name] = source
			}
		}
	}
	if err := Validate(cfg); err != nil {
		return model.Config{}, err
	}
	applyTargetRedaction(&cfg)
	return cfg, nil
}

func Validate(cfg model.Config) error {
	var problems []error
	if cfg.Schema != model.ConfigSchema {
		problems = append(problems, fmt.Errorf("schema must be %q", model.ConfigSchema))
	}
	if cfg.Target.Mode != model.TargetLocal && cfg.Target.Mode != model.TargetExternal {
		problems = append(problems, errors.New("target.mode must be local_reference or verified_external"))
	}
	u, err := url.Parse(cfg.Target.BaseURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		problems = append(problems, errors.New("target.base_url must be an absolute http or https URL"))
	}
	if cfg.Target.Mode == model.TargetExternal && (len(cfg.Target.VerificationNonce) < 16 || len(cfg.Target.VerificationNonce) > 256) {
		problems = append(problems, errors.New("verified_external target requires a 16..256 byte verification_nonce"))
	}
	if cfg.Target.Mode == model.TargetLocal {
		internal, internalErr := url.Parse(cfg.Target.InternalBaseURL)
		if internalErr != nil || internal.Hostname() == "" || internal.Scheme != "http" {
			problems = append(problems, errors.New("local_reference target.internal_base_url must be an absolute http URL for the isolated target network"))
		}
	}
	problems = append(problems, validateTargetLifecycle(cfg.Target.Lifecycle)...)
	if !slices.Contains([]string{"reference-response", "coraza-crs-response", "botd-response", "fcaptcha-response", "generic-response", "webdecoy-log", "generic-log", "grpc-oci"}, cfg.Detector.Adapter) {
		problems = append(problems, errors.New("detector.adapter is unsupported"))
	}
	if cfg.Detector.Adapter == "webdecoy-log" || cfg.Detector.Adapter == "generic-log" {
		problems = append(problems, validateLogAdapter(cfg)...)
	}
	if cfg.Detector.Adapter == "grpc-oci" {
		image := cfg.Detector.Options["image"]
		if !pinnedImagePattern.MatchString(image) {
			problems = append(problems, errors.New("grpc-oci detector requires options.image pinned by sha256 image ID or repository digest"))
		}
		for key := range cfg.Detector.Options {
			if key != "image" {
				problems = append(problems, fmt.Errorf("grpc-oci detector option %q is not operator-configurable", key))
			}
		}
	}
	if cfg.TrafficAdapter != nil {
		if cfg.TrafficAdapter.Kind != "challenge-token-oci" {
			problems = append(problems, errors.New("traffic_adapter.kind must be challenge-token-oci"))
		}
		if !pinnedImagePattern.MatchString(cfg.TrafficAdapter.Image) {
			problems = append(problems, errors.New("challenge-token-oci traffic adapter requires an image pinned by sha256 image ID or repository digest"))
		}
	}
	if cfg.Egress != nil && cfg.Egress.UpstreamProxy == nil {
		problems = append(problems, errors.New("egress requires upstream_proxy"))
	}
	if cfg.Egress != nil && cfg.Egress.UpstreamProxy != nil {
		proxy := cfg.Egress.UpstreamProxy
		proxyURL, proxyErr := url.Parse(proxy.URL)
		if proxyErr != nil || proxyURL.Scheme != "http" || proxyURL.Hostname() == "" || proxyURL.User != nil || (proxyURL.Path != "" && proxyURL.Path != "/") || proxyURL.RawQuery != "" || proxyURL.Fragment != "" {
			problems = append(problems, errors.New("egress.upstream_proxy.url must be an absolute HTTP origin without user info, query, or fragment"))
		} else {
			if proxyURL.Port() != "" {
				if _, portErr := scope.CanonicalPort(proxyURL.Port()); portErr != nil {
					problems = append(problems, errors.New("egress.upstream_proxy.url has an invalid port"))
				}
			}
			if canonicalOrigin(proxy.URL) == canonicalOrigin(cfg.Target.BaseURL) {
				problems = append(problems, errors.New("egress.upstream_proxy.url must not equal the target origin"))
			}
		}
		if !proxy.Approved {
			problems = append(problems, errors.New("egress.upstream_proxy requires approved=true"))
		}
	}
	if cfg.AuthenticatedFlow != nil {
		if cfg.AuthenticatedFlow.RecordingFile == "" {
			problems = append(problems, errors.New("authenticated_flow.recording_file is required"))
		}
		if err := authflow.ValidateSuccessSelector(cfg.AuthenticatedFlow.SuccessSelector); err != nil {
			problems = append(problems, fmt.Errorf("authenticated_flow.success_selector: %w", err))
		}
		if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(cfg.AuthenticatedFlow.RecordingSHA256) {
			problems = append(problems, errors.New("authenticated_flow recording digest is unavailable"))
		}
		referenced := map[string]bool{}
		for _, name := range cfg.AuthenticatedFlow.SecretNames {
			referenced[name] = true
		}
		for name, source := range cfg.AuthenticatedFlow.SecretSources {
			if !referenced[name] {
				problems = append(problems, fmt.Errorf("authenticated_flow.secret_sources key %q is not referenced by the recording", name))
			}
			switch source.Provider {
			case "environment":
				if source.Service != "" || source.Account != "" || source.Keychain != "" {
					problems = append(problems, fmt.Errorf("environment secret source %q must not set keychain metadata", name))
				}
			case "macos-keychain":
				if !safeSecretMetadata(source.Service) || !safeSecretMetadata(source.Account) {
					problems = append(problems, fmt.Errorf("macos-keychain secret source %q requires bounded service and account metadata", name))
				}
				if source.Keychain != "" && (!filepath.IsAbs(source.Keychain) || !safeSecretPath(source.Keychain)) {
					problems = append(problems, fmt.Errorf("macos-keychain secret source %q requires an absolute bounded keychain path", name))
				}
			default:
				problems = append(problems, fmt.Errorf("authenticated_flow secret source %q has unsupported provider %q", name, source.Provider))
			}
		}
	}
	if len(cfg.Selection.Scenarios) == 0 {
		problems = append(problems, errors.New("selection.scenarios must not be empty"))
	}
	validRuntime := []string{"R0", "R1", "R2", "R3"}
	for _, runtime := range cfg.Dimensions.Runtimes {
		if !slices.Contains(validRuntime, runtime) {
			problems = append(problems, fmt.Errorf("runtime %q is unsupported", runtime))
		}
	}
	for _, identity := range cfg.Dimensions.Identities {
		if !slices.Contains([]string{"undeclared", "declared", "validly_signed"}, identity) {
			problems = append(problems, fmt.Errorf("identity %q is unsupported", identity))
		}
		if identity == "validly_signed" && !cfg.AgentIdentity.Enabled {
			problems = append(problems, errors.New("validly_signed identity requires agent_identity.enabled=true"))
		}
	}
	usesModel := false
	for _, controller := range cfg.Dimensions.Controllers {
		if controller != "script" && controller != "model" {
			problems = append(problems, fmt.Errorf("controller %q is unsupported", controller))
		}
		usesModel = usesModel || controller == "model"
	}
	if usesModel {
		if cfg.Model.Provider == "" || cfg.Model.Name == "" {
			problems = append(problems, errors.New("model controller requires model.provider and model.name"))
		}
		if !safeBoundedText(cfg.Model.Provider, 256) || !safeBoundedText(cfg.Model.Name, 256) {
			problems = append(problems, errors.New("model.provider and model.name must be bounded public single-line values"))
		}
		for key, value := range cfg.Model.Settings {
			if !modelSettingNamePattern.MatchString(key) || len(value) > 512 || strings.ContainsAny(value, "\x00\r\n") {
				problems = append(problems, fmt.Errorf("model setting %q must be a bounded single-line non-secret value", key))
			}
			normalizedKey := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
			for _, forbidden := range []string{"api_key", "apikey", "password", "secret", "credential", "authorization", "access_token", "refresh_token", "private_key"} {
				if strings.Contains(normalizedKey, forbidden) {
					problems = append(problems, fmt.Errorf("model setting %q looks secret-bearing; controller settings are public manifest inputs", key))
					break
				}
			}
		}
		if cfg.Model.ReasoningEffort != "" && cfg.Model.Mode != "interactive_host" {
			problems = append(problems, errors.New("reasoning_effort requires interactive_host"))
		}
		switch cfg.Model.Mode {
		case "prerecorded":
			if cfg.Model.ActionTraceFile == "" || cfg.Model.ControllerImage != "" || cfg.Model.Endpoint != "" || modelCredentialsConfigured(cfg.Model.Credentials) || modelLimitsConfigured(cfg.Model.Limits) {
				problems = append(problems, errors.New("prerecorded model mode requires action_trace_file and forbids controller_image"))
			}
		case "interactive_oci":
			if cfg.Model.ActionTraceFile != "" || cfg.Model.Endpoint != "" || modelCredentialsConfigured(cfg.Model.Credentials) || modelLimitsConfigured(cfg.Model.Limits) {
				problems = append(problems, errors.New("interactive_oci model mode forbids action_trace_file"))
			}
			if !pinnedImagePattern.MatchString(cfg.Model.ControllerImage) {
				problems = append(problems, errors.New("interactive_oci model mode requires controller_image pinned by sha256 image ID or repository digest"))
			}
		case "interactive_host":
			if cfg.Model.ReasoningEffort != "" && cfg.Model.Provider != "codex" {
				problems = append(problems, errors.New("reasoning_effort currently requires the codex investigation provider"))
			}
			switch cfg.Model.Provider {
			case "codex":
				if !openAIModelNamePattern.MatchString(cfg.Model.Name) || strings.HasPrefix(strings.ToLower(cfg.Model.Name), "sk-") || cfg.Model.Endpoint != "" || cfg.Model.Credentials.Source != "none" || !slices.Contains([]string{"low", "medium", "high"}, cfg.Model.ReasoningEffort) {
					problems = append(problems, errors.New("codex requires a public model, low/medium/high reasoning_effort, no endpoint and credentials.source=none; authentication stays in Codex"))
				}
			case "openai":
				if cfg.Model.Credentials.Source == "none" {
					problems = append(problems, errors.New("OpenAI host inference requires environment or macos-keychain credentials"))
				}
				if cfg.Model.Endpoint != "" {
					problems = append(problems, errors.New("OpenAI host inference uses its compiled HTTPS endpoint"))
				}
				if !openAIModelNamePattern.MatchString(cfg.Model.Name) || strings.HasPrefix(strings.ToLower(cfg.Model.Name), "sk-") {
					problems = append(problems, errors.New("interactive_host model.name must be a public OpenAI model identifier, never a credential"))
				}
			case "lmstudio":
				if !localModelNamePattern.MatchString(cfg.Model.Name) || strings.HasPrefix(strings.ToLower(cfg.Model.Name), "sk-") {
					problems = append(problems, errors.New("interactive_host model.name must be a public LM Studio model identifier, never a credential"))
				}
				if !validLMStudioEndpoint(cfg.Model.Endpoint) {
					problems = append(problems, errors.New("LM Studio endpoint must be an exact http://127.0.0.1:<port>/v1/responses URL"))
				}
			default:
				problems = append(problems, errors.New("interactive_host supports model.provider=openai, lmstudio or codex"))
			}
			if cfg.Model.ActionTraceFile != "" || cfg.Model.ControllerImage != "" {
				problems = append(problems, errors.New("interactive_host model mode forbids action_trace_file and controller_image"))
			}
			if len(cfg.Model.Settings) != 0 {
				problems = append(problems, errors.New("interactive_host uses typed limits and does not accept unversioned model.settings"))
			}
			problems = append(problems, validateModelCredentials(cfg.Model.Credentials)...)
			problems = append(problems, validateModelLimits(cfg.Model.Limits)...)
		default:
			problems = append(problems, errors.New("model.mode must be prerecorded, interactive_oci, or interactive_host"))
		}
	} else if cfg.Model.ReasoningEffort != "" || cfg.Model.Provider != "" || cfg.Model.Name != "" || cfg.Model.Mode != "" || cfg.Model.Endpoint != "" || cfg.Model.ActionTraceFile != "" || cfg.Model.ControllerImage != "" || len(cfg.Model.Settings) != 0 || modelCredentialsConfigured(cfg.Model.Credentials) || modelLimitsConfigured(cfg.Model.Limits) {
		problems = append(problems, errors.New("model configuration requires the model controller dimension"))
	}
	if !slices.Contains([]string{"observe", "standard", "aggressive"}, cfg.Posture) {
		problems = append(problems, errors.New("posture must be observe, standard, or aggressive"))
	}
	if !slices.Contains([]string{"blind", "declared"}, cfg.LabelMode) {
		problems = append(problems, errors.New("label_mode must be blind or declared"))
	}
	problems = append(problems, validateBudget("aggregate", cfg.Budgets)...)
	if cfg.Isolation.Mode != "oci" {
		problems = append(problems, errors.New("v0.1 execution requires isolation.mode=oci; host execution is not accepted"))
	}
	if cfg.Isolation.OCICommand != "docker" && cfg.Isolation.OCICommand != "podman" {
		problems = append(problems, errors.New("isolation.oci_command must be docker or podman"))
	}
	if (cfg.Evidence.PrivateKeyEnv == "") == (cfg.Evidence.PrivateKeyFile == "") {
		problems = append(problems, errors.New("set exactly one of evidence.private_key_env or evidence.private_key_file"))
	}
	if (cfg.Signing.PrivateKeyFile == "") != (cfg.Signing.PublicKeyFile == "") {
		problems = append(problems, errors.New("signing.private_key_file and signing.public_key_file must be configured together"))
	}
	if cfg.AgentIdentity.Enabled {
		if cfg.AgentIdentity.PrivateKeyFile == "" || cfg.AgentIdentity.JWKSFile == "" || cfg.AgentIdentity.AgentURL == "" {
			problems = append(problems, errors.New("enabled agent_identity requires private_key_file, jwks_file, and agent_url"))
		}
		agentURL, agentErr := url.Parse(cfg.AgentIdentity.AgentURL)
		if agentErr != nil || agentURL.Scheme != "https" || agentURL.Host == "" || agentURL.User != nil || agentURL.Fragment != "" {
			problems = append(problems, errors.New("agent_identity.agent_url must be an absolute HTTPS URL without user info or fragment"))
		}
	} else if cfg.AgentIdentity.PrivateKeyFile != "" || cfg.AgentIdentity.JWKSFile != "" || cfg.AgentIdentity.AgentURL != "" {
		problems = append(problems, errors.New("agent_identity key and URL fields require enabled=true"))
	}
	if cfg.Evidence.MaxCapturedBodyByte <= 0 || cfg.Evidence.MaxCapturedBodyByte > 1<<20 {
		problems = append(problems, errors.New("evidence.max_captured_body_bytes must be 1..1048576"))
	}
	effectiveBodyFields := append([]string(nil), cfg.Evidence.RedactBodyFields...)
	if len(cfg.Evidence.TargetRules) > 1 {
		problems = append(problems, errors.New("evidence.target_rules accepts at most one rule for the configured target"))
	}
	for _, rule := range cfg.Evidence.TargetRules {
		if !originOnly(rule.Origin) || canonicalOrigin(rule.Origin) != canonicalOrigin(cfg.Target.BaseURL) {
			problems = append(problems, errors.New("evidence.target_rules origin must exactly match target.base_url origin"))
		}
		effectiveBodyFields = append(effectiveBodyFields, rule.RedactBodyFields...)
		for _, value := range append(append(append([]string{}, rule.RedactHeaders...), rule.RedactQuery...), append(rule.RedactBodyFields, rule.RedactSelectors...)...) {
			if strings.TrimSpace(value) == "" {
				problems = append(problems, errors.New("evidence.target_rules redaction values must not be empty"))
			}
		}
	}
	if cfg.Evidence.CaptureBodies && len(effectiveBodyFields) == 0 {
		problems = append(problems, errors.New("evidence.capture_bodies=true requires evidence.redact_body_fields"))
	}
	if cfg.Evidence.RetentionHours <= 0 {
		problems = append(problems, errors.New("evidence.retention_hours must be positive"))
	}
	for _, selector := range cfg.Evidence.RedactSelectors {
		if strings.TrimSpace(selector) == "" {
			problems = append(problems, errors.New("evidence.redact_selectors must not contain empty selectors"))
		}
	}
	for _, field := range cfg.Evidence.RedactBodyFields {
		if strings.TrimSpace(field) == "" {
			problems = append(problems, errors.New("evidence.redact_body_fields must not contain empty fields"))
		}
	}
	if cfg.Health.MaxServerErrors <= 0 || cfg.Health.MaxRateLimits <= 0 || cfg.Health.MaxLatencyMs <= 0 {
		problems = append(problems, errors.New("health thresholds must be positive"))
	}
	return errors.Join(problems...)
}

var environmentNamePattern = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,127}$`)
var webDecoyDetectionsPath = regexp.MustCompile(`^/api/organizations/[0-9a-fA-F-]{36}/detections/?$`)

func validateLogAdapter(cfg model.Config) []error {
	var problems []error
	options := cfg.Detector.Options
	endpoint, err := url.Parse(strings.TrimSpace(options["endpoint"]))
	if err != nil || endpoint.Hostname() == "" || (endpoint.Scheme != "http" && endpoint.Scheme != "https") || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		problems = append(problems, errors.New("log detector options.endpoint must be an absolute HTTP or HTTPS URL without user info, query, or fragment"))
	} else {
		if endpoint.Scheme != "https" {
			internal, _ := url.Parse(cfg.Target.InternalBaseURL)
			if cfg.Target.Mode != model.TargetLocal || internal == nil || canonicalOrigin(endpoint.String()) != canonicalOrigin(internal.String()) {
				problems = append(problems, errors.New("log detector endpoint must use HTTPS except when it exactly matches the local reference target origin"))
			}
		}
		if cfg.Detector.Adapter == "webdecoy-log" && !webDecoyDetectionsPath.MatchString(endpoint.Path) {
			problems = append(problems, errors.New("webdecoy-log endpoint path must match the owned /api/organizations/{uuid}/detections contract"))
		}
	}
	tokenEnv := strings.TrimSpace(options["token_env"])
	if cfg.Detector.Adapter == "webdecoy-log" && tokenEnv == "" {
		problems = append(problems, errors.New("webdecoy-log requires options.token_env"))
	}
	if tokenEnv != "" && !environmentNamePattern.MatchString(tokenEnv) {
		problems = append(problems, errors.New("log detector options.token_env must name an uppercase environment variable"))
	}
	if propertyID := strings.TrimSpace(options["property_id"]); propertyID != "" && !regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`).MatchString(propertyID) {
		problems = append(problems, errors.New("log detector options.property_id must be a UUID"))
	}
	allowed := map[string]bool{"endpoint": true, "token_env": true, "property_id": true, "poll_interval_ms": true, "max_polls": true, "max_response_bytes": true, "clock_skew_ms": true}
	for key := range options {
		if !allowed[key] {
			problems = append(problems, fmt.Errorf("log detector option %q is not operator-configurable", key))
		}
	}
	for _, spec := range []struct {
		name    string
		minimum int
		maximum int
	}{
		{"poll_interval_ms", 25, 5000},
		{"max_polls", 1, 20},
		{"max_response_bytes", 1024, 4 << 20},
		{"clock_skew_ms", 0, 30000},
	} {
		raw := strings.TrimSpace(options[spec.name])
		if raw == "" {
			continue
		}
		value, parseErr := strconv.Atoi(raw)
		if parseErr != nil || value < spec.minimum || value > spec.maximum {
			problems = append(problems, fmt.Errorf("log detector option %s must be an integer from %d through %d", spec.name, spec.minimum, spec.maximum))
		}
	}
	return problems
}

func safeSecretMetadata(value string) bool {
	return safeBoundedText(value, 256)
}

func validateTargetLifecycle(lifecycle model.TargetLifecycleConfig) []error {
	var problems []error
	switch lifecycle.Mode {
	case "read_only":
		if lifecycle.Reset != nil || lifecycle.State != nil {
			problems = append(problems, errors.New("target.lifecycle read_only mode must not configure reset or state_assertion hooks"))
		}
	case "managed":
		if lifecycle.Reset == nil {
			problems = append(problems, errors.New("target.lifecycle managed mode requires reset"))
		} else {
			problems = append(problems, validateLifecycleRequest("target.lifecycle.reset", lifecycle.Reset.Method, lifecycle.Reset.Path, lifecycle.Reset.ExpectedStatuses, []string{"POST", "PUT", "PATCH", "DELETE"})...)
		}
		if lifecycle.State == nil {
			problems = append(problems, errors.New("target.lifecycle managed mode requires state_assertion"))
		} else {
			problems = append(problems, validateLifecycleRequest("target.lifecycle.state_assertion", lifecycle.State.Method, lifecycle.State.Path, lifecycle.State.ExpectedStatuses, []string{"GET", "HEAD"})...)
			if !regexp.MustCompile(`^[A-Za-z0-9-]{1,128}$`).MatchString(lifecycle.State.DigestHeader) {
				problems = append(problems, errors.New("target.lifecycle.state_assertion.digest_header must be a bounded HTTP header name"))
			}
		}
	default:
		problems = append(problems, errors.New("target.lifecycle.mode must be read_only or managed"))
	}
	return problems
}

func validateLifecycleRequest(prefix, method, requestPath string, statuses []int, allowedMethods []string) []error {
	var problems []error
	method = strings.ToUpper(method)
	if !slices.Contains(allowedMethods, method) {
		problems = append(problems, fmt.Errorf("%s.method must be one of %s", prefix, strings.Join(allowedMethods, ", ")))
	}
	parsed, err := url.ParseRequestURI(requestPath)
	if err != nil || !strings.HasPrefix(requestPath, "/") || parsed.IsAbs() || parsed.Host != "" || parsed.RawQuery != "" || parsed.Fragment != "" || len(requestPath) > 2048 {
		problems = append(problems, fmt.Errorf("%s.path must be a bounded absolute path without query or fragment", prefix))
	}
	if len(statuses) == 0 || len(statuses) > 16 {
		problems = append(problems, fmt.Errorf("%s.expected_statuses must contain 1..16 values", prefix))
	}
	seen := map[int]bool{}
	for _, status := range statuses {
		if status < 200 || status > 299 || seen[status] {
			problems = append(problems, fmt.Errorf("%s.expected_statuses contains invalid or duplicate status %d", prefix, status))
		}
		seen[status] = true
	}
	return problems
}

func safeSecretPath(value string) bool {
	return safeBoundedText(value, 1024)
}

func safeBoundedText(value string, limit int) bool {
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

var pinnedImagePattern = regexp.MustCompile(`^(?:sha256:[a-f0-9]{64}|[^@[:space:]]+@sha256:[a-f0-9]{64})$`)
var modelSettingNamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,63}$`)
var openAIModelNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)
var localModelNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$`)

func modelCredentialsConfigured(credentials model.ModelCredentials) bool {
	return credentials.Source != "" || credentials.EnvironmentVariable != "" || credentials.Service != "" || credentials.Account != "" || credentials.Keychain != ""
}

func modelLimitsConfigured(limits model.ModelLimits) bool {
	return limits.MaxTurns != 0 || limits.MaxInputTokens != 0 || limits.MaxOutputTokens != 0 || limits.TimeoutSeconds != 0
}

func validateModelCredentials(credentials model.ModelCredentials) []error {
	var problems []error
	switch credentials.Source {
	case "none":
		if credentials.EnvironmentVariable != "" || credentials.Service != "" || credentials.Account != "" || credentials.Keychain != "" {
			problems = append(problems, errors.New("credential source none must not include credential lookup metadata"))
		}
	case "environment":
		if !environmentNamePattern.MatchString(credentials.EnvironmentVariable) {
			problems = append(problems, errors.New("interactive_host environment credentials require an uppercase environment_variable name"))
		}
		if credentials.Service != "" || credentials.Account != "" || credentials.Keychain != "" {
			problems = append(problems, errors.New("interactive_host environment credentials must not set keychain metadata"))
		}
	case "macos-keychain":
		if credentials.EnvironmentVariable != "" {
			problems = append(problems, errors.New("interactive_host macos-keychain credentials must not set environment_variable"))
		}
		if !safeSecretMetadata(credentials.Service) || !safeSecretMetadata(credentials.Account) {
			problems = append(problems, errors.New("interactive_host macos-keychain credentials require bounded service and account metadata"))
		}
		if credentials.Keychain != "" && !safeSecretPath(credentials.Keychain) {
			problems = append(problems, errors.New("interactive_host model credential keychain path is invalid"))
		}
	default:
		problems = append(problems, errors.New("interactive_host model credentials.source must be none, environment, or macos-keychain"))
	}
	return problems
}

func validLMStudioEndpoint(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "http" || parsed.Hostname() != "127.0.0.1" || parsed.Port() == "" || parsed.Path != "/v1/responses" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return false
	}
	port, err := strconv.Atoi(parsed.Port())
	return err == nil && port >= 1 && port <= 65535
}

func validateModelLimits(limits model.ModelLimits) []error {
	var problems []error
	if limits.MaxTurns < 1 || limits.MaxTurns > MaxModelTurns {
		problems = append(problems, fmt.Errorf("model.limits.max_turns must be 1..%d", MaxModelTurns))
	}
	if limits.MaxInputTokens < 1 || limits.MaxInputTokens > MaxModelInputTokens {
		problems = append(problems, fmt.Errorf("model.limits.max_input_tokens must be 1..%d", MaxModelInputTokens))
	}
	if limits.MaxOutputTokens < 1 || limits.MaxOutputTokens > MaxModelOutputTokens {
		problems = append(problems, fmt.Errorf("model.limits.max_output_tokens must be 1..%d", MaxModelOutputTokens))
	}
	if limits.TimeoutSeconds < 1 || limits.TimeoutSeconds > MaxTimeoutSec {
		problems = append(problems, fmt.Errorf("model.limits.timeout_seconds must be 1..%d", MaxTimeoutSec))
	}
	return problems
}

func UpstreamProxyFacts(cfg model.Config) map[string]string {
	if cfg.Egress == nil || cfg.Egress.UpstreamProxy == nil {
		return map[string]string{}
	}
	return map[string]string{
		"upstream_proxy_enabled":            "true",
		"upstream_proxy_url":                cfg.Egress.UpstreamProxy.URL,
		"upstream_proxy_transport_evidence": "may-be-altered",
	}
}

func canonicalOrigin(value string) string {
	u, err := url.Parse(value)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func originOnly(value string) bool {
	u, err := url.Parse(value)
	return err == nil && canonicalOrigin(value) != "" && (u.Path == "" || u.Path == "/") && u.RawQuery == "" && u.Fragment == ""
}

func applyTargetRedaction(cfg *model.Config) {
	if len(cfg.Evidence.TargetRules) != 1 || canonicalOrigin(cfg.Evidence.TargetRules[0].Origin) != canonicalOrigin(cfg.Target.BaseURL) {
		return
	}
	rule := cfg.Evidence.TargetRules[0]
	cfg.Evidence.RedactHeaders = appendUnique(cfg.Evidence.RedactHeaders, rule.RedactHeaders)
	cfg.Evidence.RedactQuery = appendUnique(cfg.Evidence.RedactQuery, rule.RedactQuery)
	cfg.Evidence.RedactBodyFields = appendUnique(cfg.Evidence.RedactBodyFields, rule.RedactBodyFields)
	cfg.Evidence.RedactSelectors = appendUnique(cfg.Evidence.RedactSelectors, rule.RedactSelectors)
}

func appendUnique(base, additions []string) []string {
	seen := make(map[string]bool, len(base)+len(additions))
	for _, value := range base {
		seen[value] = true
	}
	out := append([]string(nil), base...)
	for _, value := range additions {
		if !seen[value] {
			out = append(out, value)
			seen[value] = true
		}
	}
	return out
}

func validateBudget(prefix string, b model.Budget) []error {
	var problems []error
	check := func(name string, value, max int) {
		if value <= 0 || value > max {
			problems = append(problems, fmt.Errorf("%s.%s must be 1..%d", prefix, name, max))
		}
	}
	check("requests", b.Requests, MaxRequests)
	if b.Bytes <= 0 || b.Bytes > MaxBytes {
		problems = append(problems, fmt.Errorf("%s.bytes must be 1..%d", prefix, MaxBytes))
	}
	if b.Mutations < 0 || b.Mutations > MaxMutations {
		problems = append(problems, fmt.Errorf("%s.mutations must be 0..%d", prefix, MaxMutations))
	}
	check("concurrency", b.Concurrency, MaxConcurrency)
	check("rate_per_second", b.RatePerSec, MaxRatePerSec)
	check("timeout_seconds", b.TimeoutSec, MaxTimeoutSec)
	return problems
}

func EffectiveBudget(aggregate, scenario model.Budget) model.Budget {
	min := func(a, b int) int {
		if a < b {
			return a
		}
		return b
	}
	min64 := func(a, b int64) int64 {
		if a < b {
			return a
		}
		return b
	}
	return model.Budget{
		Requests:    min(aggregate.Requests, scenario.Requests),
		Bytes:       min64(aggregate.Bytes, scenario.Bytes),
		Mutations:   min(aggregate.Mutations, scenario.Mutations),
		Concurrency: min(aggregate.Concurrency, scenario.Concurrency),
		RatePerSec:  min(aggregate.RatePerSec, scenario.RatePerSec),
		TimeoutSec:  min(aggregate.TimeoutSec, scenario.TimeoutSec),
	}
}
