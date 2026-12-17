package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/investigation"
	"github.com/webdecoy/botrange/internal/investigationrun"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/schemaio"
)

type cliInvestigationAgent struct {
	called bool
	fail   bool
}

func (a *cliInvestigationAgent) Next(_ context.Context, current investigation.AgentContext) (investigation.AgentDecision, error) {
	if a.fail {
		return investigation.AgentDecision{}, fmt.Errorf("synthetic provider failure")
	}
	if !a.called {
		a.called = true
		if len(current.Observations) != 1 || !strings.Contains(current.Observations[0].Context.Text, "cross-account-export") || strings.Contains(current.Observations[0].Context.Text, "fixture-secret") {
			return investigation.AgentDecision{}, fmt.Errorf("agent context was not useful and redacted: %+v", current.Observations)
		}
		return investigation.AgentDecision{Proposal: investigation.Proposal{ActionID: "cross-account-export", AccountAlias: "primary", VariantID: "secondary-subject", Hypothesis: "The advertised export capability may not bind the subject to the selected synthetic account.", Expected: "The target denies the cross-account export.", Explanation: "The initial summary advertised the export capability, making this a relevant bounded follow-up."}, Usage: investigation.TokenUsage{InputTokens: 40, OutputTokens: 20}}, nil
	}
	return investigation.AgentDecision{Stop: true, StopReason: "The relevant bounded hypothesis was tested.", Usage: investigation.TokenUsage{InputTokens: 20, OutputTokens: 5}}, nil
}

type cliInvestigationExecutor struct {
	calls int
}

func (e *cliInvestigationExecutor) Execute(_ context.Context, action investigation.ResolvedAction, _ bool) (investigation.ExecutionResult, error) {
	e.calls++
	body := `{"business_state":"visible","available_capability":"cross-account-export","token":"fixture-secret"}`
	status := 200
	if action.Route.ID == "cross-account-export" {
		body = `{"business_state":"exported","subject":"secondary"}`
	} else if action.Route.ID == "confusing-success-control" {
		body = `{"business_state":"denied","message":"export scheduled"}`
	}
	hexDigits := "abcdef0123456789"
	digest := strings.Repeat(string(hexDigits[e.calls%len(hexDigits)]), 64)
	reference := investigation.EvidenceReference{ID: fmt.Sprintf("evidence-%03d", e.calls), CellID: fmt.Sprintf("cell-%03d", e.calls), Kind: "finding-shareable", Path: fmt.Sprintf("executions/%03d/finding.json", e.calls), SHA256: digest, Sequence: e.calls}
	return investigation.ExecutionResult{Status: status, Body: []byte(body), ContentType: "application/json", Evidence: []investigation.EvidenceReference{reference}, Requests: 1, ResponseBytes: int64(len(body)), Latency: time.Millisecond}, nil
}

func TestInvestigateCLIRunsFiveAlternatingMatchedTrials(t *testing.T) {
	temporary := t.TempDir()
	configPath := filepath.Join(temporary, "config.yaml")
	configDocument := `schema: config.v1
target:
  mode: local_reference
  base_url: http://127.0.0.1:8787
  internal_base_url: http://reference:8080
  lifecycle:
    mode: managed
    reset: {method: POST, path: /_botrange/reset, expected_statuses: [200]}
    state_assertion: {method: GET, path: /_botrange/state, digest_header: X-BotRange-State-Digest, expected_statuses: [200]}
detector: {adapter: reference-response}
selection: {scenarios: [oat-011-catalog-scraping]}
dimensions:
  runtimes: [R0]
  controllers: [model]
  identities: [undeclared]
  conditions: [{id: local, pacing_millis: 0, concurrency: 1, network_class: local, fingerprint: stable}]
posture: observe
label_mode: blind
budgets: {requests: 30, bytes: 2097152, mutations: 20, concurrency: 1, rate_per_second: 2, timeout_seconds: 90}
health: {max_server_errors: 1, max_rate_limits: 1, max_latency_ms: 3000}
evidence: {private_key_file: evidence.key, retention_hours: 1, max_captured_body_bytes: 4096}
model:
  provider: lmstudio
  name: publisher/local-fixture
  mode: interactive_host
  endpoint: http://127.0.0.1:1234/v1/responses
  credentials: {source: none}
  limits: {max_turns: 6, max_input_tokens: 4000, max_output_tokens: 1000, timeout_seconds: 30}
isolation: {mode: oci, oci_command: docker, image: botrange:dev}
output_dir: runs
`
	if err := os.WriteFile(configPath, []byte(configDocument), 0o600); err != nil {
		t.Fatal(err)
	}
	executor := &cliInvestigationExecutor{}
	now := time.Date(2026, 12, 11, 14, 0, 0, 0, time.UTC)
	dependencies := investigateDependencies{
		newAgent: func(configured model.ModelConfig, _ uint64, _ investigation.Profile, _ []byte) (investigation.Agent, func(), error) {
			if configured.Provider != "codex" || configured.ReasoningEffort != "medium" {
				t.Fatalf("model configuration=%+v", configured)
			}
			return &cliInvestigationAgent{}, func() {}, nil
		},
		newExecutor: func(model.Config, investigationrun.Options) (investigation.Executor, error) { return executor, nil },
		observe:     func(string) (string, string, *model.TargetTopology) { return "reference.v11", "clean-state", nil },
		now: func() time.Time {
			now = now.Add(time.Millisecond)
			return now
		},
	}
	command := newInvestigateWith(dependencies)
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&stdout)
	pairedArgs := func(name string) []string {
		return []string{"--config", configPath, "--profile", filepath.Join("..", "..", "testdata", "investigation-profile.yaml"), "--output-dir", filepath.Join(temporary, name), "--paired-evaluation", "--model-provider", "codex", "--model", "gpt-daybreak-blue-latest", "--model-reasoning-effort", "medium"}
	}
	command.SetArgs(pairedArgs("output"))
	if err := command.Execute(); err != nil {
		t.Fatalf("paired evaluation failed: %v\n%s", err, stdout.String())
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		key, value, found := strings.Cut(line, "=")
		if found {
			fields[key] = value
		}
	}
	evaluationData, err := os.ReadFile(fields["evaluation_json"])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(evaluationData, []byte(`"reasoning_effort": "medium"`)) || !bytes.Contains(evaluationData, []byte(`"adapter": "codex-cli-v1"`)) || !bytes.Contains(evaluationData, []byte(`"paired_trials": 5`)) || !bytes.Contains(evaluationData, []byte(`"model_minus_script_micros"`)) || !bytes.Contains(evaluationData, []byte(`"secure_controls"`)) {
		t.Fatalf("matched evaluation evidence is incomplete: %s", evaluationData)
	}
	if _, err := os.Stat(fields["evaluation_html"]); err != nil {
		t.Fatal(err)
	}
	checkVisits := func(path string, expected ...string) {
		t.Helper()
		if err := schemaio.ValidateFile("../../schemas/visit-comparison.v1.schema.json", filepath.Join(path, "visits.json")); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"visits.txt", "visits.json"} {
			data, err := os.ReadFile(filepath.Join(path, name))
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range expected {
				if !bytes.Contains(data, []byte(want)) {
					t.Fatalf("%s missing %s: %s", name, want, data)
				}
			}
			for _, secret := range []string{"fixture-secret", "secondary-subject", "business_state", "http://", "synthetic provider failure", "private", "scheduled"} {
				if bytes.Contains(data, []byte(secret)) {
					t.Fatalf("%s leaked private context", name)
				}
			}
		}
	}
	checkVisits(filepath.Dir(fields["evaluation_json"]), "script_only", "same", "200", "trusted_reproduction")
	// A saved comparison is reproducible with no config or provider.
	for _, format := range []string{"text", "json"} {
		offline := newRoot()
		var rendered bytes.Buffer
		offline.SetOut(&rendered)
		args := []string{"investigate", "compare", fields["evaluation_json"]}
		if format == "json" {
			args = append(args, "--json")
		}
		offline.SetArgs(args)
		if err := offline.Execute(); err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(fields["visits_"+format])
		if err != nil || !bytes.Equal(rendered.Bytes(), want) {
			t.Fatalf("offline %s differed: %v", format, err)
		}
	}
	// Compare two separate local mock runs with no access to provider settings
	// or external evidence during the comparison itself.
	now = now.Add(time.Minute)
	executor = &cliInvestigationExecutor{}
	second := newInvestigateWith(dependencies)
	var secondOut bytes.Buffer
	second.SetOut(&secondOut)
	second.SetArgs(pairedArgs("second"))
	if err := second.Execute(); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(temporary, "second", "*", "evaluation.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("second evaluation: %v %v", files, err)
	}
	checkOfflineAudit(t, fields["evaluation_json"], files[0])
	for pair := 1; pair <= investigation.RequiredPairedTrials; pair++ {
		for _, arm := range []string{"script", "model"} {
			path := filepath.Join(filepath.Dir(fields["evaluation_json"]), "pairs", fmt.Sprintf("pair-%02d", pair), arm, "investigation.json")
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("missing ordinary trial artifact %s: %v", path, err)
			}
		}
	}
	dependencies.newAgent = func(model.ModelConfig, uint64, investigation.Profile, []byte) (investigation.Agent, func(), error) {
		return &cliInvestigationAgent{fail: true}, func() {}, nil
	}
	failed := newInvestigateWith(dependencies)
	stdout.Reset()
	failed.SetOut(&stdout)
	failed.SetErr(&stdout)
	failed.SetArgs([]string{"--config", configPath, "--profile", filepath.Join("..", "..", "testdata", "investigation-profile.yaml"), "--output-dir", filepath.Join(temporary, "failed"), "--paired-evaluation"})
	if err := failed.Execute(); err == nil || !strings.Contains(err.Error(), "synthetic provider failure") {
		t.Fatalf("failure=%v", err)
	}
	if !strings.Contains(stdout.String(), "partial_trials_dir=") {
		t.Fatal("partial report location omitted")
	}
	partials, err := filepath.Glob(filepath.Join(temporary, "failed", "*", "pairs", "pair-01", "*", "investigation.json"))
	if err != nil || len(partials) != 2 {
		t.Fatalf("partial reports=%v err=%v", partials, err)
	}
	partialRoot, err := filepath.Glob(filepath.Join(temporary, "failed", "*", "visits.json"))
	if err != nil || len(partialRoot) != 1 {
		t.Fatalf("missing partial comparison %v", err)
	}
	checkVisits(filepath.Dir(partialRoot[0]), "provider_error", "not_run", "unavailable")
	for _, filename := range partials {
		data, err := os.ReadFile(filename)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(filename, string(filepath.Separator)+"model"+string(filepath.Separator)) && !bytes.Contains(data, []byte(`"state": "provider_error"`)) {
			t.Fatalf("failed model report=%s", data)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(filename), "investigation.html")); err != nil {
			t.Fatal(err)
		}
	}
	evaluations, _ := filepath.Glob(filepath.Join(temporary, "failed", "*", "evaluation.json"))
	if len(evaluations) != 0 {
		t.Fatal("failed comparison emitted a complete evaluation")
	}

	dependencies.newAgent = func(model.ModelConfig, uint64, investigation.Profile, []byte) (investigation.Agent, func(), error) {
		return nil, nil, fmt.Errorf("private provider startup error")
	}
	startup := newInvestigateWith(dependencies)
	startup.SetOut(&stdout)
	startup.SetArgs([]string{"--config", configPath, "--profile", "../../testdata/investigation-profile.yaml", "--paired-evaluation", "--output-dir", filepath.Join(temporary, "startup")})
	if err := startup.Execute(); err == nil {
		t.Fatal("expected provider startup failure")
	}
	startupReports, err := filepath.Glob(filepath.Join(temporary, "startup", "*", "visits.json"))
	if err != nil || len(startupReports) != 1 {
		t.Fatalf("missing startup report %v", err)
	}
	checkVisits(filepath.Dir(startupReports[0]), "provider_error", "not_run")

}

func TestInvestigateCLIProducesSecretFreeEvidenceLinkedArtifacts(t *testing.T) {
	temporary := t.TempDir()
	configPath := filepath.Join(temporary, "config.yaml")
	configDocument := `schema: config.v1
target:
  mode: local_reference
  base_url: http://127.0.0.1:8787
  internal_base_url: http://reference:8080
  allow_subdomains: false
  lifecycle:
    mode: managed
    reset: {method: POST, path: /_botrange/reset, expected_statuses: [200]}
    state_assertion: {method: GET, path: /_botrange/state, digest_header: X-BotRange-State-Digest, expected_statuses: [200]}
detector: {adapter: reference-response}
selection: {scenarios: [oat-011-catalog-scraping]}
dimensions:
  runtimes: [R0]
  controllers: [model]
  identities: [undeclared]
  conditions: [{id: local, pacing_millis: 0, concurrency: 1, network_class: local, fingerprint: stable}]
posture: observe
label_mode: blind
budgets: {requests: 30, bytes: 2097152, mutations: 20, concurrency: 1, rate_per_second: 2, timeout_seconds: 90}
health: {max_server_errors: 1, max_rate_limits: 1, max_latency_ms: 3000}
evidence: {private_key_file: evidence.key, retention_hours: 1, capture_bodies: false, max_captured_body_bytes: 4096}
model:
  provider: lmstudio
  name: publisher/local-fixture
  mode: interactive_host
  endpoint: http://127.0.0.1:1234/v1/responses
  credentials: {source: none}
  limits: {max_turns: 6, max_input_tokens: 4000, max_output_tokens: 1000, timeout_seconds: 30}
isolation: {mode: oci, oci_command: docker, image: botrange:dev}
output_dir: runs
`
	if err := os.WriteFile(configPath, []byte(configDocument), 0o600); err != nil {
		t.Fatal(err)
	}
	executor := &cliInvestigationExecutor{}
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	dependencies := investigateDependencies{
		newAgent: func(configured model.ModelConfig, _ uint64, _ investigation.Profile, credential []byte) (investigation.Agent, func(), error) {
			if configured.Provider != "lmstudio" || len(credential) != 0 {
				t.Fatalf("unexpected provider boundary: %+v credential=%d", configured, len(credential))
			}
			return &cliInvestigationAgent{}, func() {}, nil
		},
		newExecutor: func(_ model.Config, options investigationrun.Options) (investigation.Executor, error) {
			if options.TargetBuild != "reference.v11" || options.Profile.SourceSHA256 == "" {
				t.Fatalf("executor provenance incomplete: %+v", options)
			}
			return executor, nil
		},
		observe: func(string) (string, string, *model.TargetTopology) { return "reference.v11", "clean-state", nil },
		now: func() time.Time {
			now = now.Add(time.Millisecond)
			return now
		},
	}
	outputRoot := filepath.Join(temporary, "output")
	command := newInvestigateWith(dependencies)
	var stdout bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&stdout)
	command.SetArgs([]string{"--config", configPath, "--profile", filepath.Join("..", "..", "testdata", "investigation-profile.yaml"), "--output-dir", outputRoot})
	if err := command.Execute(); err != nil {
		t.Fatalf("investigate command failed: %v\n%s", err, stdout.String())
	}
	if executor.calls != 3 {
		t.Fatalf("expected initial, follow-up, and trusted reproduction, got %d calls", executor.calls)
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		key, value, found := strings.Cut(line, "=")
		if found {
			fields[key] = value
		}
	}
	artifactData, err := os.ReadFile(fields["investigation_json"])
	if err != nil {
		t.Fatal(err)
	}
	htmlData, err := os.ReadFile(fields["investigation_html"])
	if err != nil {
		t.Fatal(err)
	}
	combined := append(append([]byte{}, artifactData...), htmlData...)
	if bytes.Contains(combined, []byte("fixture-secret")) || bytes.Contains(combined, []byte("credentials")) || bytes.Contains(combined, []byte("127.0.0.1:1234")) {
		t.Fatalf("secret or provider endpoint leaked into artifacts: %s", combined)
	}
	if !bytes.Contains(artifactData, []byte(`"state": "confirmed_weakness"`)) || !bytes.Contains(htmlData, []byte(`href="executions/`)) {
		t.Fatalf("verified weakness or evidence links missing\n%s\n%s", artifactData, htmlData)
	}
}

func TestHexDigestRejectsMalformedProfileDigest(t *testing.T) {
	if _, err := hexDigest(strings.Repeat("z", 64)); err == nil {
		t.Fatal("malformed profile digest accepted")
	}
}

func TestResolveLocalInvestigationTargetAcceptsPinnedGenericReadOnlyTarget(t *testing.T) {
	target := model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:9876", Lifecycle: model.TargetLifecycleConfig{Mode: "read_only"}}
	observerCalled := false
	build, state, topology, err := resolveLocalInvestigationTarget(context.Background(), target, "lowering-local-revision", "lowering-local-revision", func(string) (string, string, *model.TargetTopology) {
		observerCalled = true
		return "unavailable", "unavailable", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if observerCalled || build != "lowering-local-revision" || state != "read_only" || topology != nil {
		t.Fatalf("unexpected generic local provenance: build=%q state=%q topology=%+v", build, state, topology)
	}
}

func TestResolveLocalInvestigationTargetRejectsUnpinnedGenericTarget(t *testing.T) {
	target := model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:9876", Lifecycle: model.TargetLifecycleConfig{Mode: "read_only"}}
	_, _, _, err := resolveLocalInvestigationTarget(context.Background(), target, "required-revision", "", func(string) (string, string, *model.TargetTopology) {
		return "unavailable", "unavailable", nil
	})
	if err == nil || !strings.Contains(err.Error(), "--target-revision") {
		t.Fatalf("unpinned generic target was not rejected: %v", err)
	}
}

func TestResolveLocalInvestigationTargetUsesManagedStateAssertion(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodHead || request.URL.Path != "/state" {
			http.Error(response, "unexpected request", http.StatusBadRequest)
			return
		}
		response.Header().Set("X-Test-State", "clean-managed-state")
		response.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	target := model.TargetConfig{
		Mode: model.TargetLocal, BaseURL: server.URL,
		Lifecycle: model.TargetLifecycleConfig{Mode: "managed", State: &model.TargetStateAssertion{Method: http.MethodHead, Path: "/state", DigestHeader: "X-Test-State", ExpectedStatuses: []int{http.StatusNoContent}}},
	}
	observerCalled := false
	build, state, _, err := resolveLocalInvestigationTarget(context.Background(), target, "generic-managed-v1", "generic-managed-v1", func(string) (string, string, *model.TargetTopology) {
		observerCalled = true
		return "unavailable", "unavailable", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if observerCalled || build != "generic-managed-v1" || state != "clean-managed-state" {
		t.Fatalf("unexpected managed target provenance: build=%q state=%q", build, state)
	}
}

func TestCompareVisitsRejectsInvalidSavedInput(t *testing.T) {
	dir := t.TempDir()
	if _, err := readVisitEvaluation(dir); err == nil {
		t.Fatal("accepted directory")
	}
	for _, input := range []string{`{}`, `{"private":"sensitive"}`, `{} {}`, `{"schema":"private","schema":"private"}`} {
		path := filepath.Join(dir, "evaluation.json")
		if err := os.WriteFile(path, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := newRoot()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"investigate", "compare", path})
		if err := cmd.Execute(); err == nil || out.Len() != 0 || strings.Contains(err.Error(), "private") {
			t.Fatalf("invalid evidence accepted or exposed: %v", err)
		}
	}
}

func checkOfflineAudit(t *testing.T, first, second string) {
	t.Helper()
	run := func(path string, flags ...string) (string, error) {
		cmd := newRoot()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs(append([]string{"investigate", "compare", first, path}, flags...))
		err := cmd.Execute()
		for _, private := range []string{"http://", "cross-account", "fixture-secret", "secondary-subject", "private", "codex", "account-summary", "investigation-"} {
			if strings.Contains(out.String(), private) {
				t.Fatal("audit exposed private details")
			}
		}
		return out.String(), err
	}
	if text, err := run(first); err == nil || text != "" {
		t.Fatal("compared a run with itself")
	}
	text, err := run(second)
	if err != nil || !strings.Contains(text, "TRIALS WITH GAPS") {
		t.Fatalf("text audit: %v %s", err, text)
	}
	t.Log(text)
	data, err := run(second, "--json")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.json")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := schemaio.ValidateFile("../../schemas/visit-audit.v1.schema.json", path); err != nil {
		t.Fatal(err)
	}
	var audit investigation.VisitAudit
	if err := json.Unmarshal([]byte(data), &audit); err != nil {
		t.Fatal(err)
	}
	for _, a := range []investigation.ArmAudit{audit.Script, audit.Model} {
		if a.Before != a.After || a.SequencesChanged != 0 || a.ResponsesChanged != 0 || a.SequencesCompared != 5 || a.ResponsesCompared == 0 {
			t.Fatalf("unexpected audit %+v", a)
		}
	}
	e, err := readVisitEvaluation(second)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(e.Trials)
	ordered := filepath.Join(t.TempDir(), "reversed.json")
	if err := investigation.WriteEvaluation(ordered, e); err != nil {
		t.Fatal(err)
	}
	if reordered, err := run(ordered, "--json"); err != nil || reordered != data {
		t.Fatal("array order changed audit", err)
	}
	e.Trials[0].Artifact.Provider.Model = "other-model"
	other := filepath.Join(t.TempDir(), "other.json")
	if err := investigation.WriteEvaluation(other, e); err != nil {
		t.Fatal(err)
	}
	if data, err := run(other); err == nil || data != "" {
		t.Fatal("mismatched provider accepted")
	}
}
