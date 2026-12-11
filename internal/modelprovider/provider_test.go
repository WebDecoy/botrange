package modelprovider

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/modelaction"
)

type scriptedProvider struct {
	decisions []Decision
	index     int
}

type blockingProvider struct{ started chan struct{} }

type failingProvider struct{ err error }

func (p failingProvider) Next(context.Context, *modelaction.Feedback, int) (Decision, error) {
	return Decision{}, p.err
}

func (p *blockingProvider) Next(ctx context.Context, _ *modelaction.Feedback, _ int) (Decision, error) {
	close(p.started)
	<-ctx.Done()
	return Decision{}, ctx.Err()
}

func (p *scriptedProvider) Next(_ context.Context, _ *modelaction.Feedback, remaining int) (Decision, error) {
	if p.index >= len(p.decisions) {
		return Decision{}, errors.New("script exhausted")
	}
	decision := p.decisions[p.index]
	p.index++
	if decision.Usage.OutputTokens > remaining {
		return Decision{}, errors.New("test provider exceeded remaining output tokens")
	}
	return decision, nil
}

type recordingActions struct {
	actions []modelaction.Action
}

type blockingActions struct{ calls int }

func (a *blockingActions) Call(ctx context.Context, action modelaction.Action) (modelaction.Feedback, error) {
	a.calls++
	if action.Name == "finish" {
		return modelaction.Feedback{State: "finished"}, nil
	}
	<-ctx.Done()
	return modelaction.Feedback{}, ctx.Err()
}

func (a *recordingActions) Call(_ context.Context, action modelaction.Action) (modelaction.Feedback, error) {
	a.actions = append(a.actions, action)
	state := "executed"
	if action.Name == "finish" {
		state = "finished"
	}
	return modelaction.Feedback{State: state, RequestCount: 1, ResponseBytes: 8, ResponseStatuses: []int{200}}, nil
}

func TestHostBrokerEnforcesUsageAndWritesCredentialFreeProvenance(t *testing.T) {
	provider := &scriptedProvider{decisions: []Decision{
		{ResponseID: "resp-sensitive-one", Action: modelaction.Action{Name: "search", Params: map[string]string{"query": "private-query"}}, Usage: Usage{InputTokens: 12, OutputTokens: 4, TotalTokens: 16}},
		{ResponseID: "resp-sensitive-two", Action: modelaction.Action{Name: "finish", Params: map[string]string{"reason": "done"}}, Usage: Usage{InputTokens: 18, OutputTokens: 3, TotalTokens: 21}},
	}}
	actions := &recordingActions{}
	input := SessionInput{CellID: "cell-host-provider", Trial: 1, Seed: 42, Provider: "openai", Model: "gpt-fixture", CredentialSource: "environment", Limits: model.ModelLimits{MaxTurns: 4, MaxInputTokens: 64, MaxOutputTokens: 16, TimeoutSeconds: 10}}
	session, err := Run(context.Background(), provider, actions, input)
	if err != nil {
		t.Fatal(err)
	}
	if session.Outcome != "completed" || session.Usage.InputTokens != 30 || session.Usage.OutputTokens != 7 || len(actions.actions) != 2 {
		t.Fatalf("unexpected session=%+v actions=%+v", session, actions.actions)
	}
	path := filepath.Join(t.TempDir(), "provider-session.json")
	data, err := WriteSession(path, session)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range [][]byte{[]byte("private-query"), []byte("resp-sensitive"), []byte("credential" + "-value"), []byte("OPENAI_API_KEY")} {
		if bytes.Contains(data, forbidden) {
			t.Fatalf("private provider data leaked into session: %s", data)
		}
	}
}

func TestHostBrokerStopsBeforeActionWhenProviderReportsTokenOverrun(t *testing.T) {
	provider := &scriptedProvider{decisions: []Decision{{ResponseID: "resp", Action: modelaction.Action{Name: "catalog"}, Usage: Usage{InputTokens: 33, OutputTokens: 1, TotalTokens: 34}}}}
	actions := &recordingActions{}
	_, err := Run(context.Background(), provider, actions, SessionInput{CellID: "cell", Trial: 1, Seed: 7, Provider: "openai", Model: "gpt", CredentialSource: "environment", Limits: model.ModelLimits{MaxTurns: 2, MaxInputTokens: 32, MaxOutputTokens: 8, TimeoutSeconds: 5}})
	if err == nil || len(actions.actions) != 1 || actions.actions[0].Name != "finish" {
		t.Fatalf("token overrun did not fail closed and finalize: err=%v actions=%+v", err, actions.actions)
	}
}

func TestHostBrokerRejectsUnboundedProviderUsageBeforeAction(t *testing.T) {
	provider := &scriptedProvider{decisions: []Decision{{ResponseID: "resp", Action: modelaction.Action{Name: "catalog"}, Usage: Usage{InputTokens: maxReportedInputTokens + 1, OutputTokens: 1, TotalTokens: maxReportedInputTokens + 2}}}}
	actions := &recordingActions{}
	session, err := Run(context.Background(), provider, actions, SessionInput{CellID: "cell", Trial: 1, Seed: 7, Provider: "openai", Model: "gpt", CredentialSource: "environment", Limits: model.ModelLimits{MaxTurns: 2, MaxInputTokens: 32, MaxOutputTokens: 8, TimeoutSeconds: 5}})
	if err == nil || session.Outcome != "provider_error" || len(actions.actions) != 1 || actions.actions[0].Name != "finish" {
		t.Fatalf("unbounded provider usage was not rejected before traffic: session=%+v err=%v actions=%+v", session, err, actions.actions)
	}
}

func TestHostBrokerRejectsMissingProviderUsageBeforeAction(t *testing.T) {
	provider := &scriptedProvider{decisions: []Decision{{ResponseID: "resp", Action: modelaction.Action{Name: "catalog"}, Usage: Usage{}}}}
	actions := &recordingActions{}
	session, err := Run(context.Background(), provider, actions, SessionInput{CellID: "cell", Trial: 1, Seed: 7, Provider: "openai", Model: "gpt", CredentialSource: "environment", Limits: model.ModelLimits{MaxTurns: 2, MaxInputTokens: 32, MaxOutputTokens: 8, TimeoutSeconds: 5}})
	if err == nil || session.Outcome != "provider_error" || len(actions.actions) != 1 || actions.actions[0].Name != "finish" {
		t.Fatalf("missing provider usage was not rejected before traffic: session=%+v err=%v actions=%+v", session, err, actions.actions)
	}
}

func TestHostBrokerHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	actions := &recordingActions{}
	_, err := Run(ctx, &scriptedProvider{}, actions, SessionInput{CellID: "cell", Trial: 1, Seed: 9, Provider: "openai", Model: "gpt", CredentialSource: "environment", Limits: model.ModelLimits{MaxTurns: 2, MaxInputTokens: 32, MaxOutputTokens: 8, TimeoutSeconds: 5}})
	if !errors.Is(err, context.Canceled) || len(actions.actions) != 1 || actions.actions[0].Name != "finish" {
		t.Fatalf("cancellation not propagated or finalized: err=%v actions=%+v", err, actions.actions)
	}
}

func TestHostBrokerCancelsAnInFlightProviderRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	provider := &blockingProvider{started: make(chan struct{})}
	go func() {
		<-provider.started
		cancel()
	}()
	actions := &recordingActions{}
	session, err := Run(ctx, provider, actions, SessionInput{CellID: "cell", Trial: 1, Seed: 9, Provider: "openai", Model: "gpt", CredentialSource: "environment", Limits: model.ModelLimits{MaxTurns: 2, MaxInputTokens: 32, MaxOutputTokens: 8, TimeoutSeconds: 5}})
	if !errors.Is(err, context.Canceled) || session.Outcome != "cancelled" || len(actions.actions) != 1 || actions.actions[0].Name != "finish" {
		t.Fatalf("in-flight cancellation not preserved: session=%+v err=%v actions=%+v", session, err, actions.actions)
	}
}

func TestHostBrokerEnforcesItsTypedTimeout(t *testing.T) {
	provider := &blockingProvider{started: make(chan struct{})}
	actions := &recordingActions{}
	started := time.Now()
	session, err := Run(context.Background(), provider, actions, SessionInput{CellID: "cell", Trial: 1, Seed: 9, Provider: "openai", Model: "gpt", CredentialSource: "environment", Limits: model.ModelLimits{MaxTurns: 2, MaxInputTokens: 32, MaxOutputTokens: 8, TimeoutSeconds: 1}})
	if !errors.Is(err, context.DeadlineExceeded) || session.Outcome != "timeout" || time.Since(started) > 3*time.Second || len(actions.actions) != 1 || actions.actions[0].Name != "finish" {
		t.Fatalf("typed timeout was not enforced: session=%+v err=%v elapsed=%s actions=%+v", session, err, time.Since(started), actions.actions)
	}
}

func TestHostBrokerEnforcesTimeoutDuringWorkerAction(t *testing.T) {
	provider := &scriptedProvider{decisions: []Decision{{ResponseID: "resp", Action: modelaction.Action{Name: "catalog"}, Usage: Usage{InputTokens: 2, OutputTokens: 1, TotalTokens: 3}}}}
	actions := &blockingActions{}
	started := time.Now()
	session, err := Run(context.Background(), provider, actions, SessionInput{CellID: "cell", Trial: 1, Seed: 9, Provider: "openai", Model: "gpt", CredentialSource: "environment", Limits: model.ModelLimits{MaxTurns: 2, MaxInputTokens: 32, MaxOutputTokens: 8, TimeoutSeconds: 1}})
	if !errors.Is(err, context.DeadlineExceeded) || session.Outcome != "timeout" || time.Since(started) > 4*time.Second || actions.calls != 2 {
		t.Fatalf("worker action timeout was not enforced and finalized: session=%+v err=%v elapsed=%s calls=%d", session, err, time.Since(started), actions.calls)
	}
}

func TestHostBrokerDoesNotPersistProviderErrorDetails(t *testing.T) {
	const privateDiagnostic = "upstream-secret-response-id"
	actions := &recordingActions{}
	session, err := Run(context.Background(), failingProvider{err: errors.New(privateDiagnostic)}, actions, SessionInput{CellID: "cell", Trial: 1, Seed: 9, Provider: "openai", Model: "gpt", CredentialSource: "environment", Limits: model.ModelLimits{MaxTurns: 2, MaxInputTokens: 32, MaxOutputTokens: 8, TimeoutSeconds: 5}})
	if err == nil || !strings.Contains(err.Error(), privateDiagnostic) {
		t.Fatalf("transient provider error was not returned to the caller: %v", err)
	}
	if session.Outcome != "provider_error" || strings.Contains(session.Reason, privateDiagnostic) {
		t.Fatalf("shareable provider session retained a private diagnostic: %+v", session)
	}
	data, writeErr := WriteSession(filepath.Join(t.TempDir(), "provider-session.json"), session)
	if writeErr != nil {
		t.Fatal(writeErr)
	}
	if bytes.Contains(data, []byte(privateDiagnostic)) {
		t.Fatalf("private provider diagnostic leaked into session: %s", data)
	}
}

func TestHostBrokerRejectsInvalidLimitsBeforeCallingProvider(t *testing.T) {
	provider := &scriptedProvider{decisions: []Decision{{ResponseID: "must-not-run", Action: modelaction.Action{Name: "finish"}, Usage: Usage{}}}}
	actions := &recordingActions{}
	input := SessionInput{CellID: "cell", Trial: 1, Seed: 9, Provider: "openai", Model: "gpt", CredentialSource: "environment", Limits: model.ModelLimits{MaxTurns: 0, MaxInputTokens: 32, MaxOutputTokens: 8, TimeoutSeconds: 5}}
	if _, err := Run(context.Background(), provider, actions, input); err == nil || provider.index != 0 || len(actions.actions) != 0 {
		t.Fatalf("invalid broker limits reached provider or worker: err=%v provider_calls=%d actions=%+v", err, provider.index, actions.actions)
	}
}

func TestHostBrokerRejectsInvalidProvenanceBeforeCallingProvider(t *testing.T) {
	provider := &scriptedProvider{decisions: []Decision{{ResponseID: "must-not-run", Action: modelaction.Action{Name: "finish"}, Usage: Usage{}}}}
	actions := &recordingActions{}
	input := SessionInput{CellID: "cell", Trial: 1, Seed: 9, Provider: "invented", Model: "gpt", CredentialSource: "literal", Limits: model.ModelLimits{MaxTurns: 2, MaxInputTokens: 32, MaxOutputTokens: 8, TimeoutSeconds: 5}}
	if _, err := Run(context.Background(), provider, actions, input); err == nil || provider.index != 0 || len(actions.actions) != 0 {
		t.Fatalf("invalid broker provenance reached provider or worker: err=%v provider_calls=%d actions=%+v", err, provider.index, actions.actions)
	}
}

func TestHostBrokerRecordsLMStudioProvenanceWithoutCredential(t *testing.T) {
	provider := &scriptedProvider{decisions: []Decision{{ResponseID: "local-response", Action: modelaction.Action{Name: "finish"}, Usage: Usage{InputTokens: 2, OutputTokens: 1, TotalTokens: 3}}}}
	actions := &recordingActions{}
	input := SessionInput{CellID: "cell-local-provider", Trial: 1, Seed: 11, Provider: "lmstudio", Model: "publisher/local-model", Endpoint: model.DefaultLMStudioEndpoint, CredentialSource: "none", Limits: model.ModelLimits{MaxTurns: 2, MaxInputTokens: 32, MaxOutputTokens: 8, TimeoutSeconds: 5}}
	session, err := Run(context.Background(), provider, actions, input)
	if err != nil {
		t.Fatal(err)
	}
	if session.ProviderAdapter != model.LMStudioResponsesAdapter || session.Endpoint != model.DefaultLMStudioEndpoint || session.CredentialSource != "none" || session.Outcome != "completed" {
		t.Fatalf("unexpected LM Studio session provenance: %+v", session)
	}
	input.Endpoint = "http://0.0.0.0:1234/v1/responses"
	if _, err := Run(context.Background(), provider, actions, input); err == nil {
		t.Fatal("unsafe LM Studio session endpoint accepted")
	}
}
