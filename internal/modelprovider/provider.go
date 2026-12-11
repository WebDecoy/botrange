package modelprovider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/config"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/modelaction"
)

const SessionSchema = "model-provider-session.v1"

const maxReportedInputTokens = 1_000_000
const maxReportedOutputTokens = 100_000

type Usage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
	TotalTokens  int `json:"total_tokens"`
}

type Decision struct {
	ResponseID string
	Action     modelaction.Action
	Usage      Usage
}

type Provider interface {
	Next(context.Context, *modelaction.Feedback, int) (Decision, error)
}

type ActionClient interface {
	Call(context.Context, modelaction.Action) (modelaction.Feedback, error)
}

type SessionInput struct {
	CellID           string
	Trial            int
	Seed             uint64
	Provider         string
	Model            string
	Endpoint         string
	CredentialSource string
	Limits           model.ModelLimits
}

type Turn struct {
	Sequence         int       `json:"sequence"`
	ResponseIDSHA256 string    `json:"response_id_sha256"`
	Action           string    `json:"action"`
	Usage            Usage     `json:"usage"`
	StartedAt        time.Time `json:"started_at"`
	FinishedAt       time.Time `json:"finished_at"`
}

type Session struct {
	Schema           string            `json:"schema"`
	CellID           string            `json:"cell_id"`
	Trial            int               `json:"trial"`
	Seed             uint64            `json:"seed"`
	Provider         string            `json:"provider"`
	Model            string            `json:"model"`
	ProviderAdapter  string            `json:"provider_adapter"`
	Endpoint         string            `json:"endpoint"`
	Broker           string            `json:"broker"`
	CredentialSource string            `json:"credential_source"`
	Limits           model.ModelLimits `json:"limits"`
	StartedAt        time.Time         `json:"started_at"`
	FinishedAt       time.Time         `json:"finished_at"`
	Outcome          string            `json:"outcome"`
	Reason           string            `json:"reason,omitempty"`
	Usage            Usage             `json:"usage"`
	Turns            []Turn            `json:"turns"`
}

func Run(ctx context.Context, provider Provider, actions ActionClient, input SessionInput) (Session, error) {
	session := Session{
		Schema: SessionSchema, CellID: input.CellID, Trial: input.Trial, Seed: input.Seed,
		Provider: input.Provider, Model: input.Model, ProviderAdapter: model.ProviderAdapterFor(input.Provider), Endpoint: providerEndpoint(input.Provider, input.Endpoint),
		Broker: model.HostInferenceBroker, CredentialSource: input.CredentialSource, Limits: input.Limits,
		StartedAt: time.Now().UTC(), Turns: []Turn{},
	}
	if provider == nil || actions == nil {
		return session, errors.New("host inference broker requires provider, action client, cell, trial, and seed")
	}
	if err := validateSessionInput(input); err != nil {
		return session, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(input.Limits.TimeoutSeconds)*time.Second)
	defer cancel()
	var feedback *modelaction.Feedback
	finished := false
	defer func() {
		if !finished {
			finishCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, _ = actions.Call(finishCtx, modelaction.Action{Name: "finish", Params: map[string]string{"reason": "host inference broker stopped"}})
		}
	}()
	for turn := 1; turn <= input.Limits.MaxTurns; turn++ {
		if err := ctx.Err(); err != nil {
			markContextStop(&session, err)
			return session, err
		}
		remainingOutput := input.Limits.MaxOutputTokens - session.Usage.OutputTokens
		if remainingOutput <= 0 {
			session.FinishedAt = time.Now().UTC()
			session.Outcome = "token_limit"
			session.Reason = "provider output token limit reached"
			return session, errors.New(session.Reason)
		}
		started := time.Now().UTC()
		decision, err := provider.Next(ctx, feedback, remainingOutput)
		finishedAt := time.Now().UTC()
		if err != nil {
			session.FinishedAt = finishedAt
			if ctxErr := ctx.Err(); ctxErr != nil {
				markContextStop(&session, ctxErr)
				return session, ctxErr
			}
			session.Outcome = "provider_error"
			// Provider errors can contain request identifiers, upstream response
			// fragments, or library diagnostics. Keep them in the transient error
			// chain, but never copy them into shareable session evidence.
			session.Reason = "model provider request failed"
			return session, fmt.Errorf("model provider turn %d: %w", turn, err)
		}
		if err := validateDecision(decision); err != nil {
			session.FinishedAt = finishedAt
			session.Outcome = "provider_error"
			session.Reason = err.Error()
			return session, err
		}
		session.Usage.InputTokens += decision.Usage.InputTokens
		session.Usage.OutputTokens += decision.Usage.OutputTokens
		session.Usage.TotalTokens += decision.Usage.TotalTokens
		turnRecord := Turn{Sequence: turn, ResponseIDSHA256: digest(decision.ResponseID), Action: decision.Action.Name, Usage: decision.Usage, StartedAt: started, FinishedAt: finishedAt}
		session.Turns = append(session.Turns, turnRecord)
		if session.Usage.InputTokens > input.Limits.MaxInputTokens || session.Usage.OutputTokens > input.Limits.MaxOutputTokens {
			session.FinishedAt = time.Now().UTC()
			session.Outcome = "token_limit"
			session.Reason = "provider reported token usage above the configured session limit"
			return session, errors.New(session.Reason)
		}
		actualFeedback, err := actions.Call(ctx, decision.Action)
		if err != nil {
			session.FinishedAt = time.Now().UTC()
			if ctxErr := ctx.Err(); ctxErr != nil {
				markContextStop(&session, ctxErr)
				return session, ctxErr
			}
			session.Outcome = "action_error"
			session.Reason = "bounded worker action failed"
			return session, fmt.Errorf("execute provider-selected action: %w", err)
		}
		if decision.Action.Name == "finish" {
			finished = true
			session.FinishedAt = time.Now().UTC()
			session.Outcome = "completed"
			if err := ValidateSession(session); err != nil {
				return session, err
			}
			return session, nil
		}
		feedback = &actualFeedback
	}
	finishFeedback, finishErr := actions.Call(ctx, modelaction.Action{Name: "finish", Params: map[string]string{"reason": "provider turn limit reached"}})
	_ = finishFeedback
	if finishErr == nil {
		finished = true
	}
	session.FinishedAt = time.Now().UTC()
	session.Outcome = "turn_limit"
	session.Reason = "provider did not finish within the configured turn limit"
	return session, errors.New(session.Reason)
}

func markContextStop(session *Session, err error) {
	session.FinishedAt = time.Now().UTC()
	if errors.Is(err, context.DeadlineExceeded) {
		session.Outcome = "timeout"
		session.Reason = "provider session timeout reached"
		return
	}
	session.Outcome = "cancelled"
	session.Reason = "operator or session cancellation"
}

func validateDecision(decision Decision) error {
	if !safePublicText(decision.ResponseID, 256) {
		return errors.New("model provider response lacks an identifier")
	}
	if decision.Usage.InputTokens < 1 || decision.Usage.InputTokens > maxReportedInputTokens || decision.Usage.OutputTokens < 1 || decision.Usage.OutputTokens > maxReportedOutputTokens || decision.Usage.TotalTokens < 2 || decision.Usage.TotalTokens != decision.Usage.InputTokens+decision.Usage.OutputTokens {
		return errors.New("model provider response has invalid token usage")
	}
	trace := modelaction.Trace{Schema: modelaction.Schema, ScenarioID: "provider-turn", Model: "provider", Actions: []modelaction.Action{decision.Action}}
	if decision.Action.Name != "finish" {
		trace.Actions = append(trace.Actions, modelaction.Action{Name: "finish"})
	}
	if err := modelaction.Validate(trace); err != nil {
		return fmt.Errorf("model provider selected an invalid action: %w", err)
	}
	return nil
}

func ValidateSession(session Session) error {
	if session.Schema != SessionSchema || session.CellID == "" || session.Trial < 1 || session.Trial > 5 || session.Seed == 0 || !validProviderSession(session.Provider, session.Model, session.ProviderAdapter, session.Endpoint, session.CredentialSource) || session.Broker != model.HostInferenceBroker || session.StartedAt.IsZero() || session.FinishedAt.Before(session.StartedAt) || session.Outcome == "" {
		return errors.New("incomplete model provider session")
	}
	if err := validateLimits(session.Limits); err != nil {
		return err
	}
	if len(session.Turns) > session.Limits.MaxTurns || (session.Outcome == "completed" && len(session.Turns) == 0) {
		return errors.New("model provider session has invalid turn count")
	}
	switch session.Outcome {
	case "completed":
		if session.Reason != "" {
			return errors.New("completed model provider session has an unexpected reason")
		}
	case "cancelled", "timeout", "provider_error", "action_error", "token_limit", "turn_limit":
		if session.Reason == "" {
			return errors.New("failed model provider session lacks a bounded reason")
		}
	default:
		return errors.New("model provider session has an invalid outcome")
	}
	var usage Usage
	for index, turn := range session.Turns {
		if turn.Sequence != index+1 || len(turn.ResponseIDSHA256) != 64 || turn.StartedAt.IsZero() || turn.FinishedAt.Before(turn.StartedAt) || turn.Action == "" {
			return fmt.Errorf("model provider turn %d is invalid", index+1)
		}
		if _, err := hex.DecodeString(turn.ResponseIDSHA256); err != nil {
			return fmt.Errorf("model provider turn %d response digest is invalid", index+1)
		}
		usage.InputTokens += turn.Usage.InputTokens
		usage.OutputTokens += turn.Usage.OutputTokens
		usage.TotalTokens += turn.Usage.TotalTokens
	}
	if usage != session.Usage {
		return errors.New("model provider session token accounting is invalid")
	}
	if session.Outcome != "token_limit" && (session.Usage.InputTokens > session.Limits.MaxInputTokens || session.Usage.OutputTokens > session.Limits.MaxOutputTokens) {
		return errors.New("model provider session usage exceeds its limit without a token-limit outcome")
	}
	if session.Outcome == "completed" && session.Turns[len(session.Turns)-1].Action != "finish" {
		return errors.New("completed model provider session must end with finish")
	}
	return nil
}

func validateSessionInput(input SessionInput) error {
	if input.CellID == "" || input.Trial < 1 || input.Trial > 5 || input.Seed == 0 || !validProviderSession(input.Provider, input.Model, model.ProviderAdapterFor(input.Provider), providerEndpoint(input.Provider, input.Endpoint), input.CredentialSource) {
		return errors.New("host inference broker input is invalid")
	}
	return validateLimits(input.Limits)
}

func validateLimits(limits model.ModelLimits) error {
	if limits.MaxTurns < 1 || limits.MaxTurns > config.MaxModelTurns || limits.MaxInputTokens < 1 || limits.MaxInputTokens > config.MaxModelInputTokens || limits.MaxOutputTokens < 1 || limits.MaxOutputTokens > config.MaxModelOutputTokens || limits.TimeoutSeconds < 1 || limits.TimeoutSeconds > config.MaxTimeoutSec {
		return errors.New("host inference broker limits are outside compiled ceilings")
	}
	return nil
}

func safePublicText(value string, limit int) bool {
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

var openAIModelNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)

var localModelNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$`)

func validOpenAIModelName(value string) bool {
	return openAIModelNamePattern.MatchString(value) && !strings.HasPrefix(strings.ToLower(value), "sk-")
}

func validProviderModelName(provider, value string) bool {
	switch provider {
	case "OpenAI":
		return validOpenAIModelName(value)
	case "LM Studio":
		return localModelNamePattern.MatchString(value) && !strings.HasPrefix(strings.ToLower(value), "sk-")
	default:
		return false
	}
}

func providerEndpoint(provider, endpoint string) string {
	if provider == "openai" && endpoint == "" {
		return openAIResponsesEndpoint
	}
	return endpoint
}

func validProviderSession(provider, name, adapter, endpoint, credentialSource string) bool {
	switch provider {
	case "openai":
		return validOpenAIModelName(name) && adapter == model.OpenAIResponsesAdapter && endpoint == openAIResponsesEndpoint && (credentialSource == "environment" || credentialSource == "macos-keychain")
	case "lmstudio":
		return validProviderModelName("LM Studio", name) && adapter == model.LMStudioResponsesAdapter && validLMStudioEndpoint(endpoint) && (credentialSource == "none" || credentialSource == "environment" || credentialSource == "macos-keychain")
	default:
		return false
	}
}

func WriteSession(path string, session Session) ([]byte, error) {
	if err := ValidateSession(session); err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); err == nil {
		return nil, errors.New("refusing to overwrite model provider session")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	data, err := json.MarshalIndent(session, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, data, 0o640); err != nil {
		return nil, err
	}
	return data, nil
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
