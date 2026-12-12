package assessment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"
)

// LocalInterpreter can address only a loopback chat-completions service. A
// provider selects a review action. All wording and applicability are local.
type LocalInterpreter struct {
	model string
	port  int
}

func NewLocalInterpreter(model string, port int) (*LocalInterpreter, error) {
	if !regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$`).MatchString(model) || port < 1 || port > 65535 {
		return nil, errors.New("invalid local model ID or port")
	}
	return &LocalInterpreter{model, port}, nil
}
func (l *LocalInterpreter) Name() string { return sanitizeText("local/"+l.model, 64) }

const instruction = `Select one useful next review action from these categorical facts. Reply with a JSON object containing action and ref. Copy ref exactly from a row. For a failure_stage row use check_browser and the failure ref. Prefer the most specific applicable action.
trace_redirect: unresolved redirect, request destination classification and downstream state.
reconcile_records: conflicting detector and application evidence, compare independent records.
request_outcome: other unknown business outcome, request before/after application state.
check_browser: browser failure, separate tool diagnostics from the product assessment.
abstain: no useful action (use an empty ref).
Do not infer cause or a verdict. /no_think`

func (l *LocalInterpreter) Interpret(ctx context.Context, facts InterpretationFacts) (InterpretationResponse, error) {
	var result InterpretationResponse
	result.Schema = "assessment-interpretation.v1"
	result.Provider = l.Name()
	if len(facts.Observations)+len(facts.Failures) > 24 {
		return result, errors.New("local interpretation fact limit exceeded")
	}
	// Never serialize a report, original IDs, workflow text or a failure message.
	aliases := map[string]string{}
	refs := []string{""}
	rows := []map[string]string{}
	for i, o := range facts.Observations {
		if !validOutcome(o.BusinessOutcome) || !contains([]string{"response", "authentication_required", "redirect", "explicit_challenge", "throttled", "server_error", "no_response"}, o.Observed) || !contains([]string{"observed_action", "unavailable", "conflicting"}, o.DetectorEvidence) {
			return result, errors.New("invalid categorical observation")
		}
		key := fmt.Sprintf("o%d", i+1)
		refs = append(refs, key)
		aliases[key] = o.ID
		rows = append(rows, map[string]string{"ref": key, "access": o.Observed, "outcome": o.BusinessOutcome, "detector": o.DetectorEvidence})
	}
	for i, f := range facts.Failures {
		if !contains([]string{"browser_startup", "proxy_connection", "tunnel", "tls", "navigation", "scope", "timeout", "budget", "unknown"}, f.Stage) {
			return result, errors.New("invalid categorical failure")
		}
		key := fmt.Sprintf("f%d", i+1)
		refs = append(refs, key)
		aliases[key] = f.ID
		rows = append(rows, map[string]string{"ref": key, "failure_stage": f.Stage})
	}
	data, err := json.Marshal(rows)
	if err != nil {
		return result, err
	}
	schema := map[string]any{"type": "object", "properties": map[string]any{"action": map[string]any{"type": "string", "enum": []string{"trace_redirect", "reconcile_records", "request_outcome", "check_browser", "abstain"}}, "ref": map[string]any{"type": "string", "enum": refs}}, "required": []string{"action", "ref"}, "additionalProperties": false}
	payload := map[string]any{"model": l.model, "temperature": 0, "reasoning_effort": "none", "max_tokens": 192, "stream": false, "messages": []map[string]string{{"role": "system", "content": instruction}, {"role": "user", "content": string(data)}}, "response_format": map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": "review_action", "strict": true, "schema": schema}}}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return result, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/v1/chat/completions", l.port), bytes.NewReader(encoded))
	if err != nil {
		return result, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: time.Minute, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	result.Usage.ModelCalls = 1
	res, err := client.Do(req)
	if err != nil {
		return result, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return result, errors.New("local model request failed")
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 65537))
	if err != nil || len(raw) > 65536 {
		return result, errors.New("local response unavailable or too large")
	}
	var reply struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
			Finish string `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			Prompt     int `json:"prompt_tokens"`
			Completion int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		return result, err
	}
	if reply.Usage.Prompt < 0 || reply.Usage.Completion < 0 {
		return result, errors.New("invalid model usage")
	}
	result.Usage.ModelInputTokens = reply.Usage.Prompt
	result.Usage.ModelOutputTokens = reply.Usage.Completion
	if len(reply.Choices) != 1 || reply.Choices[0].Finish != "stop" {
		return result, errors.New("incomplete local model response")
	}
	var selection struct {
		Action string `json:"action"`
		Ref    string `json:"ref"`
	}
	if err := strictJSON([]byte(reply.Choices[0].Message.Content), &selection); err != nil {
		return result, err
	}
	if selection.Action == "abstain" && selection.Ref == "" {
		return result, nil
	}
	id, ok := aliases[selection.Ref]
	if !ok {
		return result, errors.New("invalid model reference")
	}
	result.Suggestions = []Suggestion{{ID: selection.Action, EvidenceRefs: []string{id}}}
	return result, nil
}

func groundedSuggestion(report *Report, s Suggestion) (Suggestion, bool) {
	if len(s.EvidenceRefs) != 1 {
		return Suggestion{}, false
	}
	id := s.EvidenceRefs[0]
	text := ""
	for _, o := range report.Observations {
		if o.ID != id {
			continue
		}
		switch s.ID {
		case "trace_redirect":
			if o.Observed == "redirect" && o.Redirect == "unknown" && o.BusinessOutcome == "unknown" {
				text = "Ask the application owner for the redirect destination class and the final operation state. Omit full URLs and query strings."
			}
		case "reconcile_records":
			if o.DetectorEvidence == "conflicting" {
				text = "Compare the detector decision with the application ledger for the same attempt and timestamp. Keep the discrepancy open until the records agree."
			}
		case "request_outcome":
			if o.BusinessOutcome == "unknown" && o.Execution == "completed" {
				text = "Request a redacted before-and-after application record for the same attempt to establish whether the operation changed state."
			}
		}
	}
	if s.ID == "check_browser" {
		for _, f := range report.ToolingFailures {
			if f.ID == id {
				text = "Have the tooling owner compare the last successful browser stage with a local lifecycle check before interpreting the application result."
			}
		}
	}
	if text == "" || (s.Text != "" && s.Text != text) {
		return Suggestion{}, false
	}
	s.Text = text
	s.HumanReview = true
	return s, true
}
