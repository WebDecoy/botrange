package modelprovider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"
)

const (
	maxAnalysisInput = 8 << 10
	maxAnalysisText  = 6000
)

const analysisInstructions = "You review a finished BotRange visit for the owner of the site that was visited. " +
	"The visit was a defensive test of the site's bot protections, run by the owner. " +
	"Write a short analysis in plain text, at most 120 words, with no headings or markdown: " +
	"what the site allowed, what it blocked or challenged, and which defenses were visible. " +
	"Report only what happened in the requests listed. Do not say whether the site can tell bots from people, " +
	"do not predict how it would treat other traffic, and do not call a site unprotected because these requests were allowed. " +
	"If everything was allowed, say so in one or two sentences and stop, unless a next test must be recommended. " +
	"When the summary lists tests that can run next, recommend one of those and no other, and end as it asks. " +
	"Use only the facts in the summary. Do not invent addresses, page content or products."

// Analyze asks the same model, through the same restricted client, to write
// up a finished visit. The request carries no tools and none of the action
// history: the model reads only the bounded summary it is given.
func (o *OpenAI) Analyze(ctx context.Context, summary string, maxOutputTokens int) (string, Usage, error) {
	if strings.TrimSpace(summary) == "" || len(summary) > maxAnalysisInput || maxOutputTokens < 1 {
		return "", Usage{}, errors.New("analysis needs a bounded summary and an output allowance")
	}
	encoded, err := json.Marshal(map[string]any{
		"model":             o.model,
		"instructions":      analysisInstructions,
		"input":             []map[string]any{{"role": "user", "content": []map[string]string{{"type": "input_text", "text": summary}}}},
		"max_output_tokens": maxOutputTokens,
		"store":             false,
	})
	if err != nil {
		return "", Usage{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, o.endpoint, bytes.NewReader(encoded))
	if err != nil {
		return "", Usage{}, err
	}
	if len(o.credential) != 0 {
		request.Header.Set("Authorization", "Bearer "+string(o.credential))
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "botrange-host-inference-broker/1")
	response, err := o.client.Do(request)
	if err != nil {
		return "", Usage{}, fmt.Errorf("%s analysis request failed", o.provider)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return "", Usage{}, fmt.Errorf("%s analysis request returned HTTP %d", o.provider, response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxProviderResponseBytes+1))
	if err != nil || len(data) > maxProviderResponseBytes {
		return "", Usage{}, errors.New("read analysis result")
	}
	var value openAIResponse
	if err := json.Unmarshal(data, &value); err != nil {
		return "", Usage{}, errors.New("decode analysis result")
	}
	usage := Usage{InputTokens: value.Usage.InputTokens, OutputTokens: value.Usage.OutputTokens, TotalTokens: value.Usage.TotalTokens}
	var text strings.Builder
	for _, raw := range value.Output {
		var item struct {
			Type    string `json:"type"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		}
		// Reasoning items and anything else that is not the written answer are skipped.
		if json.Unmarshal(raw, &item) != nil || item.Type != "message" {
			continue
		}
		for _, part := range item.Content {
			if part.Type == "output_text" {
				text.WriteString(part.Text)
			}
		}
	}
	analysis := strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || (r >= 0x20 && r != 0x7f) {
			return r
		}
		return -1
	}, text.String()))
	if analysis == "" || !utf8.ValidString(analysis) {
		return "", usage, errors.New("the model returned no analysis")
	}
	if len(analysis) > maxAnalysisText {
		analysis = strings.ToValidUTF8(analysis[:maxAnalysisText], "") + "…"
	}
	return analysis, usage, nil
}
