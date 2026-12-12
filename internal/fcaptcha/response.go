// Package fcaptcha preserves enforcement decisions without persisting bearer tokens.
package fcaptcha

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
)

const Schema = "fcaptcha-decision.v1"
const MaxResponseBytes = 65536

type Decision struct {
	Schema      string   `json:"schema"`
	Success     bool     `json:"success"`
	TokenIssued bool     `json:"token_issued"`
	Score       *float64 `json:"score,omitempty"`
}

// Normalize ignores experimental/observe-only signals. A score alone is never
// an enforcement verdict. Contradictory success/token states fail closed.
func Normalize(raw []byte) ([]byte, error) {
	if len(raw) > MaxResponseBytes {
		return nil, errors.New("FCaptcha response exceeds capture limit")
	}
	check := json.NewDecoder(bytes.NewReader(raw))
	opening, err := check.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, errors.New("FCaptcha response must be a JSON object")
	}
	seen := map[string]bool{}
	for check.More() {
		key, err := check.Token()
		if err != nil {
			return nil, errors.New("invalid FCaptcha response")
		}
		name, ok := key.(string)
		if !ok || seen[name] {
			return nil, errors.New("duplicate FCaptcha response field")
		}
		seen[name] = true
		var value json.RawMessage
		if check.Decode(&value) != nil {
			return nil, errors.New("invalid FCaptcha response field")
		}
	}
	var wire struct {
		Success *bool    `json:"success"`
		Token   *string  `json:"token"`
		Score   *float64 `json:"score"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if err := d.Decode(&wire); err != nil {
		return nil, err
	}
	if d.Decode(&struct{}{}) != io.EOF || wire.Success == nil {
		return nil, errors.New("FCaptcha response has no unambiguous success decision")
	}
	issued := wire.Token != nil && *wire.Token != ""
	if *wire.Success != issued {
		return nil, errors.New("FCaptcha success and token issuance disagree")
	}
	if wire.Score != nil && (math.IsNaN(*wire.Score) || math.IsInf(*wire.Score, 0) || *wire.Score < 0 || *wire.Score > 1) {
		return nil, errors.New("FCaptcha score outside [0,1]")
	}
	return json.Marshal(Decision{Schema: Schema, Success: *wire.Success, TokenIssued: issued, Score: wire.Score})
}
