package modelaction

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

const Schema = "model-actions.v1"

type Action struct {
	Name   string            `json:"name"`
	Params map[string]string `json:"params,omitempty"`
}

type Trace struct {
	Schema     string   `json:"schema"`
	ScenarioID string   `json:"scenario_id"`
	Model      string   `json:"model"`
	Actions    []Action `json:"actions"`
}

func Read(path string) (Trace, []byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Trace{}, nil, err
	}
	var trace Trace
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&trace); err != nil {
		return Trace{}, nil, err
	}
	if err := Validate(trace); err != nil {
		return Trace{}, nil, err
	}
	return trace, data, nil
}

func Validate(trace Trace) error {
	if trace.Schema != Schema || strings.TrimSpace(trace.ScenarioID) == "" || strings.TrimSpace(trace.Model) == "" {
		return errors.New("model trace requires schema, scenario_id, and model")
	}
	if len(trace.Actions) == 0 || len(trace.Actions) > 20 {
		return errors.New("model trace must contain 1..20 actions")
	}
	finished := false
	for index, action := range trace.Actions {
		if finished {
			return errors.New("model trace contains an action after finish")
		}
		for key, value := range action.Params {
			if strings.TrimSpace(key) == "" || strings.ContainsAny(value, "\r\n") {
				return fmt.Errorf("action %d has invalid parameters", index)
			}
		}
		switch action.Name {
		case "catalog":
			if len(action.Params) != 0 {
				return errors.New("catalog accepts no parameters")
			}
		case "search":
			if len(action.Params) != 1 || len(action.Params["query"]) == 0 || len(action.Params["query"]) > 64 {
				return errors.New("search requires one query of 1..64 bytes")
			}
		case "open_product":
			id, err := strconv.Atoi(action.Params["id"])
			if len(action.Params) != 1 || err != nil || id < 1 || id > 4 {
				return errors.New("open_product requires id 1..4")
			}
		case "finish":
			if len(action.Params) > 1 || (len(action.Params) == 1 && action.Params["reason"] == "") || len(action.Params["reason"]) > 128 {
				return errors.New("finish accepts only an optional non-empty reason up to 128 bytes")
			}
			finished = true
		default:
			return fmt.Errorf("unsupported model action %q", action.Name)
		}
	}
	if !finished {
		return errors.New("model trace must end with finish")
	}
	return nil
}

func Hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
