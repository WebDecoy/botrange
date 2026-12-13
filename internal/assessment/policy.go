package assessment

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"
)

const CIPolicySchema = "assessment-ci-policy.v1"

type CIPolicy struct {
	Schema            string            `json:"schema"`
	ID                string            `json:"id"`
	RequiredWorkflows []string          `json:"required_workflows"`
	Exceptions        []PolicyException `json:"exceptions"`
	SHA256            string            `json:"-"`
}

type PolicyException struct {
	WorkflowID    string    `json:"workflow_id"`
	AllowedState  string    `json:"allowed_state"`
	Owner         string    `json:"owner"`
	Justification string    `json:"justification"`
	ExpiresAt     time.Time `json:"expires_at"`
}

type PolicyEvaluation struct {
	Schema    string                 `json:"schema"`
	PolicyID  string                 `json:"policy_id"`
	SHA256    string                 `json:"sha256"`
	Blocked   bool                   `json:"blocked"`
	Workflows []PolicyWorkflowResult `json:"workflows"`
}

type PolicyWorkflowResult struct {
	WorkflowID             string `json:"workflow_id"`
	State                  string `json:"state"`
	Exception              bool   `json:"exception"`
	ExceptionOwner         string `json:"exception_owner,omitempty"`
	ExceptionJustification string `json:"exception_justification,omitempty"`
	ExceptionExpiresAt     string `json:"exception_expires_at,omitempty"`
	Reason                 string `json:"reason"`
}

func LoadCIPolicy(path string) (CIPolicy, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return CIPolicy{}, errors.New("CI policy must be a regular JSON file up to 1 MiB")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return CIPolicy{}, err
	}
	var policy CIPolicy
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&policy) != nil || decoder.Decode(new(any)) != io.EOF || policy.Schema != CIPolicySchema || !idPattern.MatchString(policy.ID) || len(policy.RequiredWorkflows) == 0 {
		return CIPolicy{}, errors.New("invalid assessment-ci-policy.v1 document")
	}
	required := map[string]bool{}
	for _, id := range policy.RequiredWorkflows {
		if !idPattern.MatchString(id) || required[id] {
			return CIPolicy{}, fmt.Errorf("invalid or duplicate required workflow %q", id)
		}
		required[id] = true
	}
	exceptions := map[string]bool{}
	for _, exception := range policy.Exceptions {
		key := exception.WorkflowID + "\x00" + exception.AllowedState
		owner := sanitizeText(exception.Owner, 128)
		justification := sanitizeText(exception.Justification, 512)
		if !required[exception.WorkflowID] || exceptions[key] || !contains([]string{"missing", "untested", "inconclusive"}, exception.AllowedState) || owner == "" || exception.Owner != owner || justification == "" || exception.Justification != justification || exception.ExpiresAt.IsZero() {
			return CIPolicy{}, fmt.Errorf("invalid exception for workflow %q", exception.WorkflowID)
		}
		exceptions[key] = true
	}
	sort.Strings(policy.RequiredWorkflows)
	digest := sha256.Sum256(data)
	policy.SHA256 = hex.EncodeToString(digest[:])
	return policy, nil
}

func EvaluateCIPolicy(report Report, policy CIPolicy, now time.Time) PolicyEvaluation {
	result := PolicyEvaluation{Schema: "assessment-ci-policy-evaluation.v1", PolicyID: policy.ID, SHA256: policy.SHA256, Workflows: []PolicyWorkflowResult{}}
	workflows := map[string]string{}
	for _, workflow := range report.Workflows {
		workflows[workflow.ID] = workflow.State
	}
	for _, id := range policy.RequiredWorkflows {
		state, exists := workflows[id]
		if !exists {
			state = "missing"
		}
		entry := PolicyWorkflowResult{WorkflowID: id, State: state, Reason: "Required workflow has conclusive current evidence."}
		if state != "assessed" {
			entry.Reason = "Required workflow lacks conclusive current evidence."
			for _, exception := range policy.Exceptions {
				if exception.WorkflowID == id && exception.AllowedState == state && now.Before(exception.ExpiresAt) {
					entry.Exception = true
					entry.ExceptionOwner = exception.Owner
					entry.ExceptionJustification = exception.Justification
					entry.ExceptionExpiresAt = exception.ExpiresAt.UTC().Format(time.RFC3339)
					entry.Reason = "A scoped, unexpired exception permits this exact state."
					break
				}
			}
			if !entry.Exception {
				result.Blocked = true
			}
		}
		result.Workflows = append(result.Workflows, entry)
	}
	return result
}
