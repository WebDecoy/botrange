package assessment

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWorkflowPolicyBlocksMissingDespiteAggregateCoverage(t *testing.T) {
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	policy := CIPolicy{Schema: CIPolicySchema, ID: "required", SHA256: string(make([]byte, 64)), RequiredWorkflows: []string{"checkout", "catalog"}}
	report := Report{Workflows: []WorkflowResult{{ID: "checkout", State: "assessed"}}}
	evaluation := EvaluateCIPolicy(report, policy, now)
	if !evaluation.Blocked || evaluation.Workflows[1].State != "missing" {
		t.Fatalf("missing workflow passed: %+v", evaluation)
	}

	policy.Exceptions = []PolicyException{{WorkflowID: "catalog", AllowedState: "missing", Owner: "fixture owner", Justification: "bounded migration", ExpiresAt: now.Add(time.Hour)}}
	evaluation = EvaluateCIPolicy(report, policy, now)
	if evaluation.Blocked || !evaluation.Workflows[1].Exception || evaluation.Workflows[1].ExceptionOwner != "fixture owner" || evaluation.Workflows[1].ExceptionExpiresAt == "" {
		t.Fatalf("active exact exception rejected: %+v", evaluation)
	}
	policy.Exceptions[0].ExpiresAt = now
	if evaluation := EvaluateCIPolicy(report, policy, now); !evaluation.Blocked {
		t.Fatal("expired exception passed")
	}
}

func TestLoadWorkflowPolicyFailsClosed(t *testing.T) {
	root := t.TempDir()
	valid := filepath.Join(root, "valid.json")
	data := `{"schema":"assessment-ci-policy.v1","id":"required","required_workflows":["checkout"],"exceptions":[]}`
	if err := os.WriteFile(valid, []byte(data), 0o640); err != nil {
		t.Fatal(err)
	}
	policy, err := LoadCIPolicy(valid)
	if err != nil || len(policy.SHA256) != 64 {
		t.Fatalf("valid policy: %+v %v", policy, err)
	}
	for name, bad := range map[string]string{
		"unknown":   `{"schema":"assessment-ci-policy.v1","id":"required","required_workflows":["checkout"],"exceptions":[],"extra":true}`,
		"duplicate": `{"schema":"assessment-ci-policy.v1","id":"required","required_workflows":["checkout","checkout"],"exceptions":[]}`,
		"empty":     `{"schema":"assessment-ci-policy.v1","id":"required","required_workflows":[],"exceptions":[]}`,
		"unowned":   `{"schema":"assessment-ci-policy.v1","id":"required","required_workflows":["checkout"],"exceptions":[{"workflow_id":"checkout","allowed_state":"missing","owner":"","justification":"x","expires_at":"2027-01-01T00:00:00Z"}]}`,
		"untrusted": `{"schema":"assessment-ci-policy.v1","id":"required","required_workflows":["checkout"],"exceptions":[{"workflow_id":"checkout","allowed_state":"missing","owner":"<script>owner</script>","justification":"x","expires_at":"2027-01-01T00:00:00Z"}]}`,
	} {
		path := filepath.Join(root, name+".json")
		if err := os.WriteFile(path, []byte(bad), 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadCIPolicy(path); err == nil {
			t.Fatalf("invalid policy %s accepted", name)
		}
	}
}
