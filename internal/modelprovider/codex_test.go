package modelprovider

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/investigation"
	"github.com/webdecoy/botrange/internal/model"
)

func codexFixtureEvents(kind string) []byte {
	value := map[string]string{"kind": "investigate", "action_id": "export", "account_alias": "primary", "variant_id": "cross", "hypothesis": "The subject may not bind to its account.", "expected": "The export is denied.", "explanation": "The observed summary advertised an export.", "reason": ""}
	message, _ := json.Marshal(value)
	item, _ := json.Marshal(map[string]any{"type": "item.completed", "item": map[string]string{"type": kind, "text": string(message)}})
	return append(item, []byte("\n"+`{"type":"turn.completed","usage":{"input_tokens":12,"output_tokens":6}}`)...)
}

func TestCodexDecisionRejectsToolsAndMissingUsage(t *testing.T) {
	d, u, err := parseCodexDecision(codexFixtureEvents("agent_message"))
	if err != nil || d.Proposal.ActionID != "export" || u.InputTokens != 12 {
		t.Fatalf("decision=%+v usage=%+v err=%v", d, u, err)
	}
	for _, kind := range []string{"command_execution", "mcp_tool_call", "web_search", "file_change", "collab_agent_tool_call"} {
		if _, _, err := parseCodexDecision(codexFixtureEvents(kind)); err == nil {
			t.Fatalf("accepted %s", kind)
		}
	}
	if _, _, err := parseCodexDecision([]byte(`{"type":"turn.completed"}`)); err == nil {
		t.Fatal("accepted missing usage")
	}
	if _, _, err := parseCodexDecision(append(codexFixtureEvents("agent_message"), []byte("\n"+`{"type":"turn.completed","usage":{"input_tokens":1,"output_tokens":1}}`)...)); err == nil {
		t.Fatal("accepted multiple turns")
	}
}

func TestCodexInvocationPinsReasoningAndDisablesExecutionSurfaces(t *testing.T) {
	args := codexArguments("gpt-daybreak-blue-latest", "medium", "/tmp/schema.json", "/tmp/instructions.txt")
	joined := strings.Join(args, " ")
	for _, required := range []string{"--no-daemon", "--ignore-user-config", "--ephemeral", "--sandbox read-only", "model_reasoning_effort=\"medium\"", "--disable shell_tool", "--disable apps", "--disable plugins", "--disable browser_use", "--disable computer_use", "--disable multi_agent", "--disable multi_agent_v2", "--cyber-access-program daybreak_blue", "--output-schema /tmp/schema.json"} {
		if !strings.Contains(joined, required) {
			t.Errorf("missing %s", required)
		}
	}
	if strings.Contains(joined, "--dangerously") || strings.Contains(joined, "--trust") {
		t.Fatal("unsafe execution override")
	}
}

func TestCodexTokenOverrunNeverReturnsAnExecutableProposal(t *testing.T) {
	a := &CodexInvestigationAgent{name: "gpt-daybreak-blue-latest", effort: "medium", seed: 1, profile: providerInvestigationProfile(), limits: model.ModelLimits{MaxTurns: 3, MaxInputTokens: 10, MaxOutputTokens: 20, TimeoutSeconds: 1}, run: func(context.Context, string, []string, []byte) ([]byte, error) {
		return codexFixtureEvents("agent_message"), nil
	}}
	d, err := a.Next(context.Background(), investigation.AgentContext{})
	if err == nil || d.Proposal.ActionID != "" {
		t.Fatalf("overrun proposal=%+v err=%v", d, err)
	}
}

func TestCodexDecisionRequiresBoundedFields(t *testing.T) {
	raw := strings.Replace(string(codexFixtureEvents("agent_message")), "The subject may not bind to its account.", strings.Repeat("a", 513), 1)
	if _, _, err := parseCodexDecision([]byte(raw)); err == nil {
		t.Fatal("unbounded hypothesis accepted")
	}
}
