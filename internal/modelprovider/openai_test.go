package modelprovider

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/modelaction"
)

func TestOpenAIResponsesAdapterUsesBoundedFunctionCallLoopWithoutPersistingCredential(t *testing.T) {
	credential := []byte("fixture-openai-credential-never-send-live")
	requests := make([][]byte, 0, 2)
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		calls++
		if request.Method != http.MethodPost || request.URL.Path != "/v1/responses" || request.Header.Get("Authorization") != "Bearer "+string(credential) {
			t.Fatalf("unexpected provider request: %s %s auth=%q", request.Method, request.URL.Path, request.Header.Get("Authorization"))
		}
		var raw json.RawMessage
		if err := json.NewDecoder(request.Body).Decode(&raw); err != nil {
			t.Fatal(err)
		}
		requests = append(requests, bytes.Clone(raw))
		w.Header().Set("Content-Type", "application/json")
		name := "catalog"
		arguments := `{}`
		if calls == 2 {
			name = "finish"
			arguments = `{}`
		}
		_, _ = w.Write([]byte(`{"id":"resp_` + string(rune('0'+calls)) + `","status":"completed","output":[{"type":"reasoning"},{"type":"function_call","call_id":"call_` + string(rune('0'+calls)) + `","name":"` + name + `","arguments":` + strconvQuote(arguments) + `}],"usage":{"input_tokens":10,"output_tokens":3,"total_tokens":13}}`))
	}))
	defer server.Close()
	provider, err := newOpenAI("gpt-fixture", credential, 42, server.URL+"/v1/responses", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	first, err := provider.Next(context.Background(), nil, 64)
	if err != nil || first.Action.Name != "catalog" || first.Usage.TotalTokens != 13 {
		t.Fatalf("first decision=%+v err=%v", first, err)
	}
	feedback := modelaction.Feedback{State: "executed", RequestCount: 1, ResponseBytes: 12, ResponseStatuses: []int{200}}
	second, err := provider.Next(context.Background(), &feedback, 61)
	if err != nil || second.Action.Name != "finish" || len(second.Action.Params) != 0 {
		t.Fatalf("second decision=%+v err=%v", second, err)
	}
	if calls != 2 || len(requests) != 2 {
		t.Fatalf("provider calls=%d requests=%d", calls, len(requests))
	}
	for _, body := range requests {
		if bytes.Contains(body, credential) || bytes.Contains(body, []byte("Authorization")) {
			t.Fatalf("credential leaked into request body: %s", body)
		}
		if !bytes.Contains(body, []byte(`"store":false`)) || !bytes.Contains(body, []byte(`"parallel_tool_calls":false`)) || !bytes.Contains(body, []byte(`"tool_choice":"required"`)) {
			t.Fatalf("provider safety controls missing: %s", body)
		}
	}
	if !bytes.Contains(requests[1], []byte(`"type":"function_call_output"`)) || !bytes.Contains(requests[1], []byte(`response_statuses\":[200]`)) {
		t.Fatalf("bounded feedback missing from second request: %s", requests[1])
	}
	if !bytes.Contains(requests[1], []byte(`"type":"reasoning"`)) {
		t.Fatalf("provider output history required for a stateless tool loop was not replayed: %s", requests[1])
	}
}

func TestOpenAIResponsesAdapterRejectsMultipleCalls(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"resp","status":"completed","output":[{"type":"function_call","call_id":"one","name":"catalog","arguments":"{}"},{"type":"function_call","call_id":"two","name":"finish","arguments":"{}"}],"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}`))
	}))
	defer server.Close()
	provider, err := newOpenAI("gpt-fixture", []byte("fixture-key"), 7, server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	if _, err := provider.Next(context.Background(), nil, 32); err == nil {
		t.Fatal("multiple provider function calls were accepted")
	}
}

func TestOpenAIResponsesAdapterRejectsOversizedBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte{'x'}, maxProviderResponseBytes+1))
	}))
	defer server.Close()
	provider, err := newOpenAI("gpt-fixture", []byte("fixture-key"), 7, server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	if _, err := provider.Next(context.Background(), nil, 32); err == nil || !strings.Contains(err.Error(), "body limit") {
		t.Fatalf("oversized provider response accepted: %v", err)
	}
}

func TestOpenAIResponsesAdapterDoesNotReturnErrorBodies(t *testing.T) {
	const privateBody = "private-upstream-diagnostic"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(privateBody))
	}))
	defer server.Close()
	provider, err := newOpenAI("gpt-fixture", []byte("fixture-key"), 7, server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	if _, err := provider.Next(context.Background(), nil, 32); err == nil || !strings.Contains(err.Error(), "HTTP 429") || strings.Contains(err.Error(), privateBody) {
		t.Fatalf("provider error body was exposed: %v", err)
	}
}

func TestOpenAIResponsesAdapterRejectsCredentialShapedModelName(t *testing.T) {
	if _, err := newOpenAI("sk-forbidden", []byte("fixture-key"), 7, "https://api.openai.test/v1/responses", http.DefaultClient); err == nil {
		t.Fatal("credential-shaped model identifier was accepted")
	}
}

func strconvQuote(value string) string {
	data, _ := json.Marshal(value)
	return string(data)
}
