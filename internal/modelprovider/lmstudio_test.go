package modelprovider

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLMStudioResponsesUsesLoopbackWithoutCredential(t *testing.T) {
	var body []byte
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/v1/responses" || request.Header.Get("Authorization") != "" {
			t.Fatalf("unexpected LM Studio request path=%q authorization=%q", request.URL.Path, request.Header.Get("Authorization"))
		}
		body, _ = io.ReadAll(request.Body)
		response.Header().Set("Content-Type", "application/json")
		_, _ = response.Write([]byte(`{"id":"local-response","status":"completed","output":[{"type":"function_call","call_id":"local-call","name":"finish","arguments":"{}"}],"usage":{"input_tokens":4,"output_tokens":2,"total_tokens":6}}`))
	}))
	defer server.Close()

	provider, err := NewLMStudio("publisher/model-fixture", nil, 19, server.URL+"/v1/responses")
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	decision, err := provider.Next(context.Background(), nil, 16)
	if err != nil || decision.Action.Name != "finish" || decision.Usage.TotalTokens != 6 {
		t.Fatalf("decision=%+v err=%v", decision, err)
	}
	if bytes.Contains(body, []byte("fixture-local-token")) || bytes.Contains(body, []byte("Authorization")) || !bytes.Contains(body, []byte(`"store":false`)) {
		t.Fatalf("unsafe LM Studio request body: %s", body)
	}
}

func TestLMStudioResponsesOptionalCredentialStaysInHeader(t *testing.T) {
	credential := []byte("fixture-local-token")
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+string(credential) {
			t.Fatalf("optional local credential missing from header")
		}
		var body json.RawMessage
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(body, credential) {
			t.Fatalf("credential leaked into body: %s", body)
		}
		_, _ = response.Write([]byte(`{"id":"local","status":"completed","output":[{"type":"function_call","call_id":"call","name":"finish","arguments":"{}"}],"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}`))
	}))
	defer server.Close()
	provider, err := NewLMStudio("local-fixture", credential, 7, server.URL+"/v1/responses")
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	if _, err := provider.Next(context.Background(), nil, 4); err != nil {
		t.Fatal(err)
	}
}

func TestLMStudioEndpointFailsClosedOutsideExactIPv4Loopback(t *testing.T) {
	for _, endpoint := range []string{
		"http://localhost:1234/v1/responses",
		"http://127.0.0.2:1234/v1/responses",
		"http://0.0.0.0:1234/v1/responses",
		"http://192.168.1.2:1234/v1/responses",
		"https://127.0.0.1:1234/v1/responses",
		"http://user@127.0.0.1:1234/v1/responses",
		"http://127.0.0.1:1234/v1/responses?secret=x",
		"http://127.0.0.1:1234/v1/chat/completions",
		"http://127.0.0.1/v1/responses",
	} {
		if _, err := NewLMStudio("local", nil, 1, endpoint); err == nil {
			t.Errorf("unsafe endpoint accepted: %s", endpoint)
		}
	}
}

func TestLMStudioRedirectCannotExpandAuthority(t *testing.T) {
	destination := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("redirect destination was reached")
	}))
	defer destination.Close()
	source := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Location", destination.URL)
		response.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer source.Close()
	provider, err := NewLMStudio("local", nil, 3, source.URL+"/v1/responses")
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	if _, err := provider.Next(context.Background(), nil, 4); err == nil || !strings.Contains(err.Error(), "failed") {
		t.Fatalf("redirect was not rejected: %v", err)
	}
}

func TestLMStudioCoalescesOnlyTerminalCalls(t *testing.T) {
	for _, tc := range []struct {
		name, first, second string
		wantError           bool
	}{
		{"finish", "finish", "finish", false},
		{"actions", "catalog", "catalog", true},
		{"mixed", "catalog", "finish", true},
		{"different terminal tools", "stop", "finish", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				output := []map[string]string{{"type": "function_call", "call_id": "a", "name": tc.first, "arguments": "{}"}, {"type": "function_call", "call_id": "b", "name": tc.second, "arguments": "{}"}}
				_ = json.NewEncoder(w).Encode(map[string]any{"id": "local", "status": "completed", "output": output, "usage": map[string]int{"input_tokens": 4, "output_tokens": 2, "total_tokens": 6}})
			}))
			defer server.Close()
			provider, err := NewLMStudio("local", nil, 1, server.URL+"/v1/responses")
			if err != nil {
				t.Fatal(err)
			}
			defer provider.Close()
			decision, err := provider.Next(context.Background(), nil, 16)
			if (err != nil) != tc.wantError {
				t.Fatalf("decision=%+v err=%v", decision, err)
			}
			if !tc.wantError && (decision.Action.Name != "finish" || decision.Usage.TotalTokens != 6) {
				t.Fatalf("decision=%+v", decision)
			}
		})
	}
}

func TestTerminalStopCoalescingValidatesEveryCall(t *testing.T) {
	for _, tc := range []struct {
		name      string
		args      string
		wantError bool
	}{
		{name: "ordinary", args: `{"reason":"done"}`},
		{name: "exact boundary", args: `{"reason":"` + strings.Repeat("x", maxInvestigationToolTextLength) + `"}`},
		{name: "above boundary", args: `{"reason":"` + strings.Repeat("x", maxInvestigationToolTextLength+1) + `"}`, wantError: true},
		{name: "missing reason", args: `{}`, wantError: true},
		{name: "extra property", args: `{"reason":"done","extra":"bad"}`, wantError: true},
		{name: "empty reason", args: `{"reason":""}`, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := openAIResponse{ID: "local", Status: "completed"}
			for i, arg := range []string{`{"reason":"finished"}`, tc.args} {
				raw, _ := json.Marshal(map[string]string{"type": "function_call", "call_id": string(rune('a' + i)), "name": "stop", "arguments": arg})
				response.Output = append(response.Output, raw)
			}
			response.coalesceTerminalCalls(investigationTools(providerInvestigationProfile()))
			decision, _, err := response.decision()
			if err == nil && (!safePublicText(decision.Action.Params["reason"], 512) || strings.Contains(decision.Action.Params["reason"], strings.Repeat("x", 32))) {
				t.Fatal("terminal explanation was not replaced with a bounded reason")
			}
			if (err != nil) != tc.wantError {
				t.Fatalf("args=%s err=%v", tc.args, err)
			}
		})
	}
}

func TestStoreProductChoiceRejectsInvalidBatch(t *testing.T) {
	const first = `{"type":"function_call","name":"open_product","call_id":"a","arguments":"{\"id\":\"1\"}"}`
	for _, second := range []string{
		`{"type":"function_call","name":"finish","call_id":"b","arguments":"{}"}`,
		`{"type":"function_call","name":"open_product","call_id":"b","arguments":"{\"id\":\"5\"}"}`,
		`{"type":"function_call","name":"open_product","call_id":"a","arguments":"{\"id\":\"2\"}"}`,
		`{"type":"function_call","name":"open_product","call_id":"b","arguments":"{\"id\":\"2\",\"extra\":\"value\"}"}`,
	} {
		value := openAIResponse{ID: "local", Status: "completed", Output: []json.RawMessage{json.RawMessage(first), json.RawMessage(second)}}
		value.selectOneStoreProduct()
		if _, _, err := value.decision(); err != ErrMultipleToolCalls {
			t.Errorf("accepted invalid batch: %v", err)
		}
	}
}
