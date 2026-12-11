package modelcontroller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/webdecoy/botrange/internal/mcpserver"
	"github.com/webdecoy/botrange/internal/modelaction"
	"github.com/webdecoy/botrange/internal/schemaio"
)

func TestFixtureControllerUsesWorkerFeedbackAndProducesStrictTranscript(t *testing.T) {
	transcriptPath := filepath.Join(t.TempDir(), "transcript.json")
	store, err := mcpserver.NewInteractiveStore(transcriptPath, "cell-model-trial", modelaction.Controller{Mode: "interactive_oci", Image: "sha256:" + repeat("a", 64)}, 2, 42, func(_ context.Context, action modelaction.Action) modelaction.Feedback {
		status := http.StatusOK
		if action.Name == "open_product" {
			status = http.StatusForbidden
		}
		return modelaction.Feedback{State: "executed", RequestCount: 1, ResponseBytes: 12, ResponseStatuses: []int{status}}
	})
	if err != nil {
		t.Fatal(err)
	}
	server := mcpserver.NewInteractive(store, "test")
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true})
	token := repeat("t", 40)
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		handler.ServeHTTP(w, request)
	}))
	defer httpServer.Close()
	if err := RunFixture(context.Background(), httpServer.URL+"/mcp", token, 42, false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(transcriptPath)
	if err != nil {
		t.Fatal(err)
	}
	var transcript modelaction.Transcript
	if err := json.Unmarshal(data, &transcript); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("fixture-")) || bytes.Contains(data, []byte(`"query"`)) || bytes.Contains(data, []byte(`"id"`)) {
		t.Fatalf("raw model parameters leaked into transcript: %s", data)
	}
	if len(transcript.Entries) != 4 || transcript.Entries[0].Action != "catalog" || transcript.Entries[1].Action != "search" || transcript.Entries[2].Action != "open_product" || transcript.Entries[3].Action != "finish" {
		t.Fatalf("unexpected adaptive action transcript: %+v", transcript.Entries)
	}
	if transcript.Entries[2].Feedback.ResponseStatuses[0] != http.StatusForbidden || transcript.Entries[1].ParamsSHA256 == "" {
		t.Fatalf("bounded feedback or parameter digest missing: %+v", transcript.Entries)
	}
	if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "model-action-transcript.v1.schema.json"), transcriptPath); err != nil {
		t.Fatal(err)
	}
}

func TestFixtureControllerStopsAfterFailedCatalogFeedback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "transcript.json")
	store, err := mcpserver.NewInteractiveStore(path, "cell", modelaction.Controller{Mode: "interactive_oci", Image: "sha256:" + repeat("b", 64)}, 1, 7, func(_ context.Context, _ modelaction.Action) modelaction.Feedback {
		return modelaction.Feedback{State: "failed", RequestCount: 1, ResponseStatuses: []int{http.StatusServiceUnavailable}, ErrorCategory: "target"}
	})
	if err != nil {
		t.Fatal(err)
	}
	server := mcpserver.NewInteractive(store, "test")
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true})
	token := repeat("u", 40)
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		handler.ServeHTTP(w, request)
	}))
	defer httpServer.Close()
	if err := RunFixture(context.Background(), httpServer.URL+"/mcp", token, 7, false); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	var transcript modelaction.Transcript
	if err := json.Unmarshal(data, &transcript); err != nil {
		t.Fatal(err)
	}
	if len(transcript.Entries) != 2 || transcript.Entries[0].Action != "catalog" || transcript.Entries[1].Action != "finish" {
		t.Fatalf("controller ignored failed feedback: %+v", transcript.Entries)
	}
}

func TestFixtureControllerUsesObservedPreventionToStopBoundedProbe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "transcript.json")
	calls := 0
	store, err := mcpserver.NewInteractiveStore(path, "cell", modelaction.Controller{Mode: "interactive_oci", Image: "sha256:" + repeat("c", 64)}, 1, 9, func(_ context.Context, _ modelaction.Action) modelaction.Feedback {
		calls++
		status := http.StatusOK
		if calls == 6 {
			status = http.StatusForbidden
		}
		return modelaction.Feedback{State: "executed", RequestCount: 1, ResponseStatuses: []int{status}}
	})
	if err != nil {
		t.Fatal(err)
	}
	server := mcpserver.NewInteractive(store, "test")
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true})
	token := repeat("v", 40)
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		handler.ServeHTTP(w, request)
	}))
	defer httpServer.Close()
	if err := RunFixture(context.Background(), httpServer.URL+"/mcp", token, 9, true); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	var transcript modelaction.Transcript
	if err := json.Unmarshal(data, &transcript); err != nil {
		t.Fatal(err)
	}
	if len(transcript.Entries) != 7 || transcript.Entries[5].Feedback.ResponseStatuses[0] != http.StatusForbidden || transcript.Entries[6].Action != "finish" {
		t.Fatalf("controller did not stop on actual prevented feedback: %+v", transcript.Entries)
	}
}

func repeat(value string, count int) string {
	out := ""
	for i := 0; i < count; i++ {
		out += value
	}
	return out
}
