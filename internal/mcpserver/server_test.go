package mcpserver

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/webdecoy/botrange/internal/modelaction"
)

func TestFixedToolsProduceValidatedTraceWithoutNetwork(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "trace.json")
	store, err := NewStore(path, "oat-011-catalog-scraping", "fixture-model")
	if err != nil {
		t.Fatal(err)
	}
	server := New(store, "test")
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	serverSession, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer serverSession.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "test"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	for _, call := range []struct {
		name string
		args map[string]any
	}{{"catalog", nil}, {"search", map[string]any{"query": "fixture"}}, {"open_product", map[string]any{"id": "2"}}, {"finish", map[string]any{"reason": "complete"}}} {
		if _, err := session.CallTool(ctx, &mcp.CallToolParams{Name: call.name, Arguments: call.args}); err != nil {
			t.Fatalf("%s: %v", call.name, err)
		}
	}
	trace, _, err := modelaction.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(trace.Actions) != 4 || trace.Actions[1].Params["query"] != "fixture" {
		t.Fatalf("unexpected trace: %+v", trace)
	}
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "catalog"})
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError {
		t.Fatal("action after finish was accepted")
	}
}
