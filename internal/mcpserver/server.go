package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/webdecoy/botrange/internal/modelaction"
)

type Store struct {
	mu       sync.Mutex
	path     string
	trace    modelaction.Trace
	finished bool
}

func NewStore(path, scenarioID, modelName string) (*Store, error) {
	if path == "" || scenarioID == "" || modelName == "" {
		return nil, errors.New("trace path, scenario ID, and model name are required")
	}
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("refusing to overwrite existing model action trace %s", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	store := &Store{path: path, trace: modelaction.Trace{Schema: modelaction.Schema, ScenarioID: scenarioID, Model: modelName, Actions: []modelaction.Action{}}}
	if err := store.write(); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *Store) Append(action modelaction.Action) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finished {
		return errors.New("action trace is already finished")
	}
	if len(s.trace.Actions) >= 20 {
		return errors.New("model action cap of 20 reached")
	}
	candidate := s.trace
	candidate.Actions = append(append([]modelaction.Action(nil), s.trace.Actions...), action)
	if action.Name == "finish" {
		if err := modelaction.Validate(candidate); err != nil {
			return err
		}
		s.finished = true
	} else {
		probe := candidate
		probe.Actions = append(append([]modelaction.Action(nil), candidate.Actions...), modelaction.Action{Name: "finish"})
		if err := modelaction.Validate(probe); err != nil {
			return err
		}
	}
	s.trace = candidate
	return s.write()
}

func (s *Store) write() error {
	data, err := json.MarshalIndent(s.trace, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o750); err != nil {
		return err
	}
	temporary := s.path + ".tmp"
	if err := os.WriteFile(temporary, append(data, '\n'), 0o640); err != nil {
		return err
	}
	if err := os.Rename(temporary, s.path); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	return nil
}

func New(store *Store, version string) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "botrange-model-actions", Version: version}, nil)
	type emptyInput struct{}
	type searchInput struct {
		Query string `json:"query" jsonschema:"bounded search query, 1 to 64 bytes"`
	}
	type productInput struct {
		ID string `json:"id" jsonschema:"local fixture product ID from 1 through 4"`
	}
	type finishInput struct {
		Reason string `json:"reason,omitempty" jsonschema:"optional completion reason, at most 128 bytes"`
	}
	mcp.AddTool(server, &mcp.Tool{Name: "catalog", Description: "Select the fixed read-only catalog action. Returns data only and performs no network request."}, func(_ context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, modelaction.Action, error) {
		action := modelaction.Action{Name: "catalog"}
		return nil, action, store.Append(action)
	})
	mcp.AddTool(server, &mcp.Tool{Name: "search", Description: "Select a bounded read-only search action. Returns data only and performs no network request."}, func(_ context.Context, _ *mcp.CallToolRequest, input searchInput) (*mcp.CallToolResult, modelaction.Action, error) {
		action := modelaction.Action{Name: "search", Params: map[string]string{"query": input.Query}}
		return nil, action, store.Append(action)
	})
	mcp.AddTool(server, &mcp.Tool{Name: "open_product", Description: "Select one purpose-built fixture product from IDs 1 through 4. Returns data only and performs no network request."}, func(_ context.Context, _ *mcp.CallToolRequest, input productInput) (*mcp.CallToolResult, modelaction.Action, error) {
		action := modelaction.Action{Name: "open_product", Params: map[string]string{"id": input.ID}}
		return nil, action, store.Append(action)
	})
	mcp.AddTool(server, &mcp.Tool{Name: "finish", Description: "Finish the bounded action trace. No further actions are accepted."}, func(_ context.Context, _ *mcp.CallToolRequest, input finishInput) (*mcp.CallToolResult, modelaction.Action, error) {
		action := modelaction.Action{Name: "finish"}
		if input.Reason != "" {
			action.Params = map[string]string{"reason": input.Reason}
		}
		return nil, action, store.Append(action)
	})
	return server
}
