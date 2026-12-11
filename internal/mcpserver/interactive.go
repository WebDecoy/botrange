package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/webdecoy/botrange/internal/modelaction"
)

type ActionExecutor func(context.Context, modelaction.Action) modelaction.Feedback

type InteractiveStore struct {
	mu         sync.Mutex
	path       string
	transcript modelaction.Transcript
	execute    ActionExecutor
	finished   bool
	done       chan struct{}
	doneOnce   sync.Once
}

func NewInteractiveStore(path, cellID string, controller modelaction.Controller, trial int, seed uint64, execute ActionExecutor) (*InteractiveStore, error) {
	if path == "" || cellID == "" || controller.Mode == "" || trial < 1 || seed == 0 || execute == nil {
		return nil, errors.New("interactive store requires path, cell, controller provenance, trial, seed, and executor")
	}
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("refusing to overwrite existing model action transcript %s", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	now := time.Now().UTC()
	return &InteractiveStore{
		path: path,
		transcript: modelaction.Transcript{
			Schema:          modelaction.TranscriptSchema,
			CellID:          cellID,
			Trial:           trial,
			Seed:            seed,
			ControllerMode:  controller.Mode,
			ControllerImage: controller.Image,
			Provider:        controller.Provider,
			Model:           controller.Model,
			ProviderAdapter: controller.ProviderAdapter,
			Endpoint:        controller.Endpoint,
			Broker:          controller.Broker,
			Protocol:        "mcp-streamable-http-v1",
			StartedAt:       now,
			Entries:         []modelaction.TranscriptEntry{},
		},
		execute: execute,
		done:    make(chan struct{}),
	}, nil
}

func (s *InteractiveStore) Apply(ctx context.Context, action modelaction.Action) (modelaction.Feedback, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finished {
		return modelaction.Feedback{}, errors.New("interactive action session is already finished")
	}
	if len(s.transcript.Entries) >= 20 {
		return modelaction.Feedback{}, errors.New("model action cap of 20 reached")
	}
	if action.Name != "finish" && len(s.transcript.Entries) >= 19 {
		return modelaction.Feedback{}, errors.New("model action cap reserves the final action for finish")
	}
	// Validation is applied to the current action with its real parameters. Prior
	// parameters are already validated and are intentionally absent from the
	// privacy-bounded transcript.
	probe := modelaction.Trace{Schema: modelaction.Schema, ScenarioID: s.transcript.CellID, Model: "interactive-controller", Actions: []modelaction.Action{action}}
	if action.Name != "finish" {
		probe.Actions = append(probe.Actions, modelaction.Action{Name: "finish"})
	}
	if err := modelaction.Validate(probe); err != nil {
		return modelaction.Feedback{}, err
	}
	feedback := modelaction.Feedback{State: "finished", ResponseStatuses: []int{}}
	if action.Name != "finish" {
		feedback = s.execute(ctx, action)
		if feedback.ResponseStatuses == nil {
			feedback.ResponseStatuses = []int{}
		}
	}
	entry := modelaction.TranscriptEntry{Sequence: len(s.transcript.Entries) + 1, Action: action.Name, ParamsSHA256: modelaction.ParamsHash(action.Params), Feedback: feedback, ObservedAt: time.Now().UTC()}
	s.transcript.Entries = append(s.transcript.Entries, entry)
	if action.Name == "finish" {
		s.transcript.FinishedAt = time.Now().UTC()
		if _, err := modelaction.WriteTranscript(s.path, s.transcript); err != nil {
			s.transcript.Entries = s.transcript.Entries[:len(s.transcript.Entries)-1]
			s.transcript.FinishedAt = time.Time{}
			return modelaction.Feedback{}, err
		}
		s.finished = true
		s.doneOnce.Do(func() { close(s.done) })
	}
	return feedback, nil
}

func (s *InteractiveStore) Wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.done:
		return nil
	}
}

func NewInteractive(store *InteractiveStore, version string) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "botrange-interactive-actions", Version: version}, nil)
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
	mcp.AddTool(server, &mcp.Tool{Name: "catalog", Description: "Execute the fixed catalog action through the trusted worker and return bounded outcome feedback."}, func(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, modelaction.Feedback, error) {
		feedback, err := store.Apply(ctx, modelaction.Action{Name: "catalog"})
		return nil, feedback, err
	})
	mcp.AddTool(server, &mcp.Tool{Name: "search", Description: "Execute one bounded search through the trusted worker and return bounded outcome feedback."}, func(ctx context.Context, _ *mcp.CallToolRequest, input searchInput) (*mcp.CallToolResult, modelaction.Feedback, error) {
		feedback, err := store.Apply(ctx, modelaction.Action{Name: "search", Params: map[string]string{"query": input.Query}})
		return nil, feedback, err
	})
	mcp.AddTool(server, &mcp.Tool{Name: "open_product", Description: "Open one fixture product through the trusted worker and return bounded outcome feedback."}, func(ctx context.Context, _ *mcp.CallToolRequest, input productInput) (*mcp.CallToolResult, modelaction.Feedback, error) {
		feedback, err := store.Apply(ctx, modelaction.Action{Name: "open_product", Params: map[string]string{"id": input.ID}})
		return nil, feedback, err
	})
	mcp.AddTool(server, &mcp.Tool{Name: "finish", Description: "Finish the bounded action session and persist its privacy-bounded transcript."}, func(ctx context.Context, _ *mcp.CallToolRequest, input finishInput) (*mcp.CallToolResult, modelaction.Feedback, error) {
		action := modelaction.Action{Name: "finish"}
		if input.Reason != "" {
			action.Params = map[string]string{"reason": input.Reason}
		}
		feedback, err := store.Apply(ctx, action)
		return nil, feedback, err
	})
	return server
}
