package modelcontroller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/webdecoy/botrange/internal/modelaction"
)

type bearerTransport struct {
	token string
	base  http.RoundTripper
}

func (t bearerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	clone := request.Clone(request.Context())
	clone.Header = request.Header.Clone()
	clone.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(clone)
}

type ActionSession struct {
	session   *mcp.ClientSession
	transport *http.Transport
}

func Connect(ctx context.Context, endpoint, token string) (*ActionSession, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "http" || parsed.Host == "" || parsed.Path != "/mcp" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return nil, errors.New("model controller requires an HTTP MCP endpoint ending in /mcp")
	}
	if len(token) < 32 {
		return nil, errors.New("model controller requires a bounded session token")
	}
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: false, MaxIdleConns: 2, MaxIdleConnsPerHost: 2}
	return connect(ctx, endpoint, token, transport)
}

func connect(ctx context.Context, endpoint, token string, transport *http.Transport) (*ActionSession, error) {
	if len(token) < 32 || transport == nil {
		return nil, errors.New("model controller requires a bounded session token and transport")
	}
	httpClient := &http.Client{
		Transport: bearerTransport{token: token, base: transport},
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("MCP redirects are forbidden")
		},
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "botrange-action-controller", Version: "1"}, nil)
	var session *mcp.ClientSession
	var err error
	for attempt := 0; attempt < 40; attempt++ {
		session, err = client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: httpClient, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
		if err == nil {
			return &ActionSession{session: session, transport: transport}, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil, fmt.Errorf("connect to worker MCP endpoint: %w", err)
}

func (s *ActionSession) Call(ctx context.Context, action modelaction.Action) (modelaction.Feedback, error) {
	arguments := any(map[string]string{})
	if len(action.Params) > 0 {
		arguments = action.Params
	}
	result, err := s.session.CallTool(ctx, &mcp.CallToolParams{Name: action.Name, Arguments: arguments})
	if err != nil {
		return modelaction.Feedback{}, err
	}
	if result.IsError {
		return modelaction.Feedback{}, fmt.Errorf("worker rejected %s action", action.Name)
	}
	data, err := json.Marshal(result.StructuredContent)
	if err != nil {
		return modelaction.Feedback{}, err
	}
	var feedback modelaction.Feedback
	if err := json.Unmarshal(data, &feedback); err != nil {
		return modelaction.Feedback{}, err
	}
	return feedback, nil
}

func (s *ActionSession) Close() error {
	if s == nil || s.session == nil {
		return nil
	}
	err := s.session.Close()
	if s.transport != nil {
		s.transport.CloseIdleConnections()
	}
	return err
}
