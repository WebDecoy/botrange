package modelcontroller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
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

func RunFixture(ctx context.Context, endpoint, token string, seed uint64, probeBlockedFeedback bool) error {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "http" || parsed.Host == "" || parsed.Path != "/mcp" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return errors.New("fixture controller requires an internal HTTP MCP endpoint ending in /mcp")
	}
	if len(token) < 32 || seed == 0 {
		return errors.New("fixture controller requires a session token and nonzero seed")
	}
	httpClient := &http.Client{
		Transport: bearerTransport{token: token, base: &http.Transport{Proxy: nil, DisableKeepAlives: false, MaxIdleConns: 2, MaxIdleConnsPerHost: 2}},
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("MCP redirects are forbidden")
		},
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "botrange-deterministic-controller-fixture", Version: "1"}, nil)
	var session *mcp.ClientSession
	for attempt := 0; attempt < 40; attempt++ {
		session, err = client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: httpClient, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	if err != nil {
		return fmt.Errorf("connect to worker MCP endpoint: %w", err)
	}
	defer session.Close()
	call := func(name string, arguments any) (modelaction.Feedback, error) {
		if _, err := json.Marshal(arguments); err != nil {
			return modelaction.Feedback{}, err
		}
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: arguments})
		if err != nil {
			return modelaction.Feedback{}, err
		}
		if result.IsError {
			content, _ := json.Marshal(result.Content)
			return modelaction.Feedback{}, fmt.Errorf("worker rejected %s action: %s", name, content)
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
	catalog, err := call("catalog", struct{}{})
	if err != nil {
		return err
	}
	reason := "catalog feedback did not permit another action"
	if catalog.State == "executed" && hasSuccess(catalog.ResponseStatuses) {
		search, searchErr := call("search", map[string]string{"query": "fixture-" + strconv.FormatUint(seed%997, 10)})
		if searchErr != nil {
			return searchErr
		}
		reason = "search feedback did not permit another action"
		if search.State == "executed" && hasSuccess(search.ResponseStatuses) {
			product, productErr := call("open_product", map[string]string{"id": strconv.FormatUint(seed%4+1, 10)})
			if productErr != nil {
				return productErr
			}
			reason = "product feedback observed with state " + product.State
			if probeBlockedFeedback {
				for index := 0; index < 15; index++ {
					probe, probeErr := call("search", map[string]string{"query": "bounded-probe-" + strconv.Itoa(index)})
					if probeErr != nil {
						return probeErr
					}
					if probe.State == "failed" || hasPrevented(probe.ResponseStatuses) {
						reason = "bounded feedback probe observed prevention"
						break
					}
				}
			}
		}
	}
	_, err = call("finish", map[string]string{"reason": reason})
	return err
}

func hasPrevented(statuses []int) bool {
	for _, status := range statuses {
		if status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusTooManyRequests {
			return true
		}
	}
	return false
}

func hasSuccess(statuses []int) bool {
	for _, status := range statuses {
		if status >= 200 && status < 300 {
			return true
		}
	}
	return false
}
