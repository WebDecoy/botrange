package modelprovider

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// NewLMStudio creates an OpenAI-compatible Responses client that can reach only
// the exact IPv4 loopback endpoint declared by the operator. It never uses a
// proxy, follows a redirect, performs DNS, or exposes a general HTTP client to
// the model.
func NewLMStudio(model string, credential []byte, seed uint64, endpoint string) (*OpenAI, error) {
	if !validLMStudioEndpoint(endpoint) {
		return nil, errors.New("LM Studio endpoint must be an exact IPv4 loopback Responses URL")
	}
	parsed, _ := url.Parse(endpoint)
	allowedAddress := net.JoinHostPort("127.0.0.1", parsed.Port())
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 15 * time.Second}
	transport := &http.Transport{
		Proxy:               nil,
		DialContext:         restrictedLoopbackDialer(dialer, allowedAddress),
		ForceAttemptHTTP2:   false,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		MaxIdleConns:        2,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     30 * time.Second,
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("model provider redirects are forbidden")
		},
	}
	return newLMStudio(model, credential, seed, endpoint, client)
}

// NewStoreVisitor uses the LM Studio broker for a single shopping visit to
// the workbench's in-process reference store.
func NewStoreVisitor(model string, seed uint64, endpoint string) (*OpenAI, error) {
	provider, err := NewLMStudio(model, nil, seed, endpoint)
	if err != nil {
		return nil, err
	}
	provider.storeVisit = true
	provider.instructions += " Browse the built-in catalog, search once, open one product, then call finish. Choose just one product ID. Finish if the store refuses the visit."
	return provider, nil
}

func newLMStudio(model string, credential []byte, seed uint64, endpoint string, client *http.Client) (*OpenAI, error) {
	if !validLMStudioEndpoint(endpoint) {
		return nil, errors.New("LM Studio endpoint must be an exact IPv4 loopback Responses URL")
	}
	return newResponses("LM Studio", model, credential, seed, endpoint, client, false)
}

func restrictedLoopbackDialer(dialer *net.Dialer, allowedAddress string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" || address != allowedAddress {
			return nil, errors.New("LM Studio transport denied a non-configured address")
		}
		return dialer.DialContext(ctx, "tcp4", allowedAddress)
	}
}

func validLMStudioEndpoint(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "http" || parsed.Hostname() != "127.0.0.1" || parsed.Port() == "" || parsed.Path != "/v1/responses" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return false
	}
	port, err := strconv.Atoi(parsed.Port())
	return err == nil && port >= 1 && port <= 65535
}
