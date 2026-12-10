package webbotauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/scope"
)

const (
	ResolutionSchema   = "agent-directory-resolution.v1"
	maxDirectoryBytes  = 1 << 20
	directoryMediaType = "application/http-message-signatures-directory+json"
)

type DirectoryResolution struct {
	RequestedURL      string    `json:"requested_url"`
	IdentifierURL     string    `json:"identifier_url"`
	FetchedAt         time.Time `json:"fetched_at"`
	Outcome           string    `json:"outcome"`
	Reason            string    `json:"reason,omitempty"`
	HTTPStatus        int       `json:"http_status"`
	ContentType       string    `json:"content_type,omitempty"`
	Bytes             int       `json:"bytes"`
	JWKSHash          string    `json:"jwks_sha256,omitempty"`
	RedirectsFollowed int       `json:"redirects_followed"`
	ResolvedAddresses int       `json:"resolved_addresses"`
	NetworkRequests   int       `json:"network_requests"`
}

type ResolutionResult struct {
	Schema       string              `json:"schema"`
	Draft        string              `json:"draft"`
	Directory    DirectoryResolution `json:"directory"`
	Verification Result              `json:"verification"`
}

// ResolveAndVerify resolves the request's exact Signature-Agent URL once and
// verifies against that response. It never follows redirects or uses a proxy.
func ResolveAndVerify(ctx context.Context, check Check, now time.Time) ResolutionResult {
	directory, jwks := ResolveDirectory(ctx, check.AgentURL, now)
	verification := Result{
		Outcome:    "unresolved",
		AgentURL:   check.AgentURL,
		KeyID:      check.KeyID,
		Draft:      check.Draft,
		Reason:     directory.Reason,
		Conclusion: identityConclusion,
	}
	if directory.Outcome == "resolved" {
		verification = Verify(check, jwks, now)
	}
	return ResolutionResult{Schema: ResolutionSchema, Draft: Draft, Directory: directory, Verification: verification}
}

// ResolveDirectory performs a bounded HTTPS fetch with public-address checks
// before the request and again for the actual TCP dial.
func ResolveDirectory(ctx context.Context, rawURL string, now time.Time) (DirectoryResolution, []byte) {
	resolution := DirectoryResolution{
		RequestedURL: rawURL,
		FetchedAt:    now.UTC(),
		Outcome:      "unresolved",
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		resolution.Reason = "Signature-Agent must be an absolute HTTPS URL without user info or fragment"
		return resolution, nil
	}
	if parsed.Port() != "" && parsed.Port() != "443" {
		resolution.Reason = "Signature-Agent resolution permits HTTPS port 443 only"
		return resolution, nil
	}
	identifier := *parsed
	identifier.RawQuery = ""
	identifier.ForceQuery = false
	resolution.IdentifierURL = identifier.String()
	policy, err := scope.New(model.TargetConfig{Mode: model.TargetExternal, BaseURL: rawURL})
	if err != nil {
		resolution.Reason = "Signature-Agent scope policy could not be created"
		return resolution, nil
	}
	addresses, err := policy.ValidateURL(ctx, parsed)
	if err != nil {
		resolution.Reason = "Signature-Agent destination was denied: " + err.Error()
		return resolution, nil
	}
	resolution.ResolvedAddresses = len(addresses)
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            policy.DialContext,
		DisableCompression:     true,
		ForceAttemptHTTP2:      true,
		TLSHandshakeTimeout:    3 * time.Second,
		ResponseHeaderTimeout:  3 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   5 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return fetchDirectory(ctx, client, parsed, resolution)
}

func fetchDirectory(ctx context.Context, client *http.Client, parsed *url.URL, resolution DirectoryResolution) (DirectoryResolution, []byte) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		resolution.Reason = "create Signature-Agent request: " + err.Error()
		return resolution, nil
	}
	request.Header.Set("Accept", directoryMediaType+", application/jwk-set+json, application/json;q=0.8")
	request.Header.Set("User-Agent", "BotRange/agent-directory-resolver")
	resolution.NetworkRequests = 1
	response, err := client.Do(request)
	if err != nil {
		resolution.Reason = "Signature-Agent fetch failed: " + err.Error()
		return resolution, nil
	}
	defer response.Body.Close()
	resolution.HTTPStatus = response.StatusCode
	resolution.ContentType = response.Header.Get("Content-Type")
	if response.StatusCode != http.StatusOK {
		resolution.Reason = "Signature-Agent returned HTTP " + strconv.Itoa(response.StatusCode) + "; redirects and non-200 responses are discovery failures"
		return resolution, nil
	}
	if response.Header.Get("Content-Encoding") != "" {
		resolution.Reason = "encoded Signature-Agent responses are refused"
		return resolution, nil
	}
	if response.ContentLength > maxDirectoryBytes {
		resolution.Reason = fmt.Sprintf("Signature-Agent response exceeds %d bytes", maxDirectoryBytes)
		return resolution, nil
	}
	mediaType, _, err := mime.ParseMediaType(resolution.ContentType)
	if err != nil || !acceptedDirectoryMediaType(parsed.Path, mediaType) {
		resolution.Reason = "Signature-Agent response has an unsupported media type"
		return resolution, nil
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxDirectoryBytes+1))
	if err != nil {
		resolution.Reason = "read Signature-Agent response: " + err.Error()
		return resolution, nil
	}
	resolution.Bytes = len(data)
	if len(data) > maxDirectoryBytes {
		resolution.Reason = fmt.Sprintf("Signature-Agent response exceeds %d bytes", maxDirectoryBytes)
		return resolution, nil
	}
	if _, err := parseJWKS(data); err != nil {
		resolution.Reason = "Signature-Agent response is not a bounded JWKS: " + err.Error()
		return resolution, nil
	}
	digest := sha256.Sum256(data)
	resolution.JWKSHash = hex.EncodeToString(digest[:])
	resolution.Outcome = "resolved"
	resolution.Reason = ""
	return resolution, data
}

func acceptedDirectoryMediaType(pathValue, mediaType string) bool {
	if pathValue == "/.well-known/http-message-signatures-directory" {
		return strings.EqualFold(mediaType, directoryMediaType)
	}
	for _, allowed := range []string{directoryMediaType, "application/jwk-set+json", "application/json"} {
		if strings.EqualFold(mediaType, allowed) {
			return true
		}
	}
	return false
}
