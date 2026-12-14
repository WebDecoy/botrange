package discovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
	"github.com/webdecoy/botrange/internal/authflow"
	"github.com/webdecoy/botrange/internal/tlsboundary"
)

const Schema = "discovery.v1"

type Options struct {
	MaxDepth       int           `json:"max_depth"`
	MaxRoutes      int           `json:"max_routes"`
	MaxChildren    int           `json:"max_children_per_state"`
	Timeout        time.Duration `json:"timeout"`
	EntryPoint     string        `json:"entry_point"`
	Include        []string      `json:"include"`
	Exclude        []string      `json:"exclude"`
	ClickSelectors []string      `json:"click_selectors"`
	Posture        string        `json:"posture"`
	GraphQLWrites  bool          `json:"graphql_write_discovery"`
	GraphQLInspect bool          `json:"graphql_introspection"`
	Authenticated  bool          `json:"authenticated"`
	AuthSHA256     string        `json:"auth_recording_sha256,omitempty"`
	AuthWrites     bool          `json:"authenticated_write_discovery"`
	UpstreamProxy  bool          `json:"upstream_proxy,omitempty"`
}

type Input struct {
	TargetURL                string  `json:"target_url"`
	OutputOrigin             string  `json:"output_origin"`
	ProxyURL                 string  `json:"proxy_url"`
	EgressCertificateSPKIPin string  `json:"egress_certificate_spki_pin,omitempty"`
	CellID                   string  `json:"cell_id"`
	Options                  Options `json:"options"`
	SuppliedRoutes           []Route `json:"supplied_routes"`
	SuppliedOnly             bool    `json:"supplied_only"`
	AuthRecording            string  `json:"auth_recording,omitempty"`
	AuthSelector             string  `json:"auth_success_selector,omitempty"`
}

type Route struct {
	Path          string             `json:"path"`
	Method        string             `json:"method"`
	AuthRequired  bool               `json:"auth_required"`
	EndpointType  string             `json:"endpoint_type"`
	Provenance    string             `json:"provenance"`
	Confidence    string             `json:"confidence"`
	Status        int                `json:"status"`
	StateDigest   string             `json:"state_digest,omitempty"`
	DiscoveredVia []string           `json:"discovered_via"`
	Parameters    []string           `json:"parameters"`
	Operations    []GraphQLOperation `json:"graphql_operations,omitempty"`
	RequestState  string             `json:"request_state,omitempty"`
	Reason        string             `json:"reason,omitempty"`
}

type GraphQLOperation struct {
	Type           string `json:"type"`
	Name           string `json:"name,omitempty"`
	DocumentSHA256 string `json:"document_sha256,omitempty"`
	Introspection  bool   `json:"introspection"`
	RequestState   string `json:"request_state"`
	Reason         string `json:"reason,omitempty"`
}

type Hint struct {
	Kind       string `json:"kind"`
	Value      string `json:"value"`
	Evidence   string `json:"evidence"`
	Confidence string `json:"confidence"`
}

type SelectorCoverage struct {
	Selector      string   `json:"selector"`
	State         string   `json:"state"`
	MatchedRoutes []string `json:"matched_routes"`
	Reason        string   `json:"reason,omitempty"`
}

type Document struct {
	Schema       string             `json:"schema"`
	CreatedAt    time.Time          `json:"created_at"`
	TargetOrigin string             `json:"target_origin"`
	NonScoring   bool               `json:"non_scoring"`
	Options      Options            `json:"options"`
	Routes       []Route            `json:"routes"`
	Hints        []Hint             `json:"hints"`
	Selectors    []SelectorCoverage `json:"selectors"`
	Failures     []string           `json:"failures"`
	Limitations  []string           `json:"limitations"`
	Coverage     Coverage           `json:"coverage"`
}

type Coverage struct {
	ObservedRoutes    int `json:"observed_routes"`
	SuppliedRoutes    int `json:"supplied_routes"`
	PlannedSelectors  int `json:"planned_selectors"`
	BoundSelectors    int `json:"bound_selectors"`
	UnboundSelectors  int `json:"unbound_selectors"`
	SkippedSelectors  int `json:"skipped_selectors"`
	UntestedSelectors int `json:"untested_selectors"`
}

type pageData struct {
	URL       string   `json:"url"`
	Links     []string `json:"links"`
	Resources []struct {
		Name      string `json:"name"`
		Initiator string `json:"initiator"`
	} `json:"resources"`
	Structure     string `json:"structure"`
	Interactables string `json:"interactables"`
}

type queued struct {
	URL, Via     string
	Depth        int
	ClickActions []string
}

const (
	maxGraphQLBodyBytes  = 64 << 10
	maxGraphQLOperations = 20
)

type networkCollector struct {
	base     *url.URL
	options  Options
	include  []*regexp.Regexp
	exclude  []*regexp.Regexp
	mu       sync.Mutex
	wg       sync.WaitGroup
	routes   []Route
	failures []string
	err      error
}

func Crawl(parent context.Context, input Input) (Document, error) {
	if input.Options.MaxDepth < 0 || input.Options.MaxDepth > 4 || input.Options.MaxRoutes < 1 || input.Options.MaxRoutes > 100 || input.Options.MaxChildren < 1 || input.Options.MaxChildren > 50 || input.Options.Timeout <= 0 || input.Options.Timeout > 2*time.Minute {
		return Document{}, errors.New("discovery options exceed compiled limits")
	}
	input.Options.Include = nonNilStrings(input.Options.Include)
	input.Options.Exclude = nonNilStrings(input.Options.Exclude)
	input.Options.ClickSelectors = nonNilStrings(input.Options.ClickSelectors)
	if input.Options.Posture == "" {
		input.Options.Posture = "observe"
	}
	if input.Options.EntryPoint == "" {
		input.Options.EntryPoint = "/"
	}
	if len(input.Options.EntryPoint) > 2048 || !strings.HasPrefix(input.Options.EntryPoint, "/") || strings.Contains(input.Options.EntryPoint, "#") {
		return Document{}, errors.New("discovery entry point must be an absolute-path reference without a fragment")
	}
	if len(input.Options.Include) > 50 || len(input.Options.Exclude) > 50 || len(input.Options.ClickSelectors) > 50 {
		return Document{}, errors.New("discovery configuration allows at most 50 include, exclude, and click entries")
	}
	if !slices.Contains([]string{"observe", "standard", "aggressive"}, input.Options.Posture) {
		return Document{}, errors.New("discovery posture is invalid")
	}
	if len(input.Options.ClickSelectors) > 0 && input.Options.Posture == "observe" {
		return Document{}, errors.New("click selectors require standard or aggressive posture and an explicit action allowlist")
	}
	if (input.Options.GraphQLWrites || input.Options.GraphQLInspect) && input.Options.Posture == "observe" {
		return Document{}, errors.New("GraphQL write discovery and introspection require standard or aggressive posture")
	}
	if input.Options.AuthWrites && (!input.Options.Authenticated || input.Options.Posture == "observe") {
		return Document{}, errors.New("authenticated write discovery requires an authenticated standard or aggressive crawl")
	}
	if input.SuppliedOnly && input.Options.Authenticated {
		return Document{}, errors.New("authenticated discovery requires the isolated browser and cannot be combined with supplied-only mode")
	}
	if input.Options.Authenticated != (input.AuthRecording != "" && input.AuthSelector != "") {
		return Document{}, errors.New("authenticated discovery requires a recording and success selector together")
	}
	if input.Options.Authenticated && !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(input.Options.AuthSHA256) {
		return Document{}, errors.New("authenticated discovery requires a pinned recorder digest")
	}
	include, exclude, err := compileFilters(input.Options.Include, input.Options.Exclude)
	if err != nil {
		return Document{}, err
	}
	base, err := url.Parse(input.TargetURL)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return Document{}, errors.New("isolated discovery target must be an internal HTTP or HTTPS URL")
	}
	if base.Scheme == "https" {
		if err := tlsboundary.ValidateSPKIPin(input.EgressCertificateSPKIPin); err != nil {
			return Document{}, err
		}
	}
	outputOrigin, err := url.Parse(input.OutputOrigin)
	if err != nil || outputOrigin.Host == "" {
		return Document{}, errors.New("output origin is invalid")
	}
	ctx, cancelTimeout := context.WithTimeout(parent, input.Options.Timeout)
	defer cancelTimeout()
	doc := Document{Schema: Schema, CreatedAt: time.Now().UTC(), TargetOrigin: outputOrigin.Scheme + "://" + outputOrigin.Host, NonScoring: true, Options: input.Options, Routes: []Route{}, Hints: []Hint{}, Failures: []string{}, Limitations: []string{"Discovery is non-scoring and cannot reduce the planned scoring denominator.", "Observe posture follows same-origin GET links and naturally emitted GraphQL queries only. GraphQL mutations and introspection require separate explicit flags at a confirmed higher posture.", "Higher-posture clicks require exact operator selectors and remain bounded by the egress gateway.", "State identity combines URL, a privacy-preserving DOM structure digest, and interactable-element structure.", "GraphQL documents and variables are not persisted; only operation metadata and a document digest are retained.", "XHR and fetch auth_required indicates whether request authentication material was present; response-based requirement inference and transport outcomes remain unavailable.", "Defense hints are evidence-backed candidates, not detector facts."}}
	if input.Options.Authenticated {
		doc.Limitations = append(doc.Limitations, "A sanitized recorder established an ephemeral authenticated browser session before crawling. The profile and cookies are destroyed with the worker.")
	}
	if input.Options.UpstreamProxy {
		doc.Limitations = append(doc.Limitations, "An approved upstream proxy was chained after BotRange scope and budget enforcement and may have altered transport evidence.")
	}
	if len(input.SuppliedRoutes) > input.Options.MaxRoutes {
		return Document{}, fmt.Errorf("supplied route count %d exceeds max-routes %d", len(input.SuppliedRoutes), input.Options.MaxRoutes)
	}
	for _, route := range input.SuppliedRoutes {
		if err := validateSuppliedRoute(route); err != nil {
			return Document{}, err
		}
		if !filterAllows(route.Path, include, exclude) {
			continue
		}
		route.Provenance = firstNonEmpty(route.Provenance, "user-supplied route map")
		route.Confidence = firstNonEmpty(route.Confidence, "high")
		if len(route.DiscoveredVia) == 0 {
			route.DiscoveredVia = []string{"supplied route"}
		}
		route.Parameters = nonNilStrings(route.Parameters)
		doc.Routes = append(doc.Routes, route)
		doc.Coverage.SuppliedRoutes++
	}
	if input.SuppliedOnly {
		if len(doc.Routes) == 0 {
			return Document{}, errors.New("supplied-only discovery requires at least one in-scope supplied route")
		}
		doc.Routes = mergeRoutes(doc.Routes)
		doc.Selectors = selectorCoverage(doc.Routes)
		finalizeCoverage(&doc)
		return doc, nil
	}
	xvfb, err := startXvfb()
	if err != nil {
		return Document{}, err
	}
	if xvfb != nil {
		defer func() { _ = xvfb.Process.Kill(); _, _ = xvfb.Process.Wait() }()
	}
	chrome := chromePath()
	if chrome == "" {
		return Document{}, errors.New("Chromium executable not installed")
	}
	options := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.ExecPath(chrome), chromedp.Flag("headless", false), chromedp.Flag("disable-gpu", true), chromedp.Flag("disable-quic", true), chromedp.Flag("disable-background-networking", true), chromedp.Flag("disable-component-update", true), chromedp.Flag("disable-sync", true), chromedp.Flag("no-first-run", true), chromedp.Flag("no-default-browser-check", true), chromedp.Flag("no-sandbox", true), chromedp.Flag("disable-dev-shm-usage", true), chromedp.ProxyServer(input.ProxyURL))
	if base.Scheme == "https" {
		options = append(options, chromedp.Flag("ignore-certificate-errors-spki-list", input.EgressCertificateSPKIPin))
	}
	allocator, cancelAllocator := chromedp.NewExecAllocator(ctx, options...)
	defer cancelAllocator()
	browser, cancelBrowser := chromedp.NewContext(allocator)
	defer cancelBrowser()
	if _, err := chromedp.Call(browser, network.Enable, network.EnableParams{}); err != nil {
		return Document{}, err
	}
	if _, err := chromedp.Call(browser, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: network.Headers{"X-BotRange-Cell": input.CellID}}); err != nil {
		return Document{}, err
	}
	if input.Options.Authenticated {
		recordingData, err := os.ReadFile(input.AuthRecording)
		if err != nil {
			return Document{}, fmt.Errorf("read authenticated discovery recording: %w", err)
		}
		digest := sha256.Sum256(recordingData)
		if hex.EncodeToString(digest[:]) != input.Options.AuthSHA256 {
			return Document{}, errors.New("authenticated discovery recording digest changed after validation")
		}
		recording, validation, err := authflow.Read(input.AuthRecording, input.OutputOrigin)
		if err != nil {
			return Document{}, err
		}
		if validation.NeedsMFA {
			return Document{}, errors.New("authenticated discovery cannot continue through interactive MFA without a user UI channel")
		}
		authResult, err := authflow.ReplayInBrowser(browser, recording, authflow.Input{PublicOrigin: input.OutputOrigin, InternalOrigin: input.TargetURL, CellID: input.CellID, SuccessSelector: input.AuthSelector})
		if err != nil {
			return Document{}, fmt.Errorf("establish authenticated discovery session: %w", err)
		}
		if !authResult.Authenticated || authResult.CookiesPersisted {
			return Document{}, errors.New("authenticated discovery replay returned an invalid session result")
		}
	}
	collector := &networkCollector{base: base, options: input.Options, include: include, exclude: exclude, routes: []Route{}, failures: []string{}}
	if err := chromedp.Listen(browser, func(event any) {
		paused, ok := event.(*fetch.EventRequestPaused)
		if !ok {
			return
		}
		collector.wg.Add(1)
		go collector.handle(browser, paused)
	}); err != nil {
		return Document{}, fmt.Errorf("listen for discovery requests: %w", err)
	}
	patterns := []*fetch.RequestPattern{
		{ResourceType: network.ResourceTypeXHR, RequestStage: fetch.RequestStageRequest},
		{ResourceType: network.ResourceTypeFetch, RequestStage: fetch.RequestStageRequest},
	}
	if _, err := chromedp.Call(browser, fetch.Enable, fetch.EnableParams{Patterns: patterns}); err != nil {
		return Document{}, fmt.Errorf("enable discovery request interception: %w", err)
	}
	defer func() {
		_, _ = chromedp.Call(browser, fetch.Disable, cdp.Empty{})
		collector.wg.Wait()
	}()
	entry, _ := url.Parse(input.Options.EntryPoint)
	queue := []queued{{URL: base.ResolveReference(entry).String(), Via: "entry-point", Depth: 0}}
	seen := map[string]bool{}
	for len(queue) > 0 && len(doc.Routes) < input.Options.MaxRoutes {
		item := queue[0]
		queue = queue[1:]
		parsed, parseErr := url.Parse(item.URL)
		if parseErr != nil || parsed.Scheme != base.Scheme || parsed.Host != base.Host {
			continue
		}
		requestedKey := routeKey(parsed)
		if !filterAllows(requestedKey, include, exclude) {
			continue
		}
		response, navigateErr := chromedp.RunResponse(browser, chromedp.Navigate(item.URL), chromedp.Sleep(150*time.Millisecond))
		// The egress boundary refuses, and does not queue, a request that
		// arrives while the previous page's subresources still fill the rate
		// or concurrency window. Wait for the window to clear and retry, so the
		// crawl keeps to the operator's rate without losing the route.
		for attempt := 0; attempt < navigationRetries && navigateErr == nil && response != nil && egressDenialHeader(response.Headers) == "budget"; attempt++ {
			if _, err := chromedp.Run(browser, chromedp.Sleep(navigationBackoff)); err != nil {
				break
			}
			response, navigateErr = chromedp.RunResponse(browser, chromedp.Navigate(item.URL), chromedp.Sleep(150*time.Millisecond))
		}
		status := 0
		if response != nil {
			status = int(response.Status)
		}
		if navigateErr != nil {
			doc.Failures = append(doc.Failures, requestedKey+": "+navigateErr.Error())
			continue
		}
		if response != nil {
			if reason := egressDenialHeader(response.Headers); reason != "" {
				// The egress boundary wrote this response. It says nothing about
				// the target, so it must not be recorded as a target route.
				doc.Failures = append(doc.Failures, requestedKey+": BotRange egress boundary refused the navigation ("+reason+"); the target was not contacted")
				continue
			}
		}
		if err := replayClicks(browser, base, item.ClickActions); err != nil {
			doc.Failures = append(doc.Failures, requestedKey+": click sequence unavailable: "+err.Error())
			continue
		}
		var data pageData
		expression := `(()=>({url:location.href,links:Array.from(document.querySelectorAll('a[href]')).map(a=>a.href),resources:performance.getEntriesByType('resource').map(r=>({name:r.name,initiator:r.initiatorType})),structure:Array.from(document.querySelectorAll('*')).slice(0,2000).map(e=>e.tagName+'#'+(e.id||'')+'.'+Array.from(e.classList||[]).sort().join('.')+'['+e.childElementCount+']').join('|'),interactables:Array.from(document.querySelectorAll('a[href],button,input,select,textarea,[role="button"]')).slice(0,500).map(e=>[e.tagName,e.id||'',e.getAttribute('class')||'',e.getAttribute('type')||'',e.getAttribute('name')||'',e.getAttribute('role')||'',e.hasAttribute('disabled')?'disabled':'enabled'].join('#')).join('|')}))()`
		if result, evalErr := chromedp.Run(browser, chromedp.Evaluate[pageData](expression)); evalErr == nil {
			data = result
		} else {
			doc.Failures = append(doc.Failures, requestedKey+": DOM inspection unavailable: "+evalErr.Error())
			continue
		}
		current, currentErr := url.Parse(data.URL)
		if currentErr != nil || current.Scheme != base.Scheme || current.Host != base.Host {
			doc.Failures = append(doc.Failures, requestedKey+": click sequence left the exact target origin")
			continue
		}
		key := routeKey(current)
		if !filterAllows(key, include, exclude) {
			continue
		}
		digest := sha256.Sum256([]byte(key + "\x00" + data.Structure + "\x00" + data.Interactables))
		stateKey := key + "\x00" + hex.EncodeToString(digest[:])
		if seen[stateKey] {
			continue
		}
		seen[stateKey] = true
		typeName := "document"
		if strings.HasPrefix(current.Path, "/api/") {
			typeName = "api"
		}
		via := []string{item.Via}
		for _, selector := range item.ClickActions {
			via = append(via, "explicit allowlisted click "+selector)
		}
		doc.Routes = append(doc.Routes, Route{Path: key, Method: http.MethodGet, AuthRequired: status == http.StatusUnauthorized || status == http.StatusForbidden, EndpointType: typeName, Provenance: "headed Chromium state exploration", Confidence: "high", Status: status, StateDigest: hex.EncodeToString(digest[:]), DiscoveredVia: via, Parameters: queryParameters(current)})
		doc.Coverage.ObservedRoutes++
		if response != nil {
			if server := response.Headers["server"]; server != nil {
				doc.Hints = appendUniqueHint(doc.Hints, Hint{Kind: "edge", Value: fmt.Sprint(server), Evidence: key + " response Server header", Confidence: "low"})
			}
		}
		children := 0
		if item.Depth < input.Options.MaxDepth {
			for _, link := range data.Links {
				if children >= input.Options.MaxChildren {
					break
				}
				linkURL, linkErr := url.Parse(link)
				if linkErr == nil && linkURL.Scheme == base.Scheme && linkURL.Host == base.Host {
					linkURL.Fragment = ""
					queue = append(queue, queued{URL: linkURL.String(), Via: "anchor on " + key, Depth: item.Depth + 1})
					children++
				}
			}
			for _, selector := range input.Options.ClickSelectors {
				if children >= input.Options.MaxChildren {
					break
				}
				target, inspectErr := inspectClickTarget(browser, selector)
				if inspectErr != nil {
					doc.Failures = append(doc.Failures, key+": click selector "+selector+": "+inspectErr.Error())
					continue
				}
				if target.Count == 0 {
					continue
				}
				if err := validateClickTarget(target, base); err != nil {
					doc.Failures = append(doc.Failures, key+": click selector "+selector+": "+err.Error())
					continue
				}
				actions := append(slices.Clone(item.ClickActions), selector)
				queue = append(queue, queued{URL: item.URL, Via: "state transition on " + key, Depth: item.Depth + 1, ClickActions: actions})
				children++
			}
		}
		for _, resource := range data.Resources {
			resourceURL, resourceErr := url.Parse(resource.Name)
			if resourceErr != nil || resourceURL.Scheme != base.Scheme || resourceURL.Host != base.Host {
				continue
			}
			if strings.Contains(resourceURL.Path, "botd") {
				doc.Hints = appendUniqueHint(doc.Hints, Hint{Kind: "bot-defense", Value: "BotD script", Evidence: resourceURL.Path, Confidence: "medium"})
			}
		}
	}
	if _, err := chromedp.Call(browser, fetch.Disable, cdp.Empty{}); err != nil && ctx.Err() == nil {
		return Document{}, fmt.Errorf("disable discovery request interception: %w", err)
	}
	collector.wg.Wait()
	captured, captureFailures, captureErr := collector.snapshot()
	if captureErr != nil {
		return Document{}, captureErr
	}
	doc.Routes = append(doc.Routes, captured...)
	doc.Failures = append(doc.Failures, captureFailures...)
	doc.Routes = mergeRoutes(doc.Routes)
	if len(doc.Routes) > input.Options.MaxRoutes {
		doc.Routes = doc.Routes[:input.Options.MaxRoutes]
		doc.Failures = append(doc.Failures, "route cap reached; additional discovered routes were omitted")
	}
	doc.Failures = appendUniqueStrings([]string{}, doc.Failures...)
	sort.Strings(doc.Failures)
	if len(doc.Failures) > 100 {
		doc.Failures = append(doc.Failures[:99], "failure cap reached; additional discovery failures were omitted")
	}
	doc.Coverage.ObservedRoutes = 0
	for _, route := range doc.Routes {
		if !strings.Contains(route.Provenance, "user-supplied") {
			doc.Coverage.ObservedRoutes++
		}
	}
	doc.Selectors = selectorCoverage(doc.Routes)
	finalizeCoverage(&doc)
	return doc, nil
}

func (c *networkCollector) handle(ctx context.Context, paused *fetch.EventRequestPaused) {
	defer c.wg.Done()
	if paused == nil || paused.Request == nil {
		return
	}
	route, keep, blocked, reason := c.inspect(paused)
	if keep && !filterAllows(route.Path, c.include, c.exclude) {
		keep = false
	}
	c.mu.Lock()
	if keep && len(c.routes) < c.options.MaxRoutes {
		c.routes = append(c.routes, route)
	} else if keep {
		c.failures = appendUniqueStrings(c.failures, "network route cap reached; additional XHR or fetch metadata was omitted")
	}
	if blocked && reason != "" {
		if keep {
			reason = route.Method + " " + route.Path + ": " + reason
		}
		c.failures = appendUniqueStrings(c.failures, reason)
	}
	c.mu.Unlock()
	var err error
	if blocked {
		_, err = chromedp.Call(ctx, fetch.FailRequest, fetch.FailRequestParams{RequestID: paused.RequestID, ErrorReason: network.ErrorReasonBlockedByClient})
	} else {
		_, err = chromedp.Call(ctx, fetch.ContinueRequest, fetch.ContinueRequestParams{RequestID: paused.RequestID})
	}
	if err != nil && ctx.Err() == nil {
		c.mu.Lock()
		if c.err == nil {
			c.err = fmt.Errorf("continue bounded discovery request: %w", err)
		}
		c.mu.Unlock()
	}
}

func (c *networkCollector) inspect(paused *fetch.EventRequestPaused) (Route, bool, bool, string) {
	request := paused.Request
	parsed, err := url.Parse(request.URL)
	if err != nil || parsed.Scheme != c.base.Scheme || parsed.Host != c.base.Host {
		return Route{}, false, true, "cross-origin XHR or fetch request blocked"
	}
	method := strings.ToUpper(request.Method)
	if !slices.Contains([]string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}, method) {
		return Route{}, false, true, "unsupported XHR or fetch method blocked"
	}
	headers := make(map[string]string, len(request.Headers))
	for name, value := range request.Headers {
		headers[strings.ToLower(name)] = fmt.Sprint(value)
	}
	body, complete := requestPostData(request)
	operations, isGraphQL := parseGraphQLRequest(parsed, headers["content-type"], body, complete)
	parameters := queryParameters(parsed)
	route := Route{
		Path:          pathOnly(parsed),
		Method:        method,
		AuthRequired:  headers["authorization"] != "" || headers["cookie"] != "",
		EndpointType:  "api",
		Provenance:    "headed Chromium XHR/fetch interception",
		Confidence:    "medium",
		Status:        0,
		DiscoveredVia: []string{strings.ToLower(string(paused.ResourceType)) + " request metadata"},
		Parameters:    parameters,
		Operations:    []GraphQLOperation{},
		RequestState:  "sent",
	}
	if isGraphQL {
		route.EndpointType = "graphql"
		route.Provenance = "headed Chromium GraphQL request interception"
		blocked := false
		reasons := []string{}
		for index := range operations {
			operation := &operations[index]
			switch {
			case operation.Introspection && !c.options.GraphQLInspect:
				operation.RequestState = "blocked"
				operation.Reason = "GraphQL introspection requires explicit --graphql-introspection at a confirmed higher posture"
				blocked = true
				reasons = appendUniqueStrings(reasons, operation.Reason)
			case (operation.Type == "mutation" || operation.Type == "subscription") && !c.options.GraphQLWrites:
				operation.RequestState = "blocked"
				operation.Reason = "GraphQL mutation or subscription requires explicit --graphql-write-discovery at a confirmed higher posture"
				blocked = true
				reasons = appendUniqueStrings(reasons, operation.Reason)
			case operation.Type == "unknown" && method != "GET" && method != "HEAD" && method != "OPTIONS" && !c.options.GraphQLWrites:
				operation.RequestState = "blocked"
				operation.Reason = "GraphQL operation type was unavailable, so a non-idempotent request requires explicit --graphql-write-discovery at a confirmed higher posture"
				blocked = true
				reasons = appendUniqueStrings(reasons, operation.Reason)
			default:
				operation.RequestState = "sent"
			}
		}
		if blocked {
			route.RequestState = "blocked"
			route.Reason = strings.Join(reasons, "; ")
			for index := range operations {
				if operations[index].RequestState == "sent" {
					operations[index].RequestState = "blocked"
					operations[index].Reason = "batched GraphQL request was blocked because another operation required explicit authorization"
				}
			}
		}
		if len(operations) == 0 {
			blocked = method != "GET" && method != "HEAD" && method != "OPTIONS"
			if blocked {
				reasons = append(reasons, "GraphQL operation metadata was unavailable, so a non-idempotent request was blocked")
			}
		}
		if blocked {
			route.RequestState = "blocked"
			route.Reason = strings.Join(reasons, "; ")
		}
		route.Operations = operations
		return route, true, blocked, strings.Join(reasons, "; ")
	}
	if method != "GET" && method != "HEAD" && method != "OPTIONS" {
		if c.options.Authenticated && c.options.AuthWrites && route.AuthRequired {
			return route, true, false, ""
		}
		route.RequestState = "blocked"
		route.Reason = "non-idempotent non-GraphQL XHR or fetch request blocked; authenticated writes require explicit --authenticated-write-discovery at a confirmed higher posture"
		return route, true, true, route.Reason
	}
	return route, true, false, ""
}

func (c *networkCollector) snapshot() ([]Route, []string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	routes := append([]Route(nil), c.routes...)
	failures := append([]string(nil), c.failures...)
	return routes, failures, c.err
}

func requestPostData(request *network.Request) ([]byte, bool) {
	if request == nil || !request.HasPostData {
		return nil, true
	}
	data := []byte{}
	for _, entry := range request.PostDataEntries {
		if entry == nil || len(entry.Bytes) == 0 {
			continue
		}
		if len(data)+len(entry.Bytes) > maxGraphQLBodyBytes {
			return nil, false
		}
		data = append(data, entry.Bytes...)
	}
	if len(data) == 0 {
		return nil, false
	}
	return data, true
}

func parseGraphQLRequest(requestURL *url.URL, contentType string, body []byte, complete bool) ([]GraphQLOperation, bool) {
	if requestURL == nil {
		return nil, false
	}
	query := requestURL.Query().Get("query")
	operationName := requestURL.Query().Get("operationName")
	if query != "" {
		return []GraphQLOperation{parseGraphQLDocument(query, operationName)}, true
	}
	mediaType := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	if mediaType == "application/graphql" {
		if !complete || len(body) == 0 {
			return []GraphQLOperation{}, true
		}
		return []GraphQLOperation{parseGraphQLDocument(string(body), "")}, true
	}
	if !complete || len(body) == 0 || (mediaType != "application/json" && !strings.HasSuffix(mediaType, "+json")) {
		return nil, false
	}
	type payload struct {
		Query         string          `json:"query"`
		OperationName string          `json:"operationName"`
		Extensions    json.RawMessage `json:"extensions"`
	}
	decode := func(raw json.RawMessage) (GraphQLOperation, bool) {
		var value payload
		if err := json.Unmarshal(raw, &value); err != nil || (value.Query == "" && value.OperationName == "" && len(value.Extensions) == 0) {
			return GraphQLOperation{}, false
		}
		if value.Query == "" {
			return GraphQLOperation{Type: "unknown", Name: boundedGraphQLName(value.OperationName), Introspection: false}, true
		}
		return parseGraphQLDocument(value.Query, value.OperationName), true
	}
	var raws []json.RawMessage
	if body[0] == '[' {
		if err := json.Unmarshal(body, &raws); err != nil || len(raws) == 0 || len(raws) > 20 {
			return nil, false
		}
	} else {
		raws = []json.RawMessage{append([]byte(nil), body...)}
	}
	operations := make([]GraphQLOperation, 0, len(raws))
	for _, raw := range raws {
		operation, ok := decode(raw)
		if !ok {
			return nil, false
		}
		operations = append(operations, operation)
	}
	return operations, true
}

func parseGraphQLDocument(document, requestedName string) GraphQLOperation {
	hash := sha256.Sum256([]byte(document))
	tokens := graphQLTokens(document)
	operationType := "unknown"
	name := boundedGraphQLName(requestedName)
	operationIndex := -1
	for index, token := range tokens {
		if token == "mutation" {
			operationType, operationIndex = "mutation", index
			break
		}
	}
	if operationIndex < 0 {
		for index, token := range tokens {
			if token == "subscription" {
				operationType, operationIndex = "subscription", index
				break
			}
		}
	}
	if operationIndex < 0 {
		for index, token := range tokens {
			if token == "query" {
				operationType, operationIndex = "query", index
				break
			}
		}
	}
	if operationIndex < 0 && strings.HasPrefix(strings.TrimSpace(document), "{") {
		operationType = "query"
	}
	if name == "" && operationIndex >= 0 && len(tokens) > operationIndex+1 && tokens[operationIndex+1] != "__schema" && tokens[operationIndex+1] != "__type" {
		name = boundedGraphQLName(tokens[operationIndex+1])
	}
	introspection := slices.Contains(tokens, "__schema") || slices.Contains(tokens, "__type")
	return GraphQLOperation{Type: operationType, Name: name, DocumentSHA256: hex.EncodeToString(hash[:]), Introspection: introspection}
}

func graphQLTokens(document string) []string {
	tokens := []string{}
	inString, inBlockString, escaped, inComment := false, false, false, false
	for index := 0; index < len(document); {
		if inComment {
			if document[index] == '\n' || document[index] == '\r' {
				inComment = false
			}
			index++
			continue
		}
		if inBlockString {
			if index+2 < len(document) && document[index:index+3] == "\"\"\"" {
				inBlockString = false
				index += 3
				continue
			}
			index++
			continue
		}
		if inString {
			if escaped {
				escaped = false
			} else if document[index] == '\\' {
				escaped = true
			} else if document[index] == '"' {
				inString = false
			}
			index++
			continue
		}
		if document[index] == '#' {
			inComment = true
			index++
			continue
		}
		if document[index] == '"' {
			if index+2 < len(document) && document[index:index+3] == "\"\"\"" {
				inBlockString = true
				index += 3
			} else {
				inString = true
				index++
			}
			continue
		}
		if isGraphQLNameStart(document[index]) {
			start := index
			index++
			for index < len(document) && isGraphQLNameContinue(document[index]) {
				index++
			}
			tokens = append(tokens, document[start:index])
			if len(tokens) >= 1024 {
				break
			}
			continue
		}
		index++
	}
	return tokens
}

func isGraphQLNameStart(value byte) bool {
	return value == '_' || value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z'
}

func isGraphQLNameContinue(value byte) bool {
	return isGraphQLNameStart(value) || value >= '0' && value <= '9'
}

func boundedGraphQLName(value string) string {
	if len(value) < 1 || len(value) > 128 || !isGraphQLNameStart(value[0]) {
		return ""
	}
	for index := 1; index < len(value); index++ {
		if !isGraphQLNameContinue(value[index]) {
			return ""
		}
	}
	return value
}

func pathOnly(value *url.URL) string {
	if value == nil || value.EscapedPath() == "" {
		return "/"
	}
	return value.EscapedPath()
}

type clickTarget struct {
	Count        int    `json:"count"`
	Interactable bool   `json:"interactable"`
	Disabled     bool   `json:"disabled"`
	Href         string `json:"href"`
	FormAction   string `json:"form_action"`
}

func routeKey(value *url.URL) string {
	return pathOnly(value)
}

func replayClicks(browser context.Context, base *url.URL, selectors []string) error {
	for _, selector := range selectors {
		target, err := inspectClickTarget(browser, selector)
		if err != nil {
			return fmt.Errorf("selector %q: %w", selector, err)
		}
		if err := validateClickTarget(target, base); err != nil {
			return fmt.Errorf("selector %q: %w", selector, err)
		}
		if err := chromedp.Do(browser, chromedp.Click(selector), chromedp.Sleep(100*time.Millisecond)); err != nil {
			return fmt.Errorf("selector %q click failed: %w", selector, err)
		}
	}
	return nil
}

func inspectClickTarget(browser context.Context, selector string) (clickTarget, error) {
	encoded, err := json.Marshal(selector)
	if err != nil {
		return clickTarget{}, err
	}
	expression := fmt.Sprintf(`(()=>{let nodes;try{nodes=document.querySelectorAll(%s)}catch(error){return {error:String(error),count:0,interactable:false,disabled:false,href:'',form_action:''}}if(nodes.length!==1)return {error:'',count:nodes.length,interactable:false,disabled:false,href:'',form_action:''};const e=nodes[0];const interactable=e.matches('a[href],button,input,select,textarea,[role="button"]');return {error:'',count:1,interactable,disabled:!!e.disabled||e.getAttribute('aria-disabled')==='true',href:e.href||'',form_action:e.formAction||(e.form&&e.form.action)||''}})()`, string(encoded))
	var result struct {
		clickTarget
		Error string `json:"error"`
	}
	value, err := chromedp.Run(browser, chromedp.Evaluate[struct {
		clickTarget
		Error string `json:"error"`
	}](expression))
	if err != nil {
		return clickTarget{}, err
	}
	result = value
	if result.Error != "" {
		return clickTarget{}, errors.New(result.Error)
	}
	return result.clickTarget, nil
}

func validateClickTarget(target clickTarget, base *url.URL) error {
	if target.Count != 1 {
		return fmt.Errorf("selector must match exactly one element, got %d", target.Count)
	}
	if !target.Interactable || target.Disabled {
		return errors.New("selector does not identify one enabled interactable element")
	}
	for _, raw := range []string{target.Href, target.FormAction} {
		if raw == "" {
			continue
		}
		parsed, err := url.Parse(raw)
		if err != nil {
			return errors.New("click target URL is invalid")
		}
		resolved := base.ResolveReference(parsed)
		if resolved.Scheme != base.Scheme || resolved.Host != base.Host {
			return errors.New("click target leaves the exact target origin")
		}
	}
	return nil
}

func compileFilters(includes, excludes []string) ([]*regexp.Regexp, []*regexp.Regexp, error) {
	compile := func(values []string) ([]*regexp.Regexp, error) {
		out := make([]*regexp.Regexp, 0, len(values))
		for _, value := range values {
			if len(value) > 256 {
				return nil, errors.New("discovery route filter exceeds 256 bytes")
			}
			compiled, err := regexp.Compile(value)
			if err != nil {
				return nil, fmt.Errorf("invalid discovery route filter %q: %w", value, err)
			}
			out = append(out, compiled)
		}
		return out, nil
	}
	include, err := compile(includes)
	if err != nil {
		return nil, nil, err
	}
	exclude, err := compile(excludes)
	return include, exclude, err
}

func filterAllows(path string, include, exclude []*regexp.Regexp) bool {
	for _, pattern := range exclude {
		if pattern.MatchString(path) {
			return false
		}
	}
	if len(include) == 0 {
		return true
	}
	for _, pattern := range include {
		if pattern.MatchString(path) {
			return true
		}
	}
	return false
}

func validateSuppliedRoute(route Route) error {
	if !strings.HasPrefix(route.Path, "/") || route.Path == "" {
		return errors.New("supplied route must have an absolute path")
	}
	if parsed, err := url.ParseRequestURI(route.Path); err != nil || parsed.IsAbs() || parsed.Fragment != "" {
		return fmt.Errorf("supplied route has invalid path %q", route.Path)
	}
	if !slices.Contains([]string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}, route.Method) {
		return fmt.Errorf("supplied route %s has unsupported method %q", route.Path, route.Method)
	}
	if route.EndpointType != "graphql" && len(route.Operations) > 0 {
		return fmt.Errorf("non-GraphQL route %s contains GraphQL operation metadata", route.Path)
	}
	if len(route.Operations) > maxGraphQLOperations {
		return fmt.Errorf("GraphQL route %s exceeds %d operations", route.Path, maxGraphQLOperations)
	}
	if !slices.Contains([]string{"", "sent", "blocked"}, route.RequestState) || route.RequestState == "blocked" && route.Reason == "" {
		return fmt.Errorf("supplied route %s has invalid request state metadata", route.Path)
	}
	for _, operation := range route.Operations {
		if !slices.Contains([]string{"query", "mutation", "subscription", "unknown"}, operation.Type) || !slices.Contains([]string{"sent", "blocked"}, operation.RequestState) {
			return fmt.Errorf("GraphQL route %s has invalid operation metadata", route.Path)
		}
		if operation.Name != "" && boundedGraphQLName(operation.Name) == "" {
			return fmt.Errorf("GraphQL route %s has an invalid operation name", route.Path)
		}
		if operation.DocumentSHA256 != "" && !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(operation.DocumentSHA256) {
			return fmt.Errorf("GraphQL route %s has an invalid document digest", route.Path)
		}
		if operation.RequestState == "blocked" && operation.Reason == "" {
			return fmt.Errorf("GraphQL route %s has a blocked operation without a reason", route.Path)
		}
	}
	return nil
}

func mergeRoutes(routes []Route) []Route {
	byKey := map[string]Route{}
	for _, route := range routes {
		key := route.Method + "\x00" + route.Path
		if route.StateDigest != "" {
			key += "\x00" + route.StateDigest
		}
		if previous, ok := byKey[key]; ok {
			previous.DiscoveredVia = appendUniqueStrings(previous.DiscoveredVia, route.DiscoveredVia...)
			previous.Parameters = appendUniqueStrings(previous.Parameters, route.Parameters...)
			previous.Operations = appendUniqueOperations(previous.Operations, route.Operations...)
			previous.AuthRequired = previous.AuthRequired || route.AuthRequired
			if route.EndpointType == "graphql" && len(route.Operations) > 0 {
				previous.EndpointType = "graphql"
			}
			if previous.Provenance != route.Provenance && route.Provenance != "" {
				previous.Provenance = strings.TrimPrefix(previous.Provenance+"; "+route.Provenance, "; ")
			}
			if route.RequestState == "sent" || previous.RequestState == "" {
				previous.RequestState, previous.Reason = route.RequestState, route.Reason
			}
			byKey[key] = previous
		} else {
			route.DiscoveredVia = nonNilStrings(route.DiscoveredVia)
			route.Parameters = nonNilStrings(route.Parameters)
			route.Operations = appendUniqueOperations([]GraphQLOperation{}, route.Operations...)
			byKey[key] = route
		}
	}
	out := make([]Route, 0, len(byKey))
	for _, route := range byKey {
		out = append(out, route)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path == out[j].Path {
			if out[i].Method == out[j].Method {
				return out[i].StateDigest < out[j].StateDigest
			}
			return out[i].Method < out[j].Method
		}
		return out[i].Path < out[j].Path
	})
	return out
}

func appendUniqueOperations(base []GraphQLOperation, values ...GraphQLOperation) []GraphQLOperation {
	seen := map[string]bool{}
	for _, operation := range base {
		seen[operation.Type+"\x00"+operation.Name+"\x00"+operation.DocumentSHA256+"\x00"+operation.RequestState+"\x00"+operation.Reason] = true
	}
	for _, operation := range values {
		key := operation.Type + "\x00" + operation.Name + "\x00" + operation.DocumentSHA256 + "\x00" + operation.RequestState + "\x00" + operation.Reason
		if !seen[key] {
			base = append(base, operation)
			seen[key] = true
		}
	}
	sort.Slice(base, func(i, j int) bool {
		left := base[i].Type + "\x00" + base[i].Name + "\x00" + base[i].DocumentSHA256 + "\x00" + base[i].RequestState
		right := base[j].Type + "\x00" + base[j].Name + "\x00" + base[j].DocumentSHA256 + "\x00" + base[j].RequestState
		return left < right
	})
	if len(base) > maxGraphQLOperations {
		base = base[:maxGraphQLOperations]
	}
	return base
}

func finalizeCoverage(doc *Document) {
	doc.Coverage.PlannedSelectors = len(doc.Selectors)
	for _, selector := range doc.Selectors {
		switch selector.State {
		case "bound":
			doc.Coverage.BoundSelectors++
		case "skipped":
			doc.Coverage.SkippedSelectors++
		case "untested":
			doc.Coverage.UntestedSelectors++
		default:
			doc.Coverage.UnboundSelectors++
			doc.Coverage.UntestedSelectors++
		}
	}
}

func queryParameters(value *url.URL) []string {
	out := make([]string, 0, len(value.Query()))
	for key := range value.Query() {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func appendUniqueStrings(base []string, values ...string) []string {
	seen := map[string]bool{}
	for _, value := range base {
		seen[value] = true
	}
	for _, value := range values {
		if !seen[value] {
			base = append(base, value)
			seen[value] = true
		}
	}
	return base
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

const (
	navigationRetries = 3
	// One second is the egress rate window; the margin covers clock skew
	// between the browser and the gateway.
	navigationBackoff = 1200 * time.Millisecond
)

type selectorDefinition struct {
	name  string
	match func(Route) bool
	// fallback applies only when match binds no route. It lets a scenario
	// written against conventional paths run on a target that serves the same
	// kind of content under different paths.
	fallback func(Route) bool
}

// publicReadRoute reports whether a discovered route is a public page or API
// read that the target served. Supplied routes carry no observed status.
func publicReadRoute(route Route) bool {
	if route.Method != "GET" || route.AuthRequired || route.RequestState == "blocked" {
		return false
	}
	if route.EndpointType != "document" && route.EndpointType != "api" {
		return false
	}
	return route.Status == 0 || (route.Status >= 200 && route.Status < 300)
}

func egressDenialHeader(headers map[string]any) string {
	for name, value := range headers {
		if strings.EqualFold(name, "X-BotRange-Egress-Denial") {
			return strings.TrimSpace(fmt.Sprint(value))
		}
	}
	return ""
}

func (d selectorDefinition) routes(routes []Route) []Route {
	merged := mergeRoutes(routes)
	for _, match := range []func(Route) bool{d.match, d.fallback} {
		if match == nil {
			continue
		}
		matched := []Route{}
		seen := map[string]bool{}
		for _, route := range merged {
			key := route.Method + "\x00" + route.Path
			if match(route) && !seen[key] {
				matched = append(matched, route)
				seen[key] = true
			}
		}
		if len(matched) > 0 {
			return matched
		}
	}
	return []Route{}
}

func selectorDefinitions() []selectorDefinition {
	writePath := func(prefix string) func(Route) bool {
		return func(route Route) bool {
			return strings.HasPrefix(route.Path, prefix) && slices.Contains([]string{"POST", "PUT", "PATCH", "DELETE"}, route.Method)
		}
	}
	return []selectorDefinition{
		{name: "login-form", match: writePath("/login")},
		{name: "signup-form", match: writePath("/signup")},
		{name: "public-catalog", match: func(route Route) bool {
			return route.Method == "GET" && (strings.HasPrefix(route.Path, "/catalog") || strings.HasPrefix(route.Path, "/products") || strings.HasPrefix(route.Path, "/api/products"))
		}, fallback: publicReadRoute},
		{name: "fixed-footprinting-paths", match: func(route Route) bool {
			return route.Method == "GET" && (strings.HasPrefix(route.Path, "/.env") || strings.Contains(route.Path, "swagger") || strings.Contains(route.Path, "openapi") || strings.Contains(route.Path, "backup"))
		}},
		{name: "fixed-read-only-scan-paths", match: func(route Route) bool {
			return route.Method == "GET" && (strings.HasPrefix(route.Path, "/.env") || strings.Contains(route.Path, "swagger") || strings.Contains(route.Path, "openapi") || strings.Contains(route.Path, "backup"))
		}},
		{name: "synthetic-checkout", match: writePath("/checkout")},
		{name: "synthetic-coupon", match: writePath("/coupon")},
		{name: "synthetic-inventory-reservation", match: writePath("/cart")},
		{name: "synthetic-expedite-flow", match: writePath("/expedite")},
		{name: "bounded-search", match: func(route Route) bool { return route.Method == "GET" && strings.HasPrefix(route.Path, "/search") }},
		{name: "synthetic-contact-form", match: writePath("/contact")},
		{name: "synthetic-challenge", match: writePath("/challenge")},
		{name: "authenticated-write-endpoints", match: func(route Route) bool {
			if !route.AuthRequired || route.RequestState == "blocked" || !slices.Contains([]string{"POST", "PUT", "PATCH", "DELETE"}, route.Method) {
				return false
			}
			if route.EndpointType != "graphql" {
				return true
			}
			for _, operation := range route.Operations {
				if operation.Type == "mutation" && operation.RequestState == "sent" {
					return true
				}
			}
			return false
		}},
	}
}

func matchingRoutes(routes []Route, selector string) []Route {
	for _, definition := range selectorDefinitions() {
		if definition.name == selector {
			return definition.routes(routes)
		}
	}
	return []Route{}
}

func selectorCoverage(routes []Route) []SelectorCoverage {
	out := make([]SelectorCoverage, 0, len(selectorDefinitions()))
	for _, selector := range selectorDefinitions() {
		entry := SelectorCoverage{Selector: selector.name, State: "unbound", MatchedRoutes: []string{}, Reason: "no discovered route matched; the scoring denominator must remain unchanged"}
		for _, route := range selector.routes(routes) {
			entry.MatchedRoutes = appendUniqueStrings(entry.MatchedRoutes, route.Path)
		}
		if len(entry.MatchedRoutes) > 0 {
			entry.State, entry.Reason = "bound", ""
		}
		out = append(out, entry)
	}
	return out
}

func appendUniqueHint(values []Hint, candidate Hint) []Hint {
	for _, value := range values {
		if value.Kind == candidate.Kind && value.Value == candidate.Value && value.Evidence == candidate.Evidence {
			return values
		}
	}
	return append(values, candidate)
}

func startXvfb() (*exec.Cmd, error) {
	if os.Getenv("DISPLAY") != "" {
		return nil, nil
	}
	binary, err := exec.LookPath("Xvfb")
	if err != nil {
		return nil, errors.New("headed discovery requires DISPLAY or Xvfb")
	}
	command := exec.Command(binary, ":99", "-screen", "0", "1280x720x24", "-nolisten", "tcp")
	command.Stdout, command.Stderr = os.Stderr, os.Stderr
	if err := command.Start(); err != nil {
		return nil, err
	}
	_ = os.Setenv("DISPLAY", ":99")
	return command, nil
}

func chromePath() string {
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome"} {
		if path, err := exec.LookPath(name); err == nil {
			return filepath.Clean(path)
		}
	}
	return ""
}

func Write(path string, doc Document) error {
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o640)
}
