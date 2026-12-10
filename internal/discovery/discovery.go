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
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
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
}

type Input struct {
	TargetURL      string  `json:"target_url"`
	OutputOrigin   string  `json:"output_origin"`
	ProxyURL       string  `json:"proxy_url"`
	CellID         string  `json:"cell_id"`
	Options        Options `json:"options"`
	SuppliedRoutes []Route `json:"supplied_routes"`
	SuppliedOnly   bool    `json:"supplied_only"`
}

type Route struct {
	Path          string   `json:"path"`
	Method        string   `json:"method"`
	AuthRequired  bool     `json:"auth_required"`
	EndpointType  string   `json:"endpoint_type"`
	Provenance    string   `json:"provenance"`
	Confidence    string   `json:"confidence"`
	Status        int      `json:"status"`
	StateDigest   string   `json:"state_digest,omitempty"`
	DiscoveredVia []string `json:"discovered_via"`
	Parameters    []string `json:"parameters"`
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
	include, exclude, err := compileFilters(input.Options.Include, input.Options.Exclude)
	if err != nil {
		return Document{}, err
	}
	base, err := url.Parse(input.TargetURL)
	if err != nil || base.Scheme != "http" || base.Host == "" {
		return Document{}, errors.New("isolated discovery target must be an internal HTTP URL")
	}
	outputOrigin, err := url.Parse(input.OutputOrigin)
	if err != nil || outputOrigin.Host == "" {
		return Document{}, errors.New("output origin is invalid")
	}
	ctx, cancelTimeout := context.WithTimeout(parent, input.Options.Timeout)
	defer cancelTimeout()
	doc := Document{Schema: Schema, CreatedAt: time.Now().UTC(), TargetOrigin: outputOrigin.Scheme + "://" + outputOrigin.Host, NonScoring: true, Options: input.Options, Routes: []Route{}, Hints: []Hint{}, Failures: []string{}, Limitations: []string{"Discovery is non-scoring and cannot reduce the planned scoring denominator.", "Observe posture follows same-origin GET links only. Higher-posture clicks require exact operator selectors and remain bounded by the egress gateway.", "State identity combines URL, a privacy-preserving DOM structure digest, and interactable-element structure.", "Defense hints are evidence-backed candidates, not detector facts."}}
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
		response, navigateErr := chromedp.RunResponse(browser, chromedp.Navigate(item.URL))
		status := 0
		if response != nil {
			status = int(response.Status)
		}
		if navigateErr != nil {
			doc.Failures = append(doc.Failures, requestedKey+": "+navigateErr.Error())
			continue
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
			if item.Depth >= input.Options.MaxDepth || children >= input.Options.MaxChildren {
				break
			}
			resourceURL, resourceErr := url.Parse(resource.Name)
			if resourceErr != nil || resourceURL.Scheme != base.Scheme || resourceURL.Host != base.Host {
				continue
			}
			if strings.Contains(resourceURL.Path, "botd") {
				doc.Hints = appendUniqueHint(doc.Hints, Hint{Kind: "bot-defense", Value: "BotD script", Evidence: resourceURL.Path, Confidence: "medium"})
			}
			if resource.Initiator == "fetch" || resource.Initiator == "xmlhttprequest" {
				queue = append(queue, queued{URL: resourceURL.String(), Via: resource.Initiator + " on " + key, Depth: item.Depth + 1})
				children++
			}
		}
	}
	doc.Routes = mergeRoutes(doc.Routes)
	doc.Selectors = selectorCoverage(doc.Routes)
	finalizeCoverage(&doc)
	return doc, nil
}

type clickTarget struct {
	Count        int    `json:"count"`
	Interactable bool   `json:"interactable"`
	Disabled     bool   `json:"disabled"`
	Href         string `json:"href"`
	FormAction   string `json:"form_action"`
}

func routeKey(value *url.URL) string {
	key := value.EscapedPath()
	if key == "" {
		key = "/"
	}
	if value.RawQuery != "" {
		key += "?" + value.RawQuery
	}
	return key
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
			if previous.Provenance != route.Provenance && route.Provenance != "" {
				previous.Provenance = strings.TrimPrefix(previous.Provenance+"; "+route.Provenance, "; ")
			}
			byKey[key] = previous
		} else {
			route.DiscoveredVia = nonNilStrings(route.DiscoveredVia)
			route.Parameters = nonNilStrings(route.Parameters)
			byKey[key] = route
		}
	}
	out := make([]Route, 0, len(byKey))
	for _, route := range byKey {
		out = append(out, route)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path == out[j].Path {
			return out[i].Method < out[j].Method
		}
		return out[i].Path < out[j].Path
	})
	return out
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

type selectorDefinition struct {
	name  string
	match func(Route) bool
}

func selectorDefinitions() []selectorDefinition {
	writePath := func(prefix string) func(Route) bool {
		return func(route Route) bool {
			return strings.HasPrefix(route.Path, prefix) && slices.Contains([]string{"POST", "PUT", "PATCH", "DELETE"}, route.Method)
		}
	}
	return []selectorDefinition{
		{"login-form", writePath("/login")},
		{"signup-form", writePath("/signup")},
		{"public-catalog", func(route Route) bool {
			return route.Method == "GET" && (strings.HasPrefix(route.Path, "/catalog") || strings.HasPrefix(route.Path, "/products") || strings.HasPrefix(route.Path, "/api/products"))
		}},
		{"fixed-footprinting-paths", func(route Route) bool {
			return route.Method == "GET" && (strings.HasPrefix(route.Path, "/.env") || strings.Contains(route.Path, "swagger") || strings.Contains(route.Path, "openapi") || strings.Contains(route.Path, "backup"))
		}},
		{"fixed-read-only-scan-paths", func(route Route) bool {
			return route.Method == "GET" && (strings.HasPrefix(route.Path, "/.env") || strings.Contains(route.Path, "swagger") || strings.Contains(route.Path, "openapi") || strings.Contains(route.Path, "backup"))
		}},
		{"synthetic-checkout", writePath("/checkout")},
		{"synthetic-coupon", writePath("/coupon")},
		{"synthetic-inventory-reservation", writePath("/cart")},
		{"synthetic-expedite-flow", writePath("/expedite")},
		{"bounded-search", func(route Route) bool { return route.Method == "GET" && strings.HasPrefix(route.Path, "/search") }},
		{"synthetic-contact-form", writePath("/contact")},
		{"authenticated-write-endpoints", func(route Route) bool {
			return route.AuthRequired && slices.Contains([]string{"POST", "PUT", "PATCH", "DELETE"}, route.Method)
		}},
	}
}

func matchingRoutes(routes []Route, selector string) []Route {
	for _, definition := range selectorDefinitions() {
		if definition.name != selector {
			continue
		}
		matched := []Route{}
		seen := map[string]bool{}
		for _, route := range mergeRoutes(routes) {
			key := route.Method + "\x00" + route.Path
			if definition.match(route) && !seen[key] {
				matched = append(matched, route)
				seen[key] = true
			}
		}
		return matched
	}
	return []Route{}
}

func selectorCoverage(routes []Route) []SelectorCoverage {
	out := make([]SelectorCoverage, 0, len(selectorDefinitions()))
	for _, selector := range selectorDefinitions() {
		entry := SelectorCoverage{Selector: selector.name, State: "unbound", MatchedRoutes: []string{}, Reason: "no discovered route matched; the scoring denominator must remain unchanged"}
		for _, route := range mergeRoutes(routes) {
			if selector.match(route) {
				entry.MatchedRoutes = appendUniqueStrings(entry.MatchedRoutes, route.Path)
			}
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
