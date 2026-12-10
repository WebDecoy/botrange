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
	"sort"
	"strings"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

const Schema = "discovery.v1"

type Options struct {
	MaxDepth    int           `json:"max_depth"`
	MaxRoutes   int           `json:"max_routes"`
	MaxChildren int           `json:"max_children_per_state"`
	Timeout     time.Duration `json:"timeout"`
}

type Input struct {
	TargetURL    string  `json:"target_url"`
	OutputOrigin string  `json:"output_origin"`
	ProxyURL     string  `json:"proxy_url"`
	CellID       string  `json:"cell_id"`
	Options      Options `json:"options"`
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
}

type pageData struct {
	Links     []string `json:"links"`
	Resources []struct {
		Name      string `json:"name"`
		Initiator string `json:"initiator"`
	} `json:"resources"`
	Structure string `json:"structure"`
}

type queued struct {
	URL, Via string
	Depth    int
}

func Crawl(parent context.Context, input Input) (Document, error) {
	if input.Options.MaxDepth < 0 || input.Options.MaxDepth > 4 || input.Options.MaxRoutes < 1 || input.Options.MaxRoutes > 100 || input.Options.MaxChildren < 1 || input.Options.MaxChildren > 50 || input.Options.Timeout <= 0 || input.Options.Timeout > 2*time.Minute {
		return Document{}, errors.New("discovery options exceed compiled limits")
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
	doc := Document{Schema: Schema, CreatedAt: time.Now().UTC(), TargetOrigin: outputOrigin.Scheme + "://" + outputOrigin.Host, NonScoring: true, Options: input.Options, Routes: []Route{}, Hints: []Hint{}, Failures: []string{}, Limitations: []string{"Discovery is non-scoring and cannot reduce the planned scoring denominator.", "Observe-mode discovery follows same-origin GET links only and never submits forms or clicks mutation-capable controls.", "Defense hints are evidence-backed candidates, not detector facts."}}
	queue := []queued{{URL: input.TargetURL + "/", Via: "entry-point", Depth: 0}}
	seen := map[string]bool{}
	for len(queue) > 0 && len(doc.Routes) < input.Options.MaxRoutes {
		item := queue[0]
		queue = queue[1:]
		parsed, parseErr := url.Parse(item.URL)
		if parseErr != nil || parsed.Scheme != base.Scheme || parsed.Host != base.Host {
			continue
		}
		key := parsed.EscapedPath()
		if key == "" {
			key = "/"
		}
		if parsed.RawQuery != "" {
			key += "?" + parsed.RawQuery
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		response, navigateErr := chromedp.RunResponse(browser, chromedp.Navigate(item.URL))
		status := 0
		if response != nil {
			status = int(response.Status)
		}
		if navigateErr != nil {
			doc.Failures = append(doc.Failures, key+": "+navigateErr.Error())
		}
		var data pageData
		expression := `(()=>({links:Array.from(document.querySelectorAll('a[href]')).map(a=>a.href),resources:performance.getEntriesByType('resource').map(r=>({name:r.name,initiator:r.initiatorType})),structure:Array.from(document.querySelectorAll('*')).slice(0,2000).map(e=>e.tagName+'#'+(e.id||'')+'.'+Array.from(e.classList||[]).sort().join('.')).join('|')}))()`
		if result, evalErr := chromedp.Run(browser, chromedp.Evaluate[pageData](expression)); evalErr == nil {
			data = result
		} else {
			doc.Failures = append(doc.Failures, key+": DOM inspection unavailable: "+evalErr.Error())
		}
		digest := sha256.Sum256([]byte(data.Structure))
		typeName := "document"
		if strings.HasPrefix(parsed.Path, "/api/") {
			typeName = "api"
		}
		doc.Routes = append(doc.Routes, Route{Path: key, Method: http.MethodGet, AuthRequired: status == http.StatusUnauthorized || status == http.StatusForbidden, EndpointType: typeName, Provenance: "headed Chromium navigation", Confidence: "high", Status: status, StateDigest: hex.EncodeToString(digest[:]), DiscoveredVia: []string{item.Via}})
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
		}
		for _, resource := range data.Resources {
			resourceURL, resourceErr := url.Parse(resource.Name)
			if resourceErr != nil || resourceURL.Scheme != base.Scheme || resourceURL.Host != base.Host {
				continue
			}
			if strings.Contains(resourceURL.Path, "botd") {
				doc.Hints = appendUniqueHint(doc.Hints, Hint{Kind: "bot-defense", Value: "BotD script", Evidence: resourceURL.Path, Confidence: "medium"})
			}
			if resource.Initiator == "fetch" || resource.Initiator == "xmlhttprequest" {
				queue = append(queue, queued{URL: resourceURL.String(), Via: resource.Initiator + " on " + key, Depth: item.Depth + 1})
			}
		}
	}
	sort.Slice(doc.Routes, func(i, j int) bool { return doc.Routes[i].Path < doc.Routes[j].Path })
	doc.Selectors = selectorCoverage(doc.Routes)
	return doc, nil
}

func selectorCoverage(routes []Route) []SelectorCoverage {
	selectors := []struct {
		name  string
		match func(string) bool
	}{{"login-form", func(path string) bool { return strings.HasPrefix(path, "/login") }}, {"public-catalog", func(path string) bool {
		return strings.HasPrefix(path, "/catalog") || strings.HasPrefix(path, "/products") || strings.HasPrefix(path, "/api/products")
	}}, {"fixed-footprinting-paths", func(path string) bool {
		return strings.HasPrefix(path, "/.env") || strings.Contains(path, "swagger") || strings.Contains(path, "openapi") || strings.Contains(path, "backup")
	}}}
	out := make([]SelectorCoverage, 0, len(selectors))
	for _, selector := range selectors {
		entry := SelectorCoverage{Selector: selector.name, State: "unbound", MatchedRoutes: []string{}, Reason: "no discovered route matched; the scoring denominator must remain unchanged"}
		for _, route := range routes {
			if selector.match(route.Path) {
				entry.MatchedRoutes = append(entry.MatchedRoutes, route.Path)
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
