package sitecheck

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Visitor requests pages of one site the way the Fake Chrome probe does:
// Chrome's headers and TLS handshake, with no browser behind them. Redirects
// are followed only while they stay on the site.
type Visitor struct {
	fetch  fetcher
	close  func()
	header http.Header
}

// NewChromeVisitor prepares the Chrome-like client. Call Close when done.
func NewChromeVisitor() (*Visitor, error) { return NewVisitor(ProbeChrome) }

// NewVisitor prepares a visitor that sends one probe's headers. Fake Chrome
// also sends Chrome's TLS handshake. The simple script and the fake crawlers
// use a plain HTTP client, as their probes do. Call Close when done.
func NewVisitor(probe Probe) (*Visitor, error) {
	switch probe.ID {
	case ProbeChrome.ID:
		fetch, closeFetcher, err := chromeFetcher()
		if err != nil {
			return nil, err
		}
		return &Visitor{fetch: fetch, close: closeFetcher, header: probeHeaders(probe)}, nil
	case ProbeScript.ID, ProbeGooglebot.ID, ProbeAIAgent.ID:
		return &Visitor{fetch: plainFetcher, close: func() {}, header: probeHeaders(probe)}, nil
	}
	return nil, errors.New("this probe cannot visit pages")
}

// Get requests one page. Response.URL is the page that answered.
func (v *Visitor) Get(ctx context.Context, target *url.URL) (Response, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	return follow(ctx, target, v.header, v.fetch)
}

func (v *Visitor) Close() { v.close() }

var (
	anchorPattern = regexp.MustCompile(`(?is)<a\b[^>]*?\bhref\s*=\s*["']([^"'<>\s]{1,1000})["']`)
	formPattern   = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	inputPattern  = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	attrPattern   = regexp.MustCompile(`(?is)\b(name|type|method|action|value)\s*=\s*["']([^"'<>]{0,1000})["']`)
	searchFields  = []string{"q", "s", "query", "search", "keyword", "keywords", "term"}
	// Links a reader follows lead to pages. These endings are files, and a
	// sign-out link would change the visitor's own session.
	skippedEndings = []string{".css", ".js", ".mjs", ".json", ".xml", ".rss", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico", ".pdf", ".zip", ".woff", ".woff2", ".mp4", ".mp3"}
)

func attrs(tag string) map[string]string {
	found := map[string]string{}
	for _, match := range attrPattern.FindAllStringSubmatch(tag, -1) {
		name := strings.ToLower(match[1])
		if _, seen := found[name]; !seen {
			found[name] = strings.ReplaceAll(match[2], "&amp;", "&")
		}
	}
	return found
}

// PageLinks returns up to max other pages of the same site that the served
// page links to, in the order they appear. Only links are read: no address
// is guessed.
func PageLinks(page Response, max int) []string {
	base, err := url.Parse(page.URL)
	if err != nil || max < 1 {
		return nil
	}
	links, seen := []string{}, map[string]bool{}
	for _, match := range anchorPattern.FindAllStringSubmatch(page.Body, -1) {
		link, err := base.Parse(strings.ReplaceAll(match[1], "&amp;", "&"))
		if err != nil || (link.Scheme != "http" && link.Scheme != "https") || link.User != nil || !sameDomain(base, link) {
			continue
		}
		link.Fragment = ""
		if link.Path == "" {
			link.Path = "/"
		}
		last := strings.ToLower(path.Base(link.Path))
		name := strings.NewReplacer("-", "", "_", "").Replace(strings.TrimSuffix(last, path.Ext(last)))
		if hasEnding(last, skippedEndings) || name == "logout" || name == "signout" || name == "logoff" {
			continue
		}
		address := link.String()
		if seen[address] || (link.Host == base.Host && link.Path == base.Path && link.RawQuery == base.RawQuery) {
			continue
		}
		seen[address] = true
		if links = append(links, address); len(links) == max {
			break
		}
	}
	return links
}

func hasEnding(value string, endings []string) bool {
	for _, ending := range endings {
		if strings.HasSuffix(value, ending) {
			return true
		}
	}
	return false
}

// SearchURL returns the address that searches the site for query. It uses
// the served page's own search form when the page has one that submits with
// GET to the same site. Otherwise it adds q=query to the page's address.
func SearchURL(page Response, query string) (*url.URL, error) {
	base, err := url.Parse(page.URL)
	if err != nil {
		return nil, err
	}
	for _, form := range formPattern.FindAllStringSubmatch(page.Body, -1) {
		formAttrs := attrs("<form " + form[1] + ">")
		if method := strings.ToLower(formAttrs["method"]); method != "" && method != "get" {
			continue
		}
		field, hidden := "", url.Values{}
		for _, input := range inputPattern.FindAllString(form[2], -1) {
			in := attrs(input)
			name := in["name"]
			if name == "" {
				continue
			}
			kind := strings.ToLower(in["type"])
			if kind == "hidden" {
				// A browser submits these with the search, so the visitor does too.
				hidden.Set(name, in["value"])
			} else if field == "" && (kind == "search" || slices.Contains(searchFields, strings.ToLower(name))) {
				field = name
			}
		}
		if field == "" {
			continue
		}
		target, err := base.Parse(formAttrs["action"])
		if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.User != nil || !sameDomain(base, target) {
			continue
		}
		target.Fragment = ""
		values := target.Query()
		for name, value := range hidden {
			values[name] = value
		}
		values.Set(field, query)
		target.RawQuery = values.Encode()
		return target, nil
	}
	target := *base
	target.Fragment = ""
	values := target.Query()
	values.Set("q", query)
	target.RawQuery = values.Encode()
	return &target, nil
}
