package sitecheck

import (
	"net/url"
	"regexp"
	"strings"
)

// Page is a page the checked page links to that automated visitors go after.
type Page struct {
	URL string `json:"url"`
	// Kind is "sign-in", "sign-up", "checkout", "search" or "account".
	Kind string `json:"kind"`
}

// pageKinds are in the order they are preferred when only a few are checked.
// A link matches when the last part of its path, with separators and a file
// extension removed, is one of the names.
var pageKinds = []struct {
	kind  string
	names []string
}{
	{"sign-in", []string{"login", "signin", "logon", "wplogin"}},
	{"sign-up", []string{"signup", "register", "registration", "createaccount"}},
	{"checkout", []string{"checkout", "cart", "basket"}},
	{"search", []string{"search"}},
	{"account", []string{"account", "myaccount"}},
}

var linkPattern = regexp.MustCompile(`(?i)\b(?:href|action)\s*=\s*["']([^"'<>\s]{1,1000})["']`)

// LinkedPages returns up to max pages of the kinds bots go after that the
// served page links to, one per kind. Only links are read: no address is
// guessed, so a site that links none of them yields none.
func (r Result) LinkedPages(max int) []Page {
	base, err := url.Parse(r.Target)
	if err != nil || max < 1 {
		return nil
	}
	found := map[string]string{}
	for _, body := range r.bodies {
		for _, match := range linkPattern.FindAllStringSubmatch(body, -1) {
			link, err := base.Parse(strings.ReplaceAll(match[1], "&amp;", "&"))
			if err != nil || (link.Scheme != "http" && link.Scheme != "https") || link.User != nil || !sameDomain(base, link) {
				continue
			}
			link.Fragment = ""
			if link.Path == "" {
				link.Path = "/"
			}
			kind := pageKind(link.Path)
			if kind == "" || found[kind] != "" || (link.Host == base.Host && link.Path == base.Path) {
				continue
			}
			found[kind] = link.String()
		}
	}
	pages := []Page{}
	for _, candidate := range pageKinds {
		if address := found[candidate.kind]; address != "" && len(pages) < max {
			pages = append(pages, Page{URL: address, Kind: candidate.kind})
		}
	}
	return pages
}

func pageKind(path string) string {
	parts := strings.Split(strings.Trim(strings.ToLower(path), "/"), "/")
	last := parts[len(parts)-1]
	if dot := strings.LastIndex(last, "."); dot > 0 {
		last = last[:dot]
	}
	last = strings.NewReplacer("-", "", "_", "").Replace(last)
	for _, candidate := range pageKinds {
		for _, name := range candidate.names {
			if last == name {
				return candidate.kind
			}
		}
	}
	return ""
}

// sameDomain reports whether link is on the checked site's host or on a
// subdomain of its domain, such as app.example.com for www.example.com.
func sameDomain(base, link *url.URL) bool {
	domain := strings.TrimPrefix(strings.ToLower(base.Hostname()), "www.")
	host := strings.ToLower(link.Hostname())
	return host == domain || strings.HasSuffix(host, "."+domain)
}
