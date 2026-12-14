// Package sitecheck sends a small, fixed set of automated requests at one
// page of a site and reports how the site answered each kind. It needs
// nothing installed on the site and no account anywhere: the only evidence
// is the response. That makes it a quick first look, not an audit. It says
// how a site answered a handful of requests, not how well it is defended.
package sitecheck

import (
	"net/http"
	"strconv"
	"strings"
)

// Outcome is how the site answered one request.
type Outcome string

const (
	// Allowed means the request got through to the site: it served the page,
	// or the application itself answered (for example with 404 or 401).
	Allowed Outcome = "allowed"
	// Challenged means the site answered with a CAPTCHA or a browser
	// challenge instead of the page.
	Challenged Outcome = "challenged"
	// Blocked means the site refused the request.
	Blocked Outcome = "blocked"
	// Inconclusive means the answer says nothing about bot handling: the
	// request failed, the server errored, or the site redirected elsewhere.
	Inconclusive Outcome = "inconclusive"
)

// Response is what a probe observed, reduced to what classification reads.
type Response struct {
	Status int
	Header http.Header
	// Body is at most the first bodyLimit bytes of the response.
	Body string
}

const bodyLimit = 256 << 10

// challengeMarkers are strings that appear in the interstitial pages of
// common bot defenses and not in ordinary pages. A CAPTCHA widget embedded in
// a normal form does not match any of them.
var challengeMarkers = []struct{ marker, vendor string }{
	{"window._cf_chl_opt", "Cloudflare"},
	{"cf-chl-", "Cloudflare"},
	{`id="challenge-form"`, "Cloudflare"},
	{"captcha-delivery.com", "DataDome"},
	{"px-captcha", "HUMAN"},
	{"access to this page has been denied", "HUMAN"},
	{"_incapsula_resource", "Imperva"},
	{"pardon our interruption", "Imperva"},
	{"bm-verify", "Akamai"},
	{"sec-if-cpt", "Akamai"},
	{"awswafintegration", "AWS WAF"},
	{"ips.js?", "Kasada"},
	{"verify you are human", ""},
	{"verifying you are human", ""},
}

// Classify decides how the site answered and gives a short reason. It reads
// only the response: status, a few defense-specific headers, and challenge
// page markers.
func Classify(response Response) (Outcome, string) {
	header := func(name string) string { return strings.ToLower(strings.TrimSpace(response.Header.Get(name))) }
	if header("cf-mitigated") == "challenge" {
		return Challenged, "Cloudflare challenge"
	}
	if action := header("x-amzn-waf-action"); action == "challenge" || action == "captcha" {
		return Challenged, "AWS WAF " + action
	}
	body := strings.ToLower(response.Body)
	for _, candidate := range challengeMarkers {
		if strings.Contains(body, candidate.marker) {
			if candidate.vendor == "" {
				return Challenged, "challenge page"
			}
			return Challenged, candidate.vendor + " challenge"
		}
	}
	switch {
	case response.Status >= 200 && response.Status < 300:
		return Allowed, statusReason(response.Status)
	case response.Status == http.StatusForbidden, response.Status == http.StatusTooManyRequests, response.Status == http.StatusNotAcceptable, response.Status == http.StatusUnavailableForLegalReasons:
		return Blocked, statusReason(response.Status)
	case response.Status == http.StatusUnauthorized, response.Status == http.StatusNotFound, response.Status == http.StatusGone, response.Status == http.StatusMethodNotAllowed, response.Status == http.StatusBadRequest:
		// The application answered. A bot defense in front of it would have
		// refused the request before the application could say this.
		return Allowed, statusReason(response.Status) + ", not blocked"
	case response.Status >= 300 && response.Status < 400:
		return Inconclusive, "redirected away from the site"
	case response.Status >= 500:
		return Inconclusive, "the server errored (" + statusReason(response.Status) + ")"
	default:
		return Inconclusive, statusReason(response.Status)
	}
}

func statusReason(status int) string {
	if text := http.StatusText(status); text != "" {
		return "HTTP " + strconv.Itoa(status) + " " + text
	}
	return "HTTP " + strconv.Itoa(status)
}

// EdgeHint names the network in front of the site when a response header
// identifies it. It is a hint for the reader, not a detector result.
func EdgeHint(header http.Header) string {
	server := strings.ToLower(header.Get("Server"))
	switch {
	case header.Get("CF-Ray") != "" || strings.Contains(server, "cloudflare"):
		return "Cloudflare"
	case header.Get("X-Amz-Cf-Id") != "" || strings.Contains(server, "cloudfront"):
		return "Amazon CloudFront"
	case header.Get("X-Vercel-Id") != "" || strings.Contains(server, "vercel"):
		return "Vercel"
	case header.Get("X-Nf-Request-Id") != "" || strings.Contains(server, "netlify"):
		return "Netlify"
	case header.Get("X-Served-By") != "" && strings.Contains(strings.ToLower(header.Get("Via")), "varnish"):
		return "Fastly"
	case strings.Contains(server, "akamai") || header.Get("X-Akamai-Transformed") != "":
		return "Akamai"
	case header.Get("X-Datadome") != "" || header.Get("X-Dd-B") != "":
		return "DataDome"
	case header.Get("X-Iinfo") != "" || strings.Contains(strings.ToLower(header.Get("X-Cdn")), "imperva"):
		return "Imperva"
	}
	return ""
}
