// Package sitecheck sends a small, fixed set of automated requests at one
// page of a site and reports how the site answered each kind. It needs
// nothing installed on the site and no account anywhere: the only evidence
// is the response. That makes it a quick first look, not an audit. It says
// how a site answered a handful of requests, not how well it is defended.
package sitecheck

import (
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/html"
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
	browserAPI []BrowserAPISnapshot
	Status     int
	Header     http.Header
	// Body is at most the first bodyLimit bytes of the response.
	Body string
	// URL is the page that answered, after redirects within the site.
	URL string
	// leftFor is the other site the browser was sent to, when it did not stay.
	leftFor string
	// Earlier holds the headers of the redirects that led to this response.
	Earlier []http.Header
}

const bodyLimit = 256 << 10

// challengeMarkers are strings that appear in the interstitial pages of
// common bot defenses and not in ordinary pages. A CAPTCHA widget embedded in
// a normal form does not match any of them.
var challengeMarkers = []struct {
	marker, vendor string
	// thinOnly markers also appear on ordinary pages: Imperva adds its script
	// to pages it serves, and a form with a CAPTCHA widget may ask the reader
	// to verify they are human. They mean a challenge only on a thin page.
	thinOnly bool
}{
	{"window._cf_chl_opt", "Cloudflare", false},
	{"cf-chl-", "Cloudflare", false},
	{`id="challenge-form"`, "Cloudflare", false},
	{"captcha-delivery.com", "DataDome", false},
	{"px-captcha", "HUMAN", false},
	{"access to this page has been denied", "HUMAN", false},
	{"_incapsula_resource", "Imperva", true},
	{"pardon our interruption", "Imperva", false},
	{"bm-verify", "Akamai", false},
	{"sec-if-cpt", "Akamai", false},
	{"awswafintegration", "AWS WAF", false},
	{"ips.js?", "Kasada", false},
	{"/hcdn-cgi/jschallenge", "HCDN", true},
	{"window.hashcash_config", "Hashcash", true},
	{"verify you are human", "", true},
	{"verifying you are human", "", true},
}

// thinPageBytes bounds a thin page. A challenge page is a script and a
// sentence or two; a page a site serves its visitors is much larger.
const thinPageBytes = 4096

// Some firewalls send a short refusal page with HTTP 200. Match only text
// that opens the document or a title, heading, or body; script strings and
// comments can contain the same wording on a page that was served.
var blockNotice = regexp.MustCompile(`^\s*(?:request (?:blocked|rejected)|your request (?:has been|was) blocked|the requested url was rejected|sorry, you have been blocked)\s*(?:[.!]|$)`)

func isBlockPage(body string) bool {
	if blockNotice.MatchString(body) {
		return true // A plain-text refusal has no HTML elements.
	}
	document, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return false
	}
	var visit func(*html.Node) bool
	visit = func(node *html.Node) bool {
		if node.Type == html.ElementNode {
			switch node.Data {
			case "title", "h1", "h2", "body":
				if blockNotice.MatchString(firstVisibleText(node)) {
					return true
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			if visit(child) {
				return true
			}
		}
		return false
	}
	return visit(document)
}

func firstVisibleText(node *html.Node) string {
	if node.Type == html.TextNode && strings.TrimSpace(node.Data) != "" {
		return node.Data
	}
	if node.Type == html.ElementNode {
		switch node.Data {
		case "script", "style", "template", "noscript":
			return ""
		}
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if text := firstVisibleText(child); text != "" {
			return text
		}
	}
	return ""
}

// Classify decides how the site answered and gives a short reason. It reads
// only the response: status, a few defense-specific headers, and the
// wording of challenge and block pages.
func Classify(response Response) (Outcome, string) {
	header := func(name string) string { return strings.ToLower(strings.TrimSpace(response.Header.Get(name))) }
	if header("cf-mitigated") == "challenge" {
		return Challenged, "Cloudflare challenge"
	}
	if action := header("x-amzn-waf-action"); action == "challenge" || action == "captcha" {
		return Challenged, "AWS WAF " + action
	}
	if header("x-wd-clearance") == "challenged" {
		return Challenged, "WebDecoy challenge"
	}
	if response.leftFor != "" {
		return Inconclusive, "redirected to another site (" + response.leftFor + ")"
	}
	body := strings.ToLower(response.Body)
	thin := response.Status < 200 || response.Status >= 300 || len(body) < thinPageBytes
	for _, candidate := range challengeMarkers {
		if candidate.thinOnly && !thin {
			continue
		}
		if strings.Contains(body, candidate.marker) {
			if candidate.vendor == "" {
				return Challenged, "challenge page"
			}
			return Challenged, candidate.vendor + " challenge"
		}
	}
	switch {
	case response.Status >= 200 && response.Status < 300:
		if thin && isBlockPage(body) {
			return Blocked, "block page served with " + statusReason(response.Status)
		}
		return Allowed, statusReason(response.Status)
	case response.Status == http.StatusForbidden, response.Status == http.StatusTooManyRequests, response.Status == http.StatusNotAcceptable, response.Status == http.StatusUnavailableForLegalReasons:
		return Blocked, statusReason(response.Status)
	case response.Status == http.StatusUnauthorized, response.Status == http.StatusNotFound, response.Status == http.StatusGone, response.Status == http.StatusMethodNotAllowed, response.Status == http.StatusBadRequest:
		// The application answered. A bot defense in front of it would have
		// refused the request before the application could say this.
		return Allowed, statusReason(response.Status) + ", not blocked"
	case response.Status >= 300 && response.Status < 400:
		if destination, err := url.Parse(response.Header.Get("Location")); err == nil && destination.Hostname() != "" {
			return Inconclusive, "redirected to another site (" + destination.Hostname() + ")"
		}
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
	case strings.Contains(server, "awselb") || header.Get("X-Amzn-Waf-Action") != "" || hasCookie(header, "awsalb"):
		return "Amazon Web Services"
	case header.Get("X-Served-By") != "" && strings.Contains(strings.ToLower(header.Get("Via")), "varnish"):
		return "Fastly"
	case strings.Contains(server, "akamai") || header.Get("X-Akamai-Transformed") != "" || header.Get("Akamai-Grn") != "":
		return "Akamai"
	case header.Get("X-Datadome") != "" || header.Get("X-Dd-B") != "":
		return "DataDome"
	case header.Get("X-Iinfo") != "" || strings.Contains(strings.ToLower(header.Get("X-Cdn")), "imperva"):
		return "Imperva"
	}
	return ""
}

// defenseEvidence lists what identifies a bot defense in a response: a
// header it adds, a cookie it sets, or a script or page of its own.
var defenseEvidence = []struct {
	vendor  string
	headers []string
	cookies []string
	body    []string
}{
	{"AWS WAF", []string{"X-Amzn-Waf-Action"}, []string{"aws-waf-token"}, []string{"awswafintegration", "awswaf.com/"}},
	{"Cloudflare", []string{"Cf-Mitigated"}, []string{"__cf_bm", "cf_clearance"}, []string{"window._cf_chl_opt", "cf-chl-", "challenges.cloudflare.com/cdn-cgi/challenge-platform"}},
	{"DataDome", []string{"X-Datadome", "X-Datadome-Cid", "X-Dd-B"}, []string{"datadome"}, []string{"captcha-delivery.com", "js.datadome.co"}},
	{"Akamai", nil, []string{"_abck", "bm_sz", "ak_bmsc"}, []string{"bm-verify", "sec-if-cpt", "errors.edgesuite.net", "errors&#46;edgesuite&#46;net"}},
	{"HUMAN", nil, []string{"_px3", "_pxhd", "_pxvid"}, []string{"px-captcha", "/px/client/main.min.js", "px-cloud.net", "px-cdn.net", "window._pxappid"}},
	{"Imperva", []string{"X-Iinfo"}, []string{"incap_ses_", "visid_incap_", "reese84"}, []string{"_incapsula_resource"}},
	{"Kasada", []string{"X-Kpsdk-Ct", "X-Kpsdk-Cd", "X-Kpsdk-R", "X-Kpsdk-V"}, []string{"kp_uidz"}, []string{"ips.js?"}},
	{"HCDN", nil, nil, []string{"/hcdn-cgi/jschallenge"}},
	{"Hashcash", nil, nil, []string{"window.hashcash_config"}},
	{"WebDecoy", []string{"X-Wd-Clearance"}, nil, []string{"cdn.webdecoy.com/bot-detection/"}},
}

// kasadaScript matches the address Kasada serves its scripts from: two
// identifiers and then p.js, which it adds to pages it lets through, or
// ips.js, which is its challenge.
var kasadaScript = regexp.MustCompile(`/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/(?:p|ips)\.js`)

// DefensesSeen names the bot defenses a response shows evidence of, the
// redirects that led to it included. A site can run more than one: the first
// to answer is not the only one there. Evidence that a defense is present
// says nothing about how it treated the request.
func DefensesSeen(response Response) []string {
	headers := append(append([]http.Header{}, response.Earlier...), response.Header)
	body := strings.ToLower(response.Body)
	seen := []string{}
	for _, candidate := range defenseEvidence {
		found := false
		for _, header := range headers {
			for _, name := range candidate.headers {
				found = found || header.Get(name) != ""
			}
			for _, cookie := range candidate.cookies {
				found = found || hasCookie(header, cookie)
			}
		}
		for _, marker := range candidate.body {
			found = found || strings.Contains(body, marker)
		}
		if candidate.vendor == "Kasada" {
			found = found || kasadaScript.MatchString(body)
		}
		if found {
			seen = append(seen, candidate.vendor)
		}
	}
	return seen
}

// hasCookie reports whether the response sets a cookie whose name starts
// with prefix, ignoring case.
func hasCookie(header http.Header, prefix string) bool {
	for _, value := range header.Values("Set-Cookie") {
		// A browser reports several Set-Cookie headers as one value, a line each.
		for _, cookie := range strings.Split(value, "\n") {
			name, _, _ := strings.Cut(cookie, "=")
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), strings.ToLower(prefix)) {
				return true
			}
		}
	}
	return false
}
