package sitecheck

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
	"golang.org/x/net/publicsuffix"
)

// Probe is one kind of automated visitor.
type Probe struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

// The five probes, from the least to the most effort an operator would spend.
var (
	ProbeScript    = Probe{ID: "script", Name: "Simple script", Description: "a plain HTTP client that says it is curl"}
	ProbeChrome    = Probe{ID: "fake-chrome", Name: "Fake Chrome", Description: "an HTTP client with Chrome's headers and TLS handshake, and no browser behind it"}
	ProbeGooglebot = Probe{ID: "fake-googlebot", Name: "Fake Googlebot", Description: "a request that claims to be Googlebot from an address Google does not own"}
	ProbeAIAgent   = Probe{ID: "fake-ai-agent", Name: "Fake AI agent", Description: "a request that claims to be ChatGPT's browsing agent from an address OpenAI does not own"}
	ProbeBrowser   = Probe{ID: "automated-browser", Name: "Automated browser", Description: "real Chrome driven by automation, with the usual automation markers hidden"}
)

// Probes lists every probe in report order.
var Probes = []Probe{ProbeScript, ProbeChrome, ProbeGooglebot, ProbeAIAgent, ProbeBrowser}

const (
	chromeUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
	maxRedirects    = 5
	requestTimeout  = 20 * time.Second
	reachTimeout    = 8 * time.Second
)

func probeHeaders(probe Probe) http.Header {
	header := http.Header{}
	switch probe.ID {
	case ProbeScript.ID:
		header.Set("User-Agent", "curl/8.7.1")
		header.Set("Accept", "*/*")
	case ProbeGooglebot.ID:
		header.Set("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
		header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	case ProbeAIAgent.ID:
		header.Set("User-Agent", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot")
		header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	case ProbeChrome.ID:
		header.Set("User-Agent", chromeUserAgent)
		header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8")
		header.Set("Accept-Language", "en-US,en;q=0.9")
		header.Set("Sec-Ch-Ua", `"Chromium";v="150", "Google Chrome";v="150", "Not?A_Brand";v="99"`)
		header.Set("Sec-Ch-Ua-Mobile", "?0")
		header.Set("Sec-Ch-Ua-Platform", `"macOS"`)
		header.Set("Sec-Fetch-Dest", "document")
		header.Set("Sec-Fetch-Mode", "navigate")
		header.Set("Sec-Fetch-Site", "none")
		header.Set("Sec-Fetch-User", "?1")
		header.Set("Upgrade-Insecure-Requests", "1")
	}
	return header
}

// Attempt is one request and how the site answered it.
type Attempt struct {
	BrowserAPI []BrowserAPISnapshot `json:"browser_api_interactions,omitempty"`
	Outcome    Outcome              `json:"outcome"`
	Reason     string               `json:"reason"`
	Status     int                  `json:"status,omitempty"`
	// timedOut marks a request that got no answer before the deadline.
	timedOut bool
}

// ProbeResult is every attempt one probe made.
type ProbeResult struct {
	Probe    Probe     `json:"probe"`
	Attempts []Attempt `json:"attempts"`
	// Skipped explains why the probe did not run. Attempts is then empty.
	Skipped string `json:"skipped,omitempty"`
}

// GotThrough counts the attempts the site served.
func (r ProbeResult) GotThrough() int {
	count := 0
	for _, attempt := range r.Attempts {
		if attempt.Outcome == Allowed {
			count++
		}
	}
	return count
}

// Conclusive counts the attempts that say something about bot handling.
func (r ProbeResult) Conclusive() int {
	count := 0
	for _, attempt := range r.Attempts {
		if attempt.Outcome != Inconclusive {
			count++
		}
	}
	return count
}

// Summary is the most common answer among a probe's attempts.
func (r ProbeResult) Summary() string {
	if r.Skipped != "" {
		return "not run: " + r.Skipped
	}
	counts := map[string]int{}
	order := []string{}
	for _, attempt := range r.Attempts {
		label := string(attempt.Outcome) + " (" + attempt.Reason + ")"
		if counts[label] == 0 {
			order = append(order, label)
		}
		counts[label]++
	}
	best := ""
	for _, label := range order {
		if counts[label] > counts[best] {
			best = label
		}
	}
	return best
}

// Exposure values. A check of one page ends in exactly one of them.
const (
	// Exposed: every visitor that ran got through every time it got an answer.
	Exposed = "exposed"
	// Partial: some visitors got through and others were stopped or gave no
	// clear answer.
	Partial = "partial"
	// Protected: every visitor that ran was challenged or blocked.
	Protected = "protected"
	// InconclusiveExposure: no answer said anything about bot handling.
	InconclusiveExposure = "inconclusive"
	// NoPage: every visitor was told the page does not exist, so there is
	// nothing at this address to protect.
	NoPage = "no-page"
	// Unreachable: the host did not accept a connection, so nothing was sent.
	Unreachable = "unreachable"
)

// Result is the check of one page.
type Result struct {
	Target string `json:"target"`
	// Page says what kind of page this is when the check found it linked
	// from the page it was asked for, for example "sign-in".
	Page string `json:"page,omitempty"`
	// Answered is the page that answered when redirects within the site led
	// somewhere other than Target. It is empty otherwise.
	Answered string `json:"answered,omitempty"`
	Edge     string `json:"edge,omitempty"`
	// Defenses names every bot defense the responses showed evidence of. The
	// first to answer is not the only one a site may run.
	Defenses []string      `json:"defenses,omitempty"`
	Probes   []ProbeResult `json:"probes"`
	// Exposure is one of the exposure values above.
	Exposure string `json:"exposure"`
	// Reason says why the host is unreachable. It is empty otherwise.
	Reason string `json:"reason,omitempty"`
	// bodies holds the pages that were served, for finding linked pages.
	bodies []string
}

// Tally counts the kinds of visitor that ran by how the site treated them:
// got through at least once, were stopped every time, or got no clear answer.
func (r Result) Tally() (ran, through, stopped, unclear int) {
	for _, probe := range r.Probes {
		if probe.Skipped != "" {
			continue
		}
		ran++
		switch {
		case probe.Conclusive() == 0:
			unclear++
		case probe.GotThrough() > 0:
			through++
		default:
			stopped++
		}
	}
	return ran, through, stopped, unclear
}

func exposure(result Result) string {
	ran, through, stopped, unclear := result.Tally()
	switch {
	case ran == 0 || unclear == ran:
		return InconclusiveExposure
	case stopped == ran:
		return Protected
	case through != ran:
		return Partial
	}
	everyTime, missing := true, true
	for _, probe := range result.Probes {
		if probe.Skipped != "" {
			continue
		}
		if probe.GotThrough() != probe.Conclusive() {
			everyTime = false
		}
		for _, attempt := range probe.Attempts {
			if attempt.Outcome == Allowed && attempt.Status != http.StatusNotFound && attempt.Status != http.StatusGone {
				missing = false
			}
		}
	}
	switch {
	case !everyTime:
		return Partial
	case missing:
		return NoPage
	default:
		return Exposed
	}
}

// markStalled reads a timeout as the site's answer when it was selective. A
// site that answers some HTTP visitors and leaves others waiting until they
// give up is holding those visitors, which is a way of refusing them. When
// no HTTP visitor was answered, a timeout stays a failed request.
func markStalled(results []ProbeResult) {
	answered := false
	for _, result := range results {
		if result.Probe.ID == ProbeBrowser.ID {
			continue
		}
		for _, attempt := range result.Attempts {
			answered = answered || attempt.Status != 0
		}
	}
	if !answered {
		return
	}
	for _, result := range results {
		if result.Probe.ID == ProbeBrowser.ID {
			continue
		}
		for index, attempt := range result.Attempts {
			if attempt.timedOut {
				result.Attempts[index].Outcome = Blocked
				result.Attempts[index].Reason = fmt.Sprintf("stalled: no answer in %s while other visitors were answered", requestTimeout)
			}
		}
	}
}

func isTimeout(err error) bool {
	var network net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &network) && network.Timeout())
}

// observed is what one stream of visitors learned about the site besides
// each attempt's outcome.
type observed struct {
	edge, answered, body string
	defenses             []string
}

// Served reports whether any visitor was served a page, which is what
// LinkedPages reads.
func (r Result) Served() bool { return len(r.bodies) > 0 }

// Reachable reports whether the page's host accepts a connection, and for
// https completes a TLS handshake for that name. It sends no HTTP request.
func Reachable(ctx context.Context, target *url.URL) error {
	port := target.Port()
	if port == "" {
		port = "80"
		if target.Scheme == "https" {
			port = "443"
		}
	}
	ctx, cancel := context.WithTimeout(ctx, reachTimeout)
	defer cancel()
	address := net.JoinHostPort(target.Hostname(), port)
	dialer := &net.Dialer{}
	if target.Scheme != "https" {
		connection, err := dialer.DialContext(ctx, "tcp", address)
		if err != nil {
			return err
		}
		return connection.Close()
	}
	connection, err := (&tls.Dialer{NetDialer: dialer, Config: &tls.Config{ServerName: target.Hostname(), MinVersion: tls.VersionTLS12}}).DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	return connection.Close()
}

// Options bound a check.
type Options struct {
	// Requests is how many times each probe asks for the page (1 to 5).
	Requests int
	// Pause is the wait between requests, so the check never bursts.
	Pause time.Duration
	// Browser runs the automated-browser probe. Nil skips it with the reason
	// in BrowserSkipped.
	Browser        BrowserProbe
	BrowserSkipped string
}

// BrowserProbe loads a page in an automated browser and reports the answer.
type BrowserProbe func(ctx context.Context, target string) (Response, error)

// fetcher performs one GET without following redirects.
type fetcher func(ctx context.Context, target string, header http.Header) (Response, string, error)

// Check sends every probe at target and returns how the site answered. A
// host that does not accept a connection is reported as unreachable without
// sending anything. The HTTP visitors take turns, Pause apart; the automated
// browser runs alongside them at the same pace.
func Check(ctx context.Context, target string, options Options) (Result, error) {
	parsed, err := NormalizeTarget(target)
	if err != nil {
		return Result{}, err
	}
	if options.Requests < 1 || options.Requests > 5 {
		return Result{}, errors.New("requests per probe must be between 1 and 5")
	}
	result := Result{Target: parsed.String(), Probes: []ProbeResult{}}
	if err := Reachable(ctx, parsed); err != nil {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		result.Exposure, result.Reason = Unreachable, shortError(err)
		return result, nil
	}
	chrome, closeChrome, err := chromeFetcher()
	if err != nil {
		return Result{}, err
	}
	defer closeChrome()
	wait := func() error {
		timer := time.NewTimer(options.Pause)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
	// run makes one probe's attempts. A request that fails ends the probe:
	// asking a host that is not answering again only costs time.
	run := func(probe Probe, first *bool, seen *observed) (ProbeResult, error) {
		probeResult := ProbeResult{Probe: probe, Attempts: []Attempt{}}
		for attempt := 0; attempt < options.Requests; attempt++ {
			if !*first {
				if err := wait(); err != nil {
					return probeResult, err
				}
			}
			*first = false
			var response Response
			var fetchErr error
			switch probe.ID {
			case ProbeBrowser.ID:
				response, fetchErr = options.Browser(ctx, parsed.String())
			case ProbeChrome.ID:
				response, fetchErr = follow(ctx, parsed, probeHeaders(probe), chrome)
			default:
				response, fetchErr = follow(ctx, parsed, probeHeaders(probe), plainFetcher)
			}
			snapshots := response.browserAPI
			if probe.ID == ProbeBrowser.ID && len(snapshots) == 0 {
				snapshots = []BrowserAPISnapshot{{Status: "unavailable"}}
			}
			if fetchErr != nil {
				if ctx.Err() != nil {
					return probeResult, ctx.Err()
				}
				probeResult.Attempts = append(probeResult.Attempts, Attempt{BrowserAPI: snapshots, Outcome: Inconclusive, Reason: "request failed: " + shortError(fetchErr), timedOut: isTimeout(fetchErr)})
				break
			}
			for _, headers := range append(append([]http.Header{}, response.Earlier...), response.Header) {
				if seen.edge == "" {
					seen.edge = EdgeHint(headers)
				}
			}
			if seen.answered == "" {
				seen.answered = response.URL
			}
			seen.defenses = append(seen.defenses, DefensesSeen(response)...)
			outcome, reason := Classify(response)
			if outcome == Allowed && seen.body == "" && response.Status < 300 {
				seen.body = response.Body
			}
			probeResult.Attempts = append(probeResult.Attempts, Attempt{BrowserAPI: snapshots, Outcome: outcome, Reason: reason, Status: response.Status})
		}
		return probeResult, nil
	}
	results := make([]ProbeResult, len(Probes))
	var fromHTTP, fromBrowser observed
	var httpErr, browserErr error
	var group sync.WaitGroup
	group.Add(1)
	go func() {
		defer group.Done()
		first := true
		for index, probe := range Probes {
			if probe.ID == ProbeBrowser.ID {
				continue
			}
			if results[index], httpErr = run(probe, &first, &fromHTTP); httpErr != nil {
				return
			}
		}
	}()
	for index, probe := range Probes {
		if probe.ID != ProbeBrowser.ID {
			continue
		}
		if options.Browser == nil {
			results[index] = ProbeResult{Probe: probe, Attempts: []Attempt{}, Skipped: options.BrowserSkipped}
			continue
		}
		group.Add(1)
		go func() {
			defer group.Done()
			first := true
			results[index], browserErr = run(probe, &first, &fromBrowser)
		}()
	}
	group.Wait()
	if err := errors.Join(httpErr, browserErr); err != nil {
		return result, ctx.Err()
	}
	markStalled(results)
	result.Probes = results
	for _, seen := range []observed{fromHTTP, fromBrowser} {
		if result.Edge == "" {
			result.Edge = seen.edge
		}
		if result.Answered == "" && seen.answered != "" && seen.answered != result.Target {
			result.Answered = seen.answered
		}
		for _, defense := range seen.defenses {
			if !slices.Contains(result.Defenses, defense) {
				result.Defenses = append(result.Defenses, defense)
			}
		}
		if seen.body != "" {
			result.bodies = append(result.bodies, seen.body)
		}
	}
	result.Exposure = exposure(result)
	return result, nil
}

// NormalizeTarget accepts "example.com" or a full URL and returns the page to
// check. Only http and https are accepted, and credentials are refused.
func NormalizeTarget(target string) (*url.URL, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, errors.New("a site address is required, for example https://example.com")
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	parsed, err := url.Parse(target)
	if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil {
		return nil, fmt.Errorf("%q is not an http or https site address", target)
	}
	parsed.Fragment = ""
	if parsed.Path == "" {
		parsed.Path = "/"
	}
	return parsed, nil
}

// sameSite reports whether a redirect stays on the site being checked: the
// same registrable domain, so example.com, www.example.com and
// shop.example.com are one site, while two tenants of a shared hosting
// domain are not. The scheme may change between http and https on their
// default ports. Any other domain or port is elsewhere.
func sameSite(from, to *url.URL) bool {
	if siteDomain(from.Hostname()) != siteDomain(to.Hostname()) {
		return false
	}
	defaultPort := func(u *url.URL) bool {
		return u.Port() == "" || (u.Scheme == "http" && u.Port() == "80") || (u.Scheme == "https" && u.Port() == "443")
	}
	return from.Port() == to.Port() || (defaultPort(from) && defaultPort(to))
}

// siteDomain is the registrable domain of host, or the host itself when it
// has none, as an address or a single-label name does.
func siteDomain(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if domain, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return domain
	}
	return host
}

// follow performs the request and follows redirects that stay on the site,
// which covers http to https, the www variants and the site's subdomains. A redirect to another
// site is returned as the answer.
func follow(ctx context.Context, target *url.URL, header http.Header, fetch fetcher) (Response, error) {
	current := target
	earlier := []http.Header{}
	for hop := 0; ; hop++ {
		response, location, err := fetch(ctx, current.String(), header)
		if err != nil {
			return Response{}, err
		}
		response.URL, response.Earlier = current.String(), earlier
		if response.Status < 300 || response.Status >= 400 || location == "" || hop == maxRedirects {
			return response, nil
		}
		next, err := current.Parse(location)
		if err != nil || (next.Scheme != "http" && next.Scheme != "https") || !sameSite(target, next) {
			return response, nil
		}
		earlier = append(earlier, response.Header)
		current = next
	}
}

var plainClient = &http.Client{
	Timeout:       requestTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func plainFetcher(ctx context.Context, target string, header http.Header) (Response, string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return Response{}, "", err
	}
	request.Header = header.Clone()
	response, err := plainClient.Do(request)
	if err != nil {
		return Response{}, "", err
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, bodyLimit))
	return Response{Status: response.StatusCode, Header: response.Header, Body: string(body)}, response.Header.Get("Location"), nil
}

// chromeFetcher returns a fetcher whose TLS handshake and HTTP/2 settings
// match Chrome's, so only the absence of a browser separates it from one.
func chromeFetcher() (fetcher, func(), error) {
	client, err := tlsclient.NewHttpClient(tlsclient.NewNoopLogger(),
		tlsclient.WithClientProfile(profiles.Chrome_150),
		tlsclient.WithTimeoutSeconds(int(requestTimeout/time.Second)),
		tlsclient.WithDisableHttp3(),
		tlsclient.WithNotFollowRedirects(),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("prepare the Chrome-like client: %w", err)
	}
	fetch := func(ctx context.Context, target string, header http.Header) (Response, string, error) {
		request, err := fhttp.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return Response{}, "", err
		}
		order := []string{}
		for name, values := range header {
			request.Header[name] = append([]string(nil), values...)
			order = append(order, strings.ToLower(name))
		}
		request.Header[fhttp.HeaderOrderKey] = chromeHeaderOrder(order)
		request.Header[fhttp.PHeaderOrderKey] = []string{":method", ":authority", ":scheme", ":path"}
		response, err := client.Do(request)
		if err != nil {
			return Response{}, "", err
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(response.Body, bodyLimit))
		converted := http.Header{}
		for name, values := range response.Header {
			converted[http.CanonicalHeaderKey(name)] = append([]string(nil), values...)
		}
		return Response{Status: response.StatusCode, Header: converted, Body: string(body)}, converted.Get("Location"), nil
	}
	return fetch, client.CloseIdleConnections, nil
}

// chromeHeaderOrder puts the headers present in the order Chrome sends them.
func chromeHeaderOrder(present []string) []string {
	chrome := []string{"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "upgrade-insecure-requests", "user-agent", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest", "accept-encoding", "accept-language"}
	has := map[string]bool{}
	for _, name := range present {
		has[name] = true
	}
	ordered := []string{}
	for _, name := range chrome {
		if has[name] {
			ordered = append(ordered, name)
		}
	}
	return ordered
}

func shortError(err error) string {
	message := err.Error()
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		message = urlErr.Err.Error()
	}
	if len(message) > 120 {
		message = message[:120]
	}
	return message
}
