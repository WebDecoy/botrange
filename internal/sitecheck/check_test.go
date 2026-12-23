package sitecheck

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestClassifyReadsStatusHeadersAndChallengePages(t *testing.T) {
	for _, tc := range []struct {
		name     string
		response Response
		want     Outcome
		reason   string
	}{
		{"served", Response{Status: 200, Body: "<html>welcome</html>"}, Allowed, "HTTP 200"},
		{"refused", Response{Status: 403}, Blocked, "HTTP 403"},
		{"rate limited", Response{Status: 429}, Blocked, "HTTP 429"},
		{"cloudflare header", Response{Status: 403, Header: http.Header{"Cf-Mitigated": {"challenge"}}}, Challenged, "Cloudflare"},
		{"aws waf", Response{Status: 405, Header: http.Header{"X-Amzn-Waf-Action": {"captcha"}}}, Challenged, "AWS WAF"},
		{"challenge page served with 200", Response{Status: 200, Body: `<script src="https://geo.captcha-delivery.com/captcha/"></script>`}, Challenged, "DataDome"},
		{"interstitial", Response{Status: 503, Body: "<title>Just a moment...</title><script>window._cf_chl_opt={}</script>"}, Challenged, "Cloudflare"},
		{"HCDN interstitial", Response{Status: 403, Body: `<script src="/hcdn-cgi/jschallenge"></script>`}, Challenged, "HCDN"},
		{"Hashcash interstitial", Response{Status: 403, Body: `<script>window.HASHCASH_CONFIG={}</script>`}, Challenged, "Hashcash"},
		// A page that was served can keep the challenge's script.
		{"Hashcash script on a served page", Response{Status: 200, Body: "<script>window.HASHCASH_CONFIG={}</script>" + strings.Repeat("<p>catalog</p>", 400)}, Allowed, "HTTP 200"},
		{"HCDN script on a served page", Response{Status: 200, Body: `<script src="/hcdn-cgi/jschallenge"></script>` + strings.Repeat("<p>catalog</p>", 400)}, Allowed, "HTTP 200"},
		// The application answered, so nothing in front of it refused the bot.
		{"missing page", Response{Status: 404}, Allowed, "not blocked"},
		{"sign-in required", Response{Status: 401}, Allowed, "not blocked"},
		{"server error", Response{Status: 502}, Inconclusive, "server errored"},
		{"redirect off site", Response{Status: 302}, Inconclusive, "redirected"},
		// A CAPTCHA widget on an ordinary page is not a challenge page.
		{"embedded widget", Response{Status: 200, Body: `<form><div class="g-recaptcha"></div><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script></form>`}, Allowed, "HTTP 200"},
		// Some firewalls send their block page with a success status.
		{"F5 block page with 200", Response{Status: 200, Body: `<html><head><title>Request Rejected</title></head><body>The requested URL was rejected. Please consult with your administrator.<br><br>Your support ID is: 0000000000</body></html>`}, Blocked, "block page served with HTTP 200"},
		{"untitled block page", Response{Status: 200, Body: `<html><body>The requested URL was rejected. Please consult with your administrator.</body></html>`}, Blocked, "block page"},
		{"block heading", Response{Status: 200, Body: `<title>Shop</title><h1 class="headline">Sorry, you have been blocked</h1>`}, Blocked, "block page"},
		{"plain text block", Response{Status: 200, Body: "Request blocked."}, Blocked, "block page"},
		{"browser-rendered plain text block", Response{Status: 200, Body: `<html><head><meta name="color-scheme" content="light dark"></head><body><pre style="word-wrap: break-word; white-space: pre-wrap;">Request blocked.</pre></body></html>`}, Blocked, "block page"},
		// Ordinary pages that mention the wording were still served.
		{"article about block pages", Response{Status: 200, Body: `<title>Request blocked: what it means</title><h1>Fixing a blocked request</h1><p>You may see "The requested URL was rejected."</p>`}, Allowed, "HTTP 200"},
		{"message in a script", Response{Status: 200, Body: `<title>Shop</title><script>const errors = {blocked: "Request blocked."}</script>`}, Allowed, "HTTP 200"},
		{"block markup in a script string", Response{Status: 200, Body: `<html><head><title>Shop</title></head><body><script>const errorTemplate = "<title>Request blocked</title>";</script><main>Catalog</main></body></html>`}, Allowed, "HTTP 200"},
		{"block markup in a comment", Response{Status: 200, Body: `<html><head><title>Shop</title></head><body><!-- <h1>Request blocked</h1> --><main>Catalog</main></body></html>`}, Allowed, "HTTP 200"},
		{"full page with the wording", Response{Status: 200, Body: "<title>Request blocked</title>" + strings.Repeat("<p>catalog</p>", 400)}, Allowed, "HTTP 200"},
	} {
		got, reason := Classify(tc.response)
		if got != tc.want || !strings.Contains(reason, tc.reason) {
			t.Errorf("%s: got %s (%s), want %s (%s)", tc.name, got, reason, tc.want, tc.reason)
		}
	}
}

func TestBrowserReportsTheFinalDocumentAfterChallengeNavigation(t *testing.T) {
	chrome := FindChrome()
	if chrome == "" {
		t.Skip("Chrome unavailable")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/passed" {
			_, _ = w.Write([]byte(`<html><title>Storefront</title><main>Catalog</main></html>`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`<html><script>window.HASHCASH_CONFIG={};setTimeout(()=>location.href='/passed',2100)</script></html>`))
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	probe, stop, err := NewBrowserProbe(ctx, chrome)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	response, err := probe(ctx, server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if outcome, reason := Classify(response); response.Status != 200 || response.URL != server.URL+"/passed" || !strings.Contains(response.Body, "Catalog") || outcome != Allowed {
		t.Fatalf("final document: status=%d url=%q body=%q outcome=%s reason=%s", response.Status, response.URL, response.Body, outcome, reason)
	}
}

func TestBrowserDoesNotJudgeTheSiteByAnotherSitesPage(t *testing.T) {
	chrome := FindChrome()
	if chrome == "" {
		t.Skip("Chrome unavailable")
	}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("X-Datadome", "protected")
		_, _ = w.Write([]byte(`<html><title>Elsewhere</title><main>Another site</main></html>`))
	}))
	defer other.Close()
	// The same server under a different host name is a different site.
	elsewhere := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	script := `<html><script>location.href="` + elsewhere + `"</script></html>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, elsewhere, http.StatusFound)
		case "/refused":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(script))
		default:
			_, _ = w.Write([]byte(script))
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	probe, stop, err := NewBrowserProbe(ctx, chrome)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for path, want := range map[string]struct {
		outcome Outcome
		reason  string
	}{
		"/redirect": {Inconclusive, "redirected to another site (localhost)"},
		"/script":   {Inconclusive, "redirected to another site (localhost)"},
		"/refused":  {Blocked, "HTTP 403"},
	} {
		response, err := probe(ctx, server.URL+path)
		if err != nil {
			t.Fatal(path, err)
		}
		if outcome, reason := Classify(response); outcome != want.outcome || !strings.Contains(reason, want.reason) {
			t.Errorf("%s: got %s (%s), want %s (%s)", path, outcome, reason, want.outcome, want.reason)
		}
		if response.URL != server.URL+path || len(DefensesSeen(response)) != 0 {
			t.Errorf("%s: reported the other site: url=%s defenses=%v", path, response.URL, DefensesSeen(response))
		}
	}
}

func TestBrowserClassifiesPlainTextBlockPage(t *testing.T) {
	chrome := FindChrome()
	if chrome == "" {
		t.Skip("Chrome unavailable")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("Request blocked."))
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	probe, stop, err := NewBrowserProbe(ctx, chrome)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	response, err := probe(ctx, server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if outcome, reason := Classify(response); outcome != Blocked {
		t.Fatalf("browser classified plain-text refusal as %s (%s); DOM: %q", outcome, reason, response.Body)
	}
}

func TestCheckSendsEachProbeTheConfiguredNumberOfTimesAndScoresTheSite(t *testing.T) {
	var mu sync.Mutex
	agents := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent := r.Header.Get("User-Agent")
		mu.Lock()
		agents[agent]++
		mu.Unlock()
		switch {
		case strings.Contains(agent, "curl/"):
			w.WriteHeader(http.StatusForbidden)
		case strings.Contains(agent, "Googlebot"):
			w.Header().Set("Cf-Mitigated", "challenge")
			w.WriteHeader(http.StatusForbidden)
		default:
			_, _ = w.Write([]byte("<html>catalog</html>"))
		}
	}))
	defer server.Close()
	browserCalls := 0
	result, err := Check(context.Background(), server.URL, Options{Requests: 2, Pause: time.Millisecond, Browser: func(context.Context, string) (Response, error) {
		browserCalls++
		return Response{Status: 200, Body: "<html>catalog</html>"}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		through int
		outcome Outcome
	}{"script": {0, Blocked}, "fake-chrome": {2, Allowed}, "fake-googlebot": {0, Challenged}, "fake-ai-agent": {2, Allowed}, "automated-browser": {2, Allowed}}
	if len(result.Probes) != len(want) {
		t.Fatalf("probes=%d", len(result.Probes))
	}
	for _, probe := range result.Probes {
		expected := want[probe.Probe.ID]
		if len(probe.Attempts) != 2 || probe.GotThrough() != expected.through || probe.Attempts[0].Outcome != expected.outcome {
			t.Errorf("%s: %+v", probe.Probe.ID, probe)
		}
	}
	if result.Exposure != "partial" || browserCalls != 2 {
		t.Fatalf("exposure=%s browserCalls=%d", result.Exposure, browserCalls)
	}
	mu.Lock()
	defer mu.Unlock()
	total := 0
	claimedChrome, claimedAgent := false, false
	for agent, count := range agents {
		total += count
		claimedChrome = claimedChrome || strings.Contains(agent, "Chrome/")
		claimedAgent = claimedAgent || strings.Contains(agent, "ChatGPT-User")
	}
	// Four HTTP probes, two requests each, and nothing more.
	if total != 8 || !claimedChrome || !claimedAgent {
		t.Fatalf("requests=%d agents=%v", total, agents)
	}
}

func TestCheckSkipsTheBrowserWithAReasonAndReportsFailuresAsInconclusive(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer server.Close()
	result, err := Check(context.Background(), server.URL, Options{Requests: 1, Pause: time.Millisecond, BrowserSkipped: "no Chrome was found"})
	if err != nil {
		t.Fatal(err)
	}
	last := result.Probes[len(result.Probes)-1]
	if last.Skipped != "no Chrome was found" || len(last.Attempts) != 0 || !strings.Contains(last.Summary(), "not run") {
		t.Fatalf("browser probe: %+v", last)
	}
	if result.Exposure != "inconclusive" {
		t.Fatalf("a site that only errored was scored %q", result.Exposure)
	}
	browserCalls := 0
	failing, err := Check(context.Background(), "http://127.0.0.1:1", Options{Requests: 3, Pause: time.Millisecond, Browser: func(context.Context, string) (Response, error) {
		browserCalls++
		return Response{}, errors.New("navigation failed")
	}})
	// A host that accepts no connection gets no requests at all.
	if err != nil || failing.Exposure != Unreachable || failing.Reason == "" || len(failing.Probes) != 0 || browserCalls != 0 {
		t.Fatalf("unreachable site: %+v err=%v browserCalls=%d", failing, err, browserCalls)
	}
	flaky, err := Check(context.Background(), server.URL, Options{Requests: 3, Pause: time.Millisecond, Browser: func(context.Context, string) (Response, error) {
		browserCalls++
		return Response{}, errors.New("navigation failed")
	}})
	// A request that fails ends that visitor instead of failing three times.
	if last := flaky.Probes[len(flaky.Probes)-1]; err != nil || browserCalls != 1 || len(last.Attempts) != 1 || last.Attempts[0].Outcome != Inconclusive {
		t.Fatalf("failed browser visitor: %+v err=%v browserCalls=%d", flaky.Probes, err, browserCalls)
	}
	if _, err := Check(context.Background(), server.URL, Options{Requests: 9, Pause: time.Millisecond}); err == nil {
		t.Fatal("an unbounded request count was accepted")
	}
}

func TestRedirectsAreFollowedOnlyWithinTheSite(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("the check followed a redirect to another site")
	}))
	defer other.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/home", http.StatusMovedPermanently)
		case "/home":
			_, _ = w.Write([]byte("home"))
		case "/away":
			http.Redirect(w, r, other.URL+"/", http.StatusFound)
		}
	}))
	defer server.Close()
	target, _ := NormalizeTarget(server.URL)
	response, err := follow(context.Background(), target, http.Header{}, plainFetcher)
	if err != nil || response.Status != 200 || response.Body != "home" {
		t.Fatalf("same-site redirect was not followed: %+v err=%v", response, err)
	}
	away, _ := NormalizeTarget(server.URL + "/away")
	response, err = follow(context.Background(), away, http.Header{}, plainFetcher)
	if err != nil || response.Status != http.StatusFound {
		t.Fatalf("off-site redirect: %+v err=%v", response, err)
	}
	if outcome, reason := Classify(response); outcome != Inconclusive || !strings.Contains(reason, "redirected to another site (127.0.0.1)") {
		t.Fatalf("off-site redirect was read as %s (%s)", outcome, reason)
	}
	for from, to := range map[string]string{"https://example.com": "https://www.example.com/x", "https://www.example.com": "https://example.com/", "https://www.example.co.uk": "https://shop.example.co.uk/", "https://shop.example.com": "https://example.com/"} {
		a, _ := NormalizeTarget(from)
		b, _ := NormalizeTarget(to)
		if !sameSite(a, b) {
			t.Errorf("%s -> %s should stay on the site", from, to)
		}
	}
	for from, to := range map[string]string{"https://example.com": "https://example.com.evil.test", "https://one.github.io": "https://two.github.io", "https://example.co.uk": "https://other.co.uk"} {
		a, _ := NormalizeTarget(from)
		b, _ := NormalizeTarget(to)
		if sameSite(a, b) {
			t.Errorf("%s -> %s was treated as the same site", from, to)
		}
	}
}

func TestNormalizeTargetAcceptsBareHostsAndRefusesOtherSchemesAndCredentials(t *testing.T) {
	if got, err := NormalizeTarget("example.com"); err != nil || got.String() != "https://example.com/" {
		t.Fatalf("got %v err=%v", got, err)
	}
	if got, err := NormalizeTarget("http://example.com/pricing?x=1#top"); err != nil || got.String() != "http://example.com/pricing?x=1" {
		t.Fatalf("got %v err=%v", got, err)
	}
	for _, bad := range []string{"", "ftp://example.com", "https://user:pass@example.com", "file:///etc/passwd"} {
		if _, err := NormalizeTarget(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestSubdomainsKeepsResolvingNamesInsideTheDomainAndHonoursTheLimit(t *testing.T) {
	resolves := map[string]bool{"example.com": true, "www.example.com": true, "api.example.com": true, "shop.example.com": true, "internal.example.com": true}
	lookup := func(_ context.Context, host string) ([]string, error) {
		if resolves[host] {
			return []string{"192.0.2.1"}, nil
		}
		return nil, errors.New("no such host")
	}
	log := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") != "%.example.com" {
			t.Errorf("unexpected certificate query %q", r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode([]map[string]string{{"name_value": "internal.example.com\n*.example.com"}, {"name_value": "example.com.evil.test"}, {"name_value": "gone.example.com"}})
	}))
	defer log.Close()
	hosts, notes := Subdomains(context.Background(), "www.example.com", SubdomainOptions{Max: 10, CertificateLog: true, Lookup: lookup, CertificateLogURL: log.URL + "/"})
	if strings.Join(hosts, ",") != "www.example.com,example.com,api.example.com,shop.example.com,internal.example.com" || len(notes) != 0 {
		t.Fatalf("hosts=%v notes=%v", hosts, notes)
	}
	hosts, notes = Subdomains(context.Background(), "example.com", SubdomainOptions{Max: 2, Lookup: lookup})
	if len(hosts) != 2 || len(notes) != 1 || !strings.Contains(notes[0], "--max-subdomains") {
		t.Fatalf("limit not applied: hosts=%v notes=%v", hosts, notes)
	}
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer failing.Close()
	hosts, notes = Subdomains(context.Background(), "example.com", SubdomainOptions{Max: 10, CertificateLog: true, Lookup: lookup, CertificateLogURL: failing.URL + "/"})
	if len(hosts) != 4 || len(notes) != 1 || !strings.Contains(notes[0], "certificate records were unavailable") {
		t.Fatalf("certificate failure was not survivable: hosts=%v notes=%v", hosts, notes)
	}
}

func TestExposureCountsVisitorsWithNoClearAnswerAndPagesThatDoNotExist(t *testing.T) {
	attempts := func(outcome Outcome, status int) []Attempt {
		return []Attempt{{Outcome: outcome, Status: status}, {Outcome: outcome, Status: status}}
	}
	probe := func(outcome Outcome, status int) ProbeResult { return ProbeResult{Attempts: attempts(outcome, status)} }
	for name, test := range map[string]struct {
		probes []ProbeResult
		want   string
	}{
		"every visitor served":                  {[]ProbeResult{probe(Allowed, 200), probe(Allowed, 200)}, Exposed},
		"one served and the rest unclear":       {[]ProbeResult{probe(Inconclusive, 302), probe(Inconclusive, 302), probe(Allowed, 200)}, Partial},
		"one stopped and the rest unclear":      {[]ProbeResult{probe(Blocked, 403), probe(Inconclusive, 502)}, Partial},
		"every visitor stopped":                 {[]ProbeResult{probe(Blocked, 403), probe(Challenged, 403)}, Protected},
		"nothing clear":                         {[]ProbeResult{probe(Inconclusive, 502)}, InconclusiveExposure},
		"only a skipped visitor":                {[]ProbeResult{{Skipped: "no browser"}}, InconclusiveExposure},
		"every visitor told the page is absent": {[]ProbeResult{probe(Allowed, 404), probe(Allowed, 410), {Skipped: "no browser"}}, NoPage},
		"an absent page for some visitors only": {[]ProbeResult{probe(Allowed, 404), probe(Allowed, 200)}, Exposed},
		"served some of the time":               {[]ProbeResult{{Attempts: []Attempt{{Outcome: Allowed, Status: 200}, {Outcome: Blocked, Status: 429}}}}, Partial},
	} {
		if got := exposure(Result{Probes: test.probes}); got != test.want {
			t.Errorf("%s: exposure=%q, want %q", name, got, test.want)
		}
	}
}

func TestLinkedPagesFindsThePagesBotsGoAfterWithoutGuessing(t *testing.T) {
	page := `<a href="/blog/research">Research</a> <a href="/about#team">About</a>
<a href="https://app.example.com/users/sign_in?next=%2F&amp;x=1">Sign in</a> <a href="/login">Also sign in</a>
<form action="/search.php"><input name="q"></form> <a href="/cart">Cart</a>
<a href="https://example.org/login">Elsewhere</a> <a href="javascript:void(0)">Menu</a> <a href="/logout">Out</a>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(page)) }))
	defer server.Close()
	result, err := Check(context.Background(), server.URL, Options{Requests: 1, Pause: time.Millisecond, BrowserSkipped: "not needed"})
	if err != nil {
		t.Fatal(err)
	}
	// The body is read from the real response; the site's name is set here so
	// links to its subdomain and to another site can be told apart.
	result.Target = "https://www.example.com/"
	got := []string{}
	for _, linked := range result.LinkedPages(5) {
		got = append(got, linked.Kind+"="+linked.URL)
	}
	want := "sign-in=https://app.example.com/users/sign_in?next=%2F&x=1,checkout=https://www.example.com/cart,search=https://www.example.com/search.php"
	if strings.Join(got, ",") != want {
		t.Fatalf("linked pages:\n got %s\nwant %s", strings.Join(got, ","), want)
	}
	if limited := result.LinkedPages(1); len(limited) != 1 || limited[0].Kind != "sign-in" {
		t.Fatalf("limit not applied: %+v", limited)
	}
	if none := (Result{Target: "https://www.example.com/", bodies: []string{"<a href=\"/pricing\">Pricing</a>"}}).LinkedPages(5); len(none) != 0 {
		t.Fatalf("a page was invented: %+v", none)
	}
	if result.LinkedPages(0) != nil {
		t.Fatal("pages were returned when none were asked for")
	}
}

func TestSubdomainsLeavesOutNamesThatOnlyAWildcardRecordAnswers(t *testing.T) {
	// Every name resolves to the wildcard address; api has its own.
	lookup := func(_ context.Context, host string) ([]string, error) {
		if host == "api.example.com" {
			return []string{"192.0.2.9"}, nil
		}
		return []string{"192.0.2.1"}, nil
	}
	serves := map[string]bool{"example.com": true, "www.example.com": true, "api.example.com": true, "shop.example.com": true}
	reach := func(_ context.Context, host string) error {
		if serves[host] {
			return nil
		}
		return errors.New("tls: unrecognized name")
	}
	hosts, notes := Subdomains(context.Background(), "example.com", SubdomainOptions{Max: 10, Lookup: lookup, Reach: reach})
	if strings.Join(hosts, ",") != "example.com,www.example.com,api.example.com,shop.example.com" || len(notes) != 1 || !strings.Contains(notes[0], "resolves every name") {
		t.Fatalf("hosts=%v notes=%v", hosts, notes)
	}
	// When the made-up name serves a site too, the wildcard names all look
	// alike, so only names with their own address are kept.
	everything := func(context.Context, string) error { return nil }
	hosts, _ = Subdomains(context.Background(), "example.com", SubdomainOptions{Max: 10, Lookup: lookup, Reach: everything})
	if strings.Join(hosts, ",") != "example.com,api.example.com" {
		t.Fatalf("catch-all hosts=%v", hosts)
	}
}

func TestCheckNamesEveryDefenseSeenAndThePageThatAnswered(t *testing.T) {
	// A load balancer challenges visitors that cannot run scripts; the page
	// behind it, which only the browser reaches, carries a second defense.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Add("Set-Cookie", "AWSALB=abc; Path=/")
			http.Redirect(w, r, "/ticket/", http.StatusFound)
		case "/ticket/":
			w.Header().Set("Server", "awselb/2.0")
			w.Header().Set("X-Amzn-Waf-Action", "challenge")
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	defer server.Close()
	result, err := Check(context.Background(), server.URL, Options{Requests: 1, Pause: time.Millisecond, Browser: func(context.Context, string) (Response, error) {
		header := http.Header{}
		header.Set("Set-Cookie", "session=1; Path=/\ndatadome=xyz; Path=/")
		return Response{Status: 200, Header: header, Body: `<script src="https://js.datadome.co/tags.js"></script>`, URL: server.URL + "/ticket/"}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Answered != server.URL+"/ticket/" || result.Edge != "Amazon Web Services" || strings.Join(result.Defenses, ",") != "AWS WAF,DataDome" || result.Exposure != Partial || !result.Served() {
		t.Fatalf("answered=%q edge=%q defenses=%v exposure=%s served=%v", result.Answered, result.Edge, result.Defenses, result.Exposure, result.Served())
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>hello</html>")) }))
	defer plain.Close()
	quiet, err := Check(context.Background(), plain.URL, Options{Requests: 1, Pause: time.Millisecond, BrowserSkipped: "not needed"})
	if err != nil || quiet.Answered != "" || len(quiet.Defenses) != 0 {
		t.Fatalf("an ordinary page reported answered=%q defenses=%v err=%v", quiet.Answered, quiet.Defenses, err)
	}
	if got := DefensesSeen(Response{Header: http.Header{"Set-Cookie": {"_abck=1", "visid_incap_42=2"}}, Body: "ordinary page"}); strings.Join(got, ",") != "Akamai,Imperva" {
		t.Fatalf("cookie evidence: %v", got)
	}
}

func TestDefensesSeenRecognisesKasadaOnPagesItLetsThrough(t *testing.T) {
	script := `<script src="/149e9513-01fa-4fb0-aad4-566afd725d1b/2d206a39-8ed7-437e-a3be-862e0f06eea3/p.js"></script>`
	for name, response := range map[string]Response{
		"the script on a served page": {Status: 200, Body: "<html>" + script + "</html>"},
		"the challenge script":        {Status: 429, Body: strings.Replace(script, "p.js", "ips.js?x=1", 1)},
		"a header":                    {Status: 200, Header: http.Header{"X-Kpsdk-Cd": {"1"}}},
		"a cookie":                    {Status: 200, Header: http.Header{"Set-Cookie": {"KP_UIDz-ssn=abc; Path=/"}}},
	} {
		if got := DefensesSeen(response); strings.Join(got, ",") != "Kasada" {
			t.Errorf("%s: defenses=%v", name, got)
		}
	}
	// Seeing the script on a served page is evidence, not a challenge.
	if outcome, _ := Classify(Response{Status: 200, Body: script}); outcome != Allowed {
		t.Errorf("a served page with the script was read as %s", outcome)
	}
	for name, body := range map[string]string{
		"an ordinary p.js":      `<script src="/assets/p.js"></script>`,
		"one identifier only":   `<script src="/149e9513-01fa-4fb0-aad4-566afd725d1b/p.js"></script>`,
		"identifiers elsewhere": `<a href="/orders/149e9513-01fa-4fb0-aad4-566afd725d1b/2d206a39-8ed7-437e-a3be-862e0f06eea3/view">Order</a>`,
	} {
		if got := DefensesSeen(Response{Status: 200, Body: body}); len(got) != 0 {
			t.Errorf("%s was read as %v", name, got)
		}
	}
}

func TestATimeoutIsAStallOnlyWhenOtherVisitorsWereAnswered(t *testing.T) {
	answered := ProbeResult{Probe: ProbeScript, Attempts: []Attempt{{Outcome: Allowed, Status: 200}}}
	waiting := func(probe Probe) ProbeResult {
		return ProbeResult{Probe: probe, Attempts: []Attempt{{Outcome: Inconclusive, Reason: "request failed: timeout", timedOut: true}}}
	}
	refused := ProbeResult{Probe: ProbeAIAgent, Attempts: []Attempt{{Outcome: Inconclusive, Reason: "request failed: connection reset"}}}
	selective := []ProbeResult{answered, waiting(ProbeGooglebot), refused, waiting(ProbeBrowser)}
	markStalled(selective)
	if got := selective[1].Attempts[0]; got.Outcome != Blocked || !strings.Contains(got.Reason, "stalled") {
		t.Fatalf("a visitor left waiting while another was answered: %+v", got)
	}
	// Other failures, and a slow page in the browser, stay failed requests.
	if selective[2].Attempts[0].Outcome != Inconclusive || selective[3].Attempts[0].Outcome != Inconclusive {
		t.Fatalf("a failure that is not a selective timeout was read as a stall: %+v", selective)
	}
	if got := exposure(Result{Probes: selective[:2]}); got != Partial {
		t.Fatalf("exposure=%q", got)
	}
	everyone := []ProbeResult{waiting(ProbeScript), waiting(ProbeGooglebot)}
	markStalled(everyone)
	if everyone[0].Attempts[0].Outcome != Inconclusive || everyone[1].Attempts[0].Outcome != Inconclusive {
		t.Fatalf("a site that answered nobody was read as stalling: %+v", everyone)
	}
	if !isTimeout(context.DeadlineExceeded) || isTimeout(errors.New("connection refused")) {
		t.Fatal("timeouts are not told apart from other failures")
	}
}

// TestRecordedResponsesAreReadTheSameWayOnEveryChange replays responses
// modelled on what each bot defense returns, and ordinary pages that carry a
// defense's script or a CAPTCHA widget without being a challenge.
func TestRecordedResponsesAreReadTheSameWayOnEveryChange(t *testing.T) {
	data, err := os.ReadFile("testdata/responses.json")
	if err != nil {
		t.Fatal(err)
	}
	var recorded struct {
		Cases []struct {
			Name     string      `json:"name"`
			Status   int         `json:"status"`
			Headers  http.Header `json:"headers"`
			Body     string      `json:"body"`
			Outcome  Outcome     `json:"outcome"`
			Reason   string      `json:"reason"`
			Defenses []string    `json:"defenses"`
			Edge     string      `json:"edge"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &recorded); err != nil {
		t.Fatal(err)
	}
	if len(recorded.Cases) < 15 {
		t.Fatalf("only %d recorded responses were read", len(recorded.Cases))
	}
	for _, c := range recorded.Cases {
		header := http.Header{}
		for name, values := range c.Headers {
			for _, value := range values {
				header.Add(name, value)
			}
		}
		response := Response{Status: c.Status, Header: header, Body: c.Body}
		outcome, reason := Classify(response)
		if outcome != c.Outcome || !strings.Contains(reason, c.Reason) {
			t.Errorf("%s: read as %s (%s), want %s (%s)", c.Name, outcome, reason, c.Outcome, c.Reason)
		}
		if got := strings.Join(DefensesSeen(response), ","); got != strings.Join(c.Defenses, ",") {
			t.Errorf("%s: defenses seen %q, want %q", c.Name, got, strings.Join(c.Defenses, ","))
		}
		if got := EdgeHint(header); got != c.Edge {
			t.Errorf("%s: edge %q, want %q", c.Name, got, c.Edge)
		}
	}
}

func TestPageLinksAndSearchURL(t *testing.T) {
	page := Response{URL: "https://shop.example.test/store?ref=1", Body: `
<a class="x" href="/store?ref=1">self</a><a href="/app.js">js</a><a href='/p/1'>1</a><a href="/p/1#top">again</a>
<a href="//cdn.example.test/p/2">2</a><a href="https://other.test/p/3">3</a><a href="mailto:a@b.test">m</a><a href="/sign-out">out</a>
<form method="post" action="/login"><input name="q"></form>
<form action="/search"><input type="hidden" name="type" value="product"><input name="Q" placeholder="Search"></form>`}
	if got := strings.Join(PageLinks(page, 10), " "); got != "https://shop.example.test/p/1 https://cdn.example.test/p/2" {
		t.Fatalf("links: %s", got)
	}
	if got := PageLinks(page, 1); len(got) != 1 {
		t.Fatalf("max not applied: %v", got)
	}
	if got, _ := SearchURL(page, "red boots"); got.String() != "https://shop.example.test/search?Q=red+boots&type=product" {
		t.Fatalf("form search: %s", got)
	}
	if got, _ := SearchURL(Response{URL: "https://shop.example.test/store?ref=1#x", Body: "<p>no form</p>"}, "a&b"); got.String() != "https://shop.example.test/store?q=a%26b&ref=1" {
		t.Fatalf("fallback search: %s", got)
	}
}
