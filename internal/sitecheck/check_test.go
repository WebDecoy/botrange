package sitecheck

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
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
		// The application answered, so nothing in front of it refused the bot.
		{"missing page", Response{Status: 404}, Allowed, "not blocked"},
		{"sign-in required", Response{Status: 401}, Allowed, "not blocked"},
		{"server error", Response{Status: 502}, Inconclusive, "server errored"},
		{"redirect off site", Response{Status: 302}, Inconclusive, "redirected"},
		// A CAPTCHA widget on an ordinary page is not a challenge page.
		{"embedded widget", Response{Status: 200, Body: `<form><div class="g-recaptcha"></div><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script></form>`}, Allowed, "HTTP 200"},
	} {
		got, reason := Classify(tc.response)
		if got != tc.want || !strings.Contains(reason, tc.reason) {
			t.Errorf("%s: got %s (%s), want %s (%s)", tc.name, got, reason, tc.want, tc.reason)
		}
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
	failing, err := Check(context.Background(), "http://127.0.0.1:1", Options{Requests: 1, Pause: time.Millisecond, Browser: func(context.Context, string) (Response, error) {
		return Response{}, errors.New("navigation failed")
	}})
	if err != nil || failing.Exposure != "inconclusive" || failing.Probes[0].Attempts[0].Outcome != Inconclusive {
		t.Fatalf("unreachable site: %+v err=%v", failing, err)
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
	for from, to := range map[string]string{"https://example.com": "https://www.example.com/x", "https://www.example.com": "https://example.com/"} {
		a, _ := NormalizeTarget(from)
		b, _ := NormalizeTarget(to)
		if !sameSite(a, b) {
			t.Errorf("%s -> %s should stay on the site", from, to)
		}
	}
	a, _ := NormalizeTarget("https://example.com")
	b, _ := NormalizeTarget("https://example.com.evil.test")
	if sameSite(a, b) {
		t.Error("a look-alike host was treated as the same site")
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
