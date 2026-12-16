package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/sitecheck"
)

func runCheck(t *testing.T, args ...string) (string, error) {
	t.Helper()
	command := newCheck()
	var out bytes.Buffer
	command.SetOut(&out)
	command.SetErr(&bytes.Buffer{})
	command.SetArgs(append(args, "--no-browser", "--requests", "1", "--pause", "200ms"))
	err := command.Execute()
	return out.String(), err
}

func TestCheckFollowsLinkedPagesSummarizesAndWritesReports(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<a href="/login">Sign in</a> <a href="/search">Search</a> <a href="/cart">Cart</a>`))
		case "/login":
			w.WriteHeader(http.StatusForbidden)
		case "/cart":
			_, _ = w.Write([]byte("your cart"))
		default:
			t.Errorf("unexpected request for %s", r.URL.Path)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	for _, name := range []string{"report.html", "report.md", "report.json"} {
		path := filepath.Join(dir, name)
		out, err := runCheck(t, server.URL, "--output", path)
		if err != nil {
			t.Fatal(err)
		}
		// Two linked pages by default: sign-in and checkout come before search.
		for _, want := range []string{"/login  (sign-in page)", "/cart  (checkout page)", "Protected: no automated visitor got through.", "Summary: 3 pages checked: 2 exposed, 1 protected."} {
			if !strings.Contains(out, want) {
				t.Fatalf("output lacks %q:\n%s", want, out)
			}
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), "/login") || !strings.Contains(string(data), "3 pages checked") && name != "report.json" {
			t.Fatalf("%s is incomplete:\n%s", name, data)
		}
		if name == "report.json" {
			var report checkReport
			if err := json.Unmarshal(data, &report); err != nil || report.Summary.Pages != 3 || report.Summary.Exposed != 2 || report.Summary.Protected != 1 || report.Results[1].Page != "sign-in" {
				t.Fatalf("json report: %+v err=%v", report, err)
			}
		}
	}
	out, err := runCheck(t, server.URL, "--linked-pages", "0")
	if err != nil || strings.Contains(out, "sign-in page") || strings.Contains(out, "Summary:") {
		t.Fatalf("linked pages were checked when turned off: err=%v\n%s", err, out)
	}
	if _, err := runCheck(t, server.URL, "--output", filepath.Join(dir, "report.pdf")); err == nil {
		t.Fatal("an unsupported report format was accepted")
	}
}

func TestCheckFailOnSetsTheExitStatusOnlyWhenAsked(t *testing.T) {
	open := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("hello")) }))
	defer open.Close()
	closed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer closed.Close()
	mixed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("User-Agent"), "curl/") {
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer mixed.Close()
	status := func(err error) int {
		var coded *ExitError
		if errors.As(err, &coded) {
			return coded.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0
	}
	for _, test := range []struct {
		site   string
		failOn string
		want   int
	}{
		{open.URL, "", 0}, {open.URL, "exposed", checkFailExitCode}, {open.URL, "partial", checkFailExitCode},
		{mixed.URL, "exposed", 0}, {mixed.URL, "partial", checkFailExitCode},
		{closed.URL, "partial", 0},
	} {
		args := []string{test.site}
		if test.failOn != "" {
			args = append(args, "--fail-on", test.failOn)
		}
		_, err := runCheck(t, args...)
		if got := status(err); got != test.want {
			t.Errorf("%s --fail-on %q: exit status %d, want %d", test.site, test.failOn, got, test.want)
		}
	}
	if _, err := runCheck(t, open.URL, "--fail-on", "anything"); err == nil {
		t.Fatal("an unknown --fail-on value was accepted")
	}
}

func TestCheckVerdictNamesWhatHappenedToEachKindOfVisitor(t *testing.T) {
	allowed := sitecheck.ProbeResult{Attempts: []sitecheck.Attempt{{Outcome: sitecheck.Allowed, Status: 200}}}
	unclear := sitecheck.ProbeResult{Attempts: []sitecheck.Attempt{{Outcome: sitecheck.Inconclusive}}}
	blocked := sitecheck.ProbeResult{Attempts: []sitecheck.Attempt{{Outcome: sitecheck.Blocked, Status: 403}}}
	for want, result := range map[string]sitecheck.Result{
		"Partly answered: 1 of 3 kinds of automated visitor got through, 2 with no clear answer.":                                                                                                                          {Exposure: sitecheck.Partial, Probes: []sitecheck.ProbeResult{allowed, unclear, unclear}},
		"Partly protected: 1 of 3 kinds of automated visitor got through, 1 stopped, 1 with no clear answer.":                                                                                                              {Exposure: sitecheck.Partial, Probes: []sitecheck.ProbeResult{allowed, blocked, unclear}},
		"Exposed: every automated visitor got through. DataDome is on the site and may still act on what a visitor does next, such as signing in. This check only loads pages.":                                            {Exposure: sitecheck.Exposed, Defenses: []string{"DataDome"}, Probes: []sitecheck.ProbeResult{allowed}},
		"Partly protected: 1 of 2 kinds of automated visitor got through, 1 stopped. Imperva and DataDome are on the site and may still act on what a visitor does next, such as signing in. This check only loads pages.": {Exposure: sitecheck.Partial, Defenses: []string{"Imperva", "DataDome"}, Probes: []sitecheck.ProbeResult{allowed, blocked}},
		"Protected: no automated visitor got through.":          {Exposure: sitecheck.Protected, Defenses: []string{"Akamai"}, Probes: []sitecheck.ProbeResult{blocked}},
		"Did not answer: connection refused. Nothing was sent.": {Exposure: sitecheck.Unreachable, Reason: "connection refused"},
	} {
		if got := checkVerdict(result); got != want {
			t.Errorf("verdict:\n got %s\nwant %s", got, want)
		}
	}
}

func TestCheckSaysWhyLinkedPagesWereNotReadAndShowsWhatItSaw(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/ticket/", http.StatusFound)
			return
		}
		w.Header().Set("X-Amzn-Waf-Action", "challenge")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	report := filepath.Join(t.TempDir(), "report.md")
	out, err := runCheck(t, server.URL, "--output", report)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(report)
	for _, want := range []string{"(behind Amazon Web Services)", "Redirected to " + server.URL + "/ticket/", "Bot defenses seen: AWS WAF", "Protected: no automated visitor got through."} {
		if !strings.Contains(out, want) || !strings.Contains(string(data), want) {
			t.Fatalf("output or report lacks %q:\n%s\n%s", want, out, data)
		}
	}
	if !strings.Contains(out, "pass one as the site to check it.\n") || !strings.Contains(string(data), "pass one as the site to check it.") {
		t.Fatalf("the note does not end as a sentence:\n%s\n%s", out, data)
	}
	if !strings.Contains(out, "no visitor was served") || strings.Contains(out, "was linked from") {
		t.Fatalf("the note misstates why no linked page was checked:\n%s", out)
	}
}
