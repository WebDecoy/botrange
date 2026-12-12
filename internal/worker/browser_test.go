package worker

import (
	"errors"
	"strings"
	"testing"
)

func TestParseChromiumVersion(t *testing.T) {
	for _, test := range []struct {
		input, version, major string
	}{
		{input: "Chromium 156.0.8078.129 built on Debian", version: "156.0.8078.129", major: "156"},
		{input: "Google Chrome 150.0.1.2", version: "150.0.1.2", major: "150"},
	} {
		version, major, err := parseChromiumVersion(test.input)
		if err != nil || version != test.version || major != test.major {
			t.Fatalf("parse %q: version=%q major=%q err=%v", test.input, version, major, err)
		}
	}
	if _, _, err := parseChromiumVersion("not a browser"); err == nil {
		t.Fatal("invalid Chromium version output was accepted")
	}
}

func TestBrowserFailureClassificationKeepsCauseUnproven(t *testing.T) {
	for _, test := range []struct{ message, stage, category string }{
		{"Chromium executable not installed", "browser_startup", "startup_failure"},
		{"chrome failed to start", "browser_startup", "startup_failure"},
		{"proxy connection refused", "proxy_connection", "proxy_connection_failure"},
		{"CONNECT tunnel failed", "tunnel", "tunnel_failure"},
		{"TLS certificate rejected", "tls", "tls_failure"},
		{"navigation failed", "navigation", "navigation_failure"},
		{"scope stop", "scope", "scope_stop"},
		{"deadline exceeded", "timeout", "timeout"},
		{"budget exhausted", "budget", "budget_stop"},
		{"unclassified symptom", "unknown", "unknown"},
	} {
		failure := classifyBrowserFailure(errors.New(test.message), "run", "attempt", false)
		if failure.Stage != test.stage || failure.Category != test.category || failure.Cause != "unproven" {
			t.Fatalf("%q: %+v", test.message, failure)
		}
	}
}

func TestScreenshotRedactionExpressionUsesIterableForNilSelectors(t *testing.T) {
	expression, err := screenshotRedactionExpression(nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(expression, "of null") {
		t.Fatalf("nil selectors must not produce a non-iterable expression: %s", expression)
	}
	if !strings.Contains(expression, "of []") {
		t.Fatalf("nil selectors must produce an empty selector array: %s", expression)
	}
}

func TestScreenshotRedactionExpressionJSONEncodesSelectors(t *testing.T) {
	expression, err := screenshotRedactionExpression([]string{`[data-secret='\"</script>']`})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(expression, `data-secret`) || !strings.Contains(expression, `\u003c/script\u003e`) {
		t.Fatalf("selector was not safely JSON encoded: %s", expression)
	}
}
