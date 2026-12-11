package worker

import (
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
