package worker

import (
	"strings"
	"testing"
)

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
