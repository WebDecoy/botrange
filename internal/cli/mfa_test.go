package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestInteractiveMFAProviderReadsMultipleNonTerminalCodesWithoutEcho(t *testing.T) {
	var output bytes.Buffer
	provider := interactiveMFAProvider(strings.NewReader("111111\n222222\n"), &output)
	first, err := provider(context.Background(), 3)
	if err != nil || string(first) != "111111" {
		t.Fatalf("first prompt failed: %q %v", first, err)
	}
	second, err := provider(context.Background(), 7)
	if err != nil || string(second) != "222222" {
		t.Fatalf("second prompt failed: %q %v", second, err)
	}
	if strings.Contains(output.String(), "111111") || strings.Contains(output.String(), "222222") {
		t.Fatalf("one-time code was echoed: %q", output.String())
	}
}
