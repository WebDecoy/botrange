package ocirun

import (
	"context"
	"strings"
	"testing"
)

func TestOutputMFACommandContextCompletesOneTimeHandshake(t *testing.T) {
	code := []byte("246810")
	output, err := outputMFACommandContext(context.Background(), func(context.Context, int) ([]byte, error) {
		return append([]byte(nil), code...), nil
	}, "sh", "-c", "printf 'BOTRANGE_MFA_READY step=7\\n' >&2; IFS= read -r code; test \"$code\" = 246810; printf 'completed\\n'")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, "completed") || strings.Contains(output, "246810") || strings.Contains(output, "BOTRANGE_MFA_READY") {
		t.Fatalf("unexpected sanitized worker output: %q", output)
	}
}
