package ocirun

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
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

func TestOutputMFACommandContextCancellationReapsWorker(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	output, err := outputMFACommandContext(ctx, func(context.Context, int) ([]byte, error) {
		return nil, errors.New("provider must not be called")
	}, "sh", "-c", "printf 'waiting\\n'; exec sleep 30")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want deadline exceeded", err)
	}
	if !strings.Contains(output, "waiting") {
		t.Fatalf("missing synchronized worker output: %q", output)
	}
}
