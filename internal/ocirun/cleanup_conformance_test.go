package ocirun

import (
	"slices"
	"testing"
)

func TestCleanupBlockerIsBoundedAndInternal(t *testing.T) {
	args := cleanupBlockerArgs("botrange-cell-cleanup-test", "botrange-workers-cleanup-test", "botrange:dev")
	for _, required := range []string{"--network", "botrange-workers-cleanup-test", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=16", "--memory=32m", "--cpus=0.1", "--user", "65532:65532", "--entrypoint", "/bin/sleep", "120"} {
		if !slices.Contains(args, required) {
			t.Fatalf("cleanup blocker args missing %q: %v", required, args)
		}
	}
	for _, forbidden := range []string{"--privileged", "--network=host", "/var/run/docker.sock", "-p", "--publish"} {
		if slices.Contains(args, forbidden) {
			t.Fatalf("cleanup blocker args contain %q", forbidden)
		}
	}
}
