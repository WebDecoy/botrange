package ocirun

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestHostUserArgsKeepDockerBehaviorUnchanged(t *testing.T) {
	got := hostUserArgs("docker", "1000:1000")
	want := []string{"--user", "1000:1000"}
	if !slices.Equal(got, want) {
		t.Fatalf("docker args = %v, want %v", got, want)
	}
}

func TestHostUserArgsMakePodmanBindMountOwnershipExplicit(t *testing.T) {
	got := hostUserArgs("podman", "1000:1000")
	want := []string{"--userns=keep-id", "--user", "1000:1000"}
	if !slices.Equal(got, want) {
		t.Fatalf("podman args = %v, want %v", got, want)
	}
}

func TestBrowserTmpfsArgsPreserveDockerAndAvoidUnsupportedPodmanOwnership(t *testing.T) {
	docker := browserTmpfsArgs("docker")
	podman := browserTmpfsArgs("podman")
	if !slices.Contains(docker, "/tmp/.X11-unix:rw,nosuid,size=1m,mode=1777,uid=0,gid=0") {
		t.Fatalf("docker tmpfs arguments changed: %v", docker)
	}
	if !slices.Contains(podman, "/tmp/.X11-unix:rw,nosuid,size=1m,mode=1777") {
		t.Fatalf("podman tmpfs arguments missing bounded mode: %v", podman)
	}
	for _, value := range podman {
		if strings.Contains(value, "uid=") || strings.Contains(value, "gid=") {
			t.Fatalf("podman tmpfs arguments contain unsupported ownership option: %v", podman)
		}
	}
}

func TestRemoveNetworkRetriesOnlyPodmanEndpointDetach(t *testing.T) {
	calls := 0
	waits := 0
	run := func(_ string, _ ...string) error {
		calls++
		if calls < 3 {
			return errors.New("network has associated containers with it: network is being used")
		}
		return nil
	}
	if err := removeNetworkWith(run, "podman", "botrange-workers-test", 5, func(time.Duration) { waits++ }); err != nil {
		t.Fatalf("podman detach retry failed: %v", err)
	}
	if calls != 3 || waits != 2 {
		t.Fatalf("podman calls=%d waits=%d, want 3 and 2", calls, waits)
	}

	calls = 0
	err := removeNetworkWith(run, "docker", "botrange-workers-test", 5, func(time.Duration) { waits++ })
	if err == nil || calls != 1 {
		t.Fatalf("docker retry result err=%v calls=%d, want immediate failure", err, calls)
	}
}

func TestReferenceRuntimeMustMatchSelectedOCICommand(t *testing.T) {
	err := validateReferenceRuntime(ReferenceRuntime{OCICommand: "docker"}, "podman")
	if err == nil || !strings.Contains(err.Error(), "stop and reinitialize") {
		t.Fatalf("error = %v, want fail-closed runtime mismatch", err)
	}
	if err := validateReferenceRuntime(ReferenceRuntime{OCICommand: "podman"}, "podman"); err != nil {
		t.Fatalf("matching runtime rejected: %v", err)
	}
}
