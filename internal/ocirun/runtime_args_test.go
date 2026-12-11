package ocirun

import (
	"slices"
	"strings"
	"testing"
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

func TestReferenceRuntimeMustMatchSelectedOCICommand(t *testing.T) {
	err := validateReferenceRuntime(ReferenceRuntime{OCICommand: "docker"}, "podman")
	if err == nil || !strings.Contains(err.Error(), "stop and reinitialize") {
		t.Fatalf("error = %v, want fail-closed runtime mismatch", err)
	}
	if err := validateReferenceRuntime(ReferenceRuntime{OCICommand: "podman"}, "podman"); err != nil {
		t.Fatalf("matching runtime rejected: %v", err)
	}
}
