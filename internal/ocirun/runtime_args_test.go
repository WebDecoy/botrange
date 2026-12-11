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

func TestProxyURLForAddressUsesExactInspectedIP(t *testing.T) {
	for _, test := range []struct {
		name    string
		address string
		want    string
	}{
		{name: "IPv4", address: "10.88.0.3", want: "http://10.88.0.3:8081"},
		{name: "IPv6", address: "fd00::3", want: "http://[fd00::3]:8081"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := proxyURLForAddress(test.address)
			if err != nil || got != test.want {
				t.Fatalf("proxy URL = %q, error = %v, want %q", got, err, test.want)
			}
		})
	}
	if _, err := proxyURLForAddress("egress"); err == nil {
		t.Fatal("hostname alias accepted where an inspected network IP is required")
	}
	if _, err := networkHostPort("10.88.0.3", "70000"); err == nil {
		t.Fatal("invalid service port accepted")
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

func TestMemoryLimitEvidenceIsRuntimeSpecificAndBounded(t *testing.T) {
	const limit = int64(64 << 20)
	for _, test := range []struct {
		name      string
		oci       string
		oomKilled bool
		exitCode  int64
		limit     int64
		want      string
		wantError bool
	}{
		{name: "docker", oci: "docker", oomKilled: true, exitCode: 137, limit: limit, want: "docker-oom-killed"},
		{name: "podman explicit OOM", oci: "podman", oomKilled: true, exitCode: 137, limit: limit, want: "podman-oom-killed"},
		{name: "podman cgroup exit", oci: "podman", oomKilled: false, exitCode: 137, limit: limit, want: "podman-cgroup-exit-137"},
		{name: "ordinary probe error", oci: "podman", oomKilled: false, exitCode: 1, limit: limit, wantError: true},
		{name: "missing limit", oci: "podman", oomKilled: false, exitCode: 137, limit: 0, wantError: true},
		{name: "docker missing OOM", oci: "docker", oomKilled: false, exitCode: 137, limit: limit, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := validateMemoryLimitEvidence(test.oci, test.oomKilled, test.exitCode, test.limit)
			if test.wantError {
				if err == nil {
					t.Fatalf("evidence=%q, want failure", got)
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("evidence=%q error=%v, want %q", got, err, test.want)
			}
		})
	}
}

func TestContainmentCleanupRemovesDependentCaptureBeforeQUICServer(t *testing.T) {
	names := containmentCleanupNames("control-tcp", "control-udp", "denied-tcp", "denied-udp", "udp", "pids", "memory", "browser", "quic-server", "quic-capture", "quic-control", "quic-denied")
	positions := make(map[string]int, len(names))
	for index, name := range names {
		positions[name] = index
	}
	if positions["quic-capture"] >= positions["quic-server"] {
		t.Fatalf("dependent capture must be removed before QUIC server: %v", names)
	}
	if len(positions) != len(names) {
		t.Fatalf("cleanup names must be unique: %v", names)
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
