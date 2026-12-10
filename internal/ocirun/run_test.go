package ocirun

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/evidence"
)

func TestCellEvidenceKeysAreDeterministicAndSeparated(t *testing.T) {
	master := bytes.Repeat([]byte{0x42}, 32)
	first := evidence.DeriveCellKey(master, "cell-one")
	firstAgain := evidence.DeriveCellKey(master, "cell-one")
	second := evidence.DeriveCellKey(master, "cell-two")
	if len(first) != 32 {
		t.Fatalf("derived key length=%d", len(first))
	}
	if !bytes.Equal(first, firstAgain) {
		t.Fatal("cell key derivation is not deterministic")
	}
	if bytes.Equal(first, second) || bytes.Equal(first, master) {
		t.Fatal("cell evidence keys are not separated from each other and the master")
	}
}

func TestCleanupFailuresAreReturnedWithoutSkippingRemainingResources(t *testing.T) {
	var calls []string
	run := func(_ string, args ...string) error {
		call := strings.Join(args, " ")
		calls = append(calls, call)
		switch call {
		case "rm -f botrange-cell-missing":
			return errors.New("No such container")
		case "rm -f botrange-egress-test":
			return errors.New("injected gateway cleanup failure")
		case "network rm botrange-workers-test":
			return errors.New("injected network cleanup failure")
		default:
			return nil
		}
	}
	err := cleanupRunWith(run, "docker", []string{"botrange-cell-missing", "botrange-cell-present"}, "botrange-egress-test", "botrange-workers-test", "botrange-target-test")
	if err == nil || !strings.Contains(err.Error(), "gateway cleanup") || !strings.Contains(err.Error(), "network cleanup") {
		t.Fatalf("cleanup failures were not joined: %v", err)
	}
	if len(calls) != 5 {
		t.Fatalf("cleanup stopped early: %v", calls)
	}
	if got := fmt.Sprint(calls); !strings.Contains(got, "botrange-target-test") {
		t.Fatalf("later cleanup target was skipped: %v", calls)
	}
}

func TestExternalAdapterContainerIsRestrictedAndInternal(t *testing.T) {
	args := restrictedAdapterArgs("botrange-adapter-test", "botrange-workers-test", "sha256:"+string(bytes.Repeat([]byte{'a'}, 64)))
	for _, required := range []string{"--network", "botrange-workers-test", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=64", "--memory=128m", "--cpus=0.5", "--user", "65532:65532"} {
		if !slices.Contains(args, required) {
			t.Fatalf("restricted adapter args missing %q: %v", required, args)
		}
	}
	for _, forbidden := range []string{"--privileged", "--network=host", "/var/run/docker.sock"} {
		if slices.Contains(args, forbidden) {
			t.Fatalf("restricted adapter args contain %q", forbidden)
		}
	}
}

func TestTrafficAdapterContainerIsRestrictedAndInternal(t *testing.T) {
	args := restrictedTrafficAdapterArgs("botrange-traffic-adapter-test", "botrange-workers-test", "sha256:"+string(bytes.Repeat([]byte{'a'}, 64)))
	for _, required := range []string{"--network", "botrange-workers-test", "--network-alias", "traffic-adapter", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=64", "--memory=128m", "--cpus=0.5", "--user", "65532:65532"} {
		if !slices.Contains(args, required) {
			t.Fatalf("restricted traffic adapter args missing %q: %v", required, args)
		}
	}
	for _, forbidden := range []string{"--privileged", "--network=host", "/var/run/docker.sock", "-p", "--publish"} {
		if slices.Contains(args, forbidden) {
			t.Fatalf("restricted traffic adapter args contain %q", forbidden)
		}
	}
}

func TestInspectNetworkPayloadShape(t *testing.T) {
	address, err := parseNetworkIP([]byte(`{"botrange-workers-test":{"IPAddress":"172.20.0.3"}}`), "botrange-workers-test")
	if err != nil {
		t.Fatal(err)
	}
	if address != "172.20.0.3" {
		t.Fatalf("address=%q", address)
	}
}
