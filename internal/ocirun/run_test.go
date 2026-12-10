package ocirun

import (
	"bytes"
	"slices"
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

func TestInspectNetworkPayloadShape(t *testing.T) {
	address, err := parseNetworkIP([]byte(`{"botrange-workers-test":{"IPAddress":"172.20.0.3"}}`), "botrange-workers-test")
	if err != nil {
		t.Fatal(err)
	}
	if address != "172.20.0.3" {
		t.Fatalf("address=%q", address)
	}
}
