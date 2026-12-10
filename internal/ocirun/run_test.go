package ocirun

import (
	"bytes"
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

func TestInspectNetworkPayloadShape(t *testing.T) {
	address, err := parseNetworkIP([]byte(`{"botrange-workers-test":{"IPAddress":"172.20.0.3"}}`), "botrange-workers-test")
	if err != nil {
		t.Fatal(err)
	}
	if address != "172.20.0.3" {
		t.Fatalf("address=%q", address)
	}
}
