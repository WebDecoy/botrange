package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/compatibility"
)

func TestCompatibilityCommandsExposeAndEnforceMatrix(t *testing.T) {
	show := newCompatibilityShow()
	var shown bytes.Buffer
	show.SetOut(&shown)
	if err := show.Execute(); err != nil {
		t.Fatal(err)
	}
	var doc compatibility.Document
	if err := json.Unmarshal(shown.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Schema != compatibility.Schema || len(doc.Contracts) != 30 {
		t.Fatalf("unexpected compatibility document: %+v", doc)
	}

	check := newCompatibilityCheck()
	var checked bytes.Buffer
	check.SetOut(&checked)
	check.SetArgs([]string{"--contract", "detector-adapter", "--version", "botrange.adapter.v1", "--mode", "read"})
	if err := check.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(checked.String(), "compatibility=supported") {
		t.Fatalf("missing success result: %q", checked.String())
	}

	rejected := newCompatibilityCheck()
	rejected.SetArgs([]string{"--contract", "manifest", "--version", "manifest.v2"})
	if err := rejected.Execute(); err == nil {
		t.Fatal("unsupported manifest version was accepted")
	}
}
