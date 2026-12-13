package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/signing"
)

func bundleFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	report, err := os.ReadFile(filepath.Join("..", "..", "ui", "public", "samples", "commerce.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"assessment.json": report,
		"index.html":      []byte("<!doctype html><title>offline assessment</title>"),
	} {
		if err := os.WriteFile(filepath.Join(root, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func runBundleCommand(t *testing.T, args ...string) (string, error) {
	t.Helper()
	command := newRoot()
	command.SilenceUsage, command.SilenceErrors = true, true
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetErr(&output)
	command.SetArgs(args)
	err := command.Execute()
	return output.String(), err
}

func TestBundleCLISeparatesIntegrityFromTrustedAuthentication(t *testing.T) {
	unsigned := filepath.Join(t.TempDir(), "unsigned.brbundle")
	created, err := runBundleCommand(t, "bundle", "create", "--source", bundleFixture(t), "--output", unsigned)
	if err != nil || !strings.Contains(created, "integrity=verified") || !strings.Contains(created, "authentication=unsigned") {
		t.Fatalf("unsigned create: %q %v", created, err)
	}
	verified, err := runBundleCommand(t, "bundle", "verify", "--bundle", unsigned)
	if err != nil || !strings.Contains(verified, "authentication=unsigned") || !strings.Contains(verified, "identity=\n") {
		t.Fatalf("unsigned verify: %q %v", verified, err)
	}

	keys := t.TempDir()
	privateKey := filepath.Join(keys, "private.pem")
	publicKey := filepath.Join(keys, "public.pem")
	identity, err := signing.GenerateFiles(privateKey, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	signed := filepath.Join(t.TempDir(), "signed.brbundle")
	created, err = runBundleCommand(t, "bundle", "create", "--source", bundleFixture(t), "--output", signed, "--signing-key", privateKey)
	if err != nil || !strings.Contains(created, "authentication=signed") || !strings.Contains(created, "identity="+identity) {
		t.Fatalf("signed create: %q %v", created, err)
	}
	untrusted, err := runBundleCommand(t, "bundle", "verify", "--bundle", signed)
	if err != nil || !strings.Contains(untrusted, "authentication=untrusted") || !strings.Contains(untrusted, "identity="+identity) {
		t.Fatalf("untrusted verify: %q %v", untrusted, err)
	}
	trusted, err := runBundleCommand(t, "bundle", "verify", "--bundle", signed, "--trusted-public-key", publicKey)
	if err != nil || !strings.Contains(trusted, "authentication=verified") || !strings.Contains(trusted, "identity="+identity) {
		t.Fatalf("trusted verify: %q %v", trusted, err)
	}

	otherPrivate := filepath.Join(keys, "other-private.pem")
	otherPublic := filepath.Join(keys, "other-public.pem")
	if _, err := signing.GenerateFiles(otherPrivate, otherPublic); err != nil {
		t.Fatal(err)
	}
	if _, err := runBundleCommand(t, "bundle", "verify", "--bundle", signed, "--trusted-public-key", otherPublic); err == nil {
		t.Fatal("bundle verified with an unrelated trusted identity")
	}
}
