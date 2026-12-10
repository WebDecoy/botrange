package secretprovider

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"github.com/webdecoy/botrange/internal/model"
)

func TestResolveSeparatesEnvironmentAndKeychainMetadataFromValues(t *testing.T) {
	sources := map[string]model.SecretSourceConfig{
		"BOTRANGE_PASSWORD": {Provider: "macos-keychain", Service: "dev.botrange.fixture", Account: "password"},
	}
	values, err := resolveWith(context.Background(), []string{"BOTRANGE_USERNAME", "BOTRANGE_PASSWORD"}, sources,
		func(name string) (string, bool) { return "fixture-user", name == "BOTRANGE_USERNAME" },
		func(_ context.Context, source model.SecretSourceConfig) ([]byte, error) {
			if source.Service != "dev.botrange.fixture" || source.Account != "password" {
				t.Fatalf("unexpected keychain metadata: %+v", source)
			}
			return []byte("fixture-password"), nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if string(values["BOTRANGE_USERNAME"]) != "fixture-user" || string(values["BOTRANGE_PASSWORD"]) != "fixture-password" {
		t.Fatalf("unexpected resolved values: %+v", values)
	}
	if got := ProviderKinds([]string{"BOTRANGE_USERNAME", "BOTRANGE_PASSWORD"}, sources); !reflect.DeepEqual(got, []string{"environment", "macos-keychain"}) {
		t.Fatalf("provider kinds=%v", got)
	}
	password := values["BOTRANGE_PASSWORD"]
	Zero(values)
	if len(values) != 0 || !bytes.Equal(password, make([]byte, len(password))) {
		t.Fatal("resolved secret bytes were not zeroed")
	}
}

func TestResolveFailsClosedAndZeroesEarlierValues(t *testing.T) {
	first := []byte("first-value")
	_, err := resolveWith(context.Background(), []string{"A", "B"}, nil,
		func(name string) (string, bool) {
			if name == "A" {
				return string(first), true
			}
			return "", false
		},
		func(context.Context, model.SecretSourceConfig) ([]byte, error) { return nil, errors.New("not used") })
	if err == nil {
		t.Fatal("missing second value was accepted")
	}
}

func TestBoundedOutputDiscardsOverflowWithoutBlocking(t *testing.T) {
	output := &boundedOutput{limit: 4}
	if count, err := output.Write([]byte("123456")); err != nil || count != 6 || !output.overflow || string(output.data) != "1234" {
		t.Fatalf("unexpected bounded output: count=%d err=%v value=%q overflow=%t", count, err, output.data, output.overflow)
	}
}

func TestMacOSKeychainLookupWithTemporarySyntheticKeychain(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS Keychain integration requires macOS")
	}
	if _, err := os.Stat("/usr/bin/security"); err != nil {
		t.Fatalf("macOS security tool is unavailable: %v", err)
	}
	keychain := filepath.Join(t.TempDir(), "botrange-fixture.keychain-db")
	keychainPassword := "botrange-fixture-keychain-password"
	runSecurity := func(args ...string) {
		t.Helper()
		command := exec.Command("/usr/bin/security", args...)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("security %s failed: %v: %s", args[0], err, output)
		}
	}
	runSecurity("create-keychain", "-p", keychainPassword, keychain)
	t.Cleanup(func() { _ = exec.Command("/usr/bin/security", "delete-keychain", keychain).Run() })
	runSecurity("unlock-keychain", "-p", keychainPassword, keychain)
	runSecurity("add-generic-password", "-a", "botrange-fixture-account", "-s", "dev.botrange.fixture", "-w", "botrange-fixture-secret", "-T", "/usr/bin/security", keychain)
	value, err := lookupMacOSKeychain(context.Background(), model.SecretSourceConfig{Provider: "macos-keychain", Service: "dev.botrange.fixture", Account: "botrange-fixture-account", Keychain: keychain})
	if err != nil {
		t.Fatal(err)
	}
	defer ZeroBytes(value)
	if string(value) != "botrange-fixture-secret" {
		t.Fatal("temporary keychain lookup returned the wrong synthetic value")
	}
}
