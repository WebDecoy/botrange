package ocirun

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/evidence"
	"github.com/webdecoy/botrange/internal/model"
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

func TestMergedSecretEnvironmentOverridesWithoutChangingBase(t *testing.T) {
	base := []string{"KEEP=value", "BOTRANGE_PASSWORD=old", "BOTRANGE_USERNAME=old-user"}
	merged := mergedSecretEnvironment(base, map[string][]byte{"BOTRANGE_PASSWORD": []byte("new-password"), "BOTRANGE_USERNAME": []byte("new-user")})
	if !slices.Contains(merged, "KEEP=value") || !slices.Contains(merged, "BOTRANGE_PASSWORD=new-password") || !slices.Contains(merged, "BOTRANGE_USERNAME=new-user") {
		t.Fatalf("merged environment is incomplete: %v", merged)
	}
	if slices.Contains(merged, "BOTRANGE_PASSWORD=old") || slices.Contains(merged, "BOTRANGE_USERNAME=old-user") {
		t.Fatalf("old values survived environment override: %v", merged)
	}
	if !slices.Contains(base, "BOTRANGE_PASSWORD=old") {
		t.Fatalf("base environment was mutated: %v", base)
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

func TestModelControllerContainerIsDigestPinnedRestrictedAndOnlyOnControllerNetwork(t *testing.T) {
	image := "sha256:" + string(bytes.Repeat([]byte{'a'}, 64))
	cell := model.Cell{ID: "cell-test", Trial: 3, Seed: 42}
	args := restrictedModelControllerArgs("docker", "botrange-model-controller-cell-test", "botrange-model-test", image, "1000:1000", "/private/model-token", "http://172.20.0.9:8090/mcp", cell, `{"temperature":"0"}`)
	for _, required := range []string{"--network", "botrange-model-test", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=512m", "--cpus=1", "--user", "1000:1000", "BOTRANGE_MCP_ENDPOINT=http://172.20.0.9:8090/mcp", "BOTRANGE_MODEL_SESSION_TOKEN_FILE=/run/secrets/model-session-token", "/private/model-token:/run/secrets/model-session-token:ro", "BOTRANGE_MODEL_SEED=42", image} {
		if !slices.Contains(args, required) {
			t.Fatalf("restricted controller args missing %q: %v", required, args)
		}
	}
	for _, forbidden := range []string{"botrange-workers-test", "--privileged", "--network=host", "/var/run/docker.sock", "-p", "--publish", "BOTRANGE_MODEL_SESSION_TOKEN="} {
		if slices.Contains(args, forbidden) {
			t.Fatalf("restricted controller args contain %q", forbidden)
		}
	}
}

func TestModelSessionSecretIsStrongAndFresh(t *testing.T) {
	first, err := newModelSessionSecret()
	if err != nil {
		t.Fatal(err)
	}
	second, err := newModelSessionSecret()
	if err != nil {
		t.Fatal(err)
	}
	if len(first) < 40 || bytes.Equal(first, second) {
		t.Fatalf("model session secrets are short or repeated: %q %q", first, second)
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
	if _, err := parseNetworkIP([]byte(`{"other":{"IPAddress":"172.20.0.4"}}`), "botrange-workers-test"); err == nil {
		t.Fatal("missing network address accepted")
	}
}

func TestModelCredentialSourcesKeepValuesOutOfRuntimeMetadata(t *testing.T) {
	name, sources := modelCredentialSources(model.ModelCredentials{Source: "environment", EnvironmentVariable: "BOTRANGE_PROVIDER_KEY"})
	if name != "BOTRANGE_PROVIDER_KEY" || sources[name].Provider != "environment" || sources[name].Service != "" {
		t.Fatalf("unexpected environment source: name=%q sources=%+v", name, sources)
	}
	name, sources = modelCredentialSources(model.ModelCredentials{Source: "macos-keychain", Service: "dev.botrange.provider", Account: "alpha", Keychain: "/tmp/test.keychain-db"})
	if name != modelCredentialSecretName || sources[name].Provider != "macos-keychain" || sources[name].Service != "dev.botrange.provider" || sources[name].Account != "alpha" {
		t.Fatalf("unexpected keychain source: name=%q sources=%+v", name, sources)
	}
}
