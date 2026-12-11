package adapter

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/adapterfixture"
	"github.com/webdecoy/botrange/internal/model"
)

func TestGRPCAdapterEvaluatesBoundedTargetMetadata(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = adapterfixture.ServeListener(ctx, listener) }()
	instance, err := New("grpc-oci", map[string]string{
		"address": listener.Addr().String(), "expected_name": "botrange-local-grpc-fixture", "expected_version": "1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	observation := model.HTTPObservation{Sequence: 2, ResponseStatus: 200, FinishedAt: now, ResponseHeaders: model.NewHeaders(map[string][]string{
		"X-BotRange-Reference-Classification": {"automation"}, "X-BotRange-Reference-Identity": {"not_presented"},
		"X-BotRange-Reference-Action": {"monitor"}, "X-BotRange-Reference-Signal": {"bounded-request-burst"},
		"Set-Cookie": {"private=value"},
	})}
	verdict := instance.Evaluate(model.Cell{ID: "cell", Runtime: "R0", OAT: []string{"OAT-011"}}, []model.HTTPObservation{observation})
	if verdict.State != "observed" || verdict.Classification != "automation" || verdict.Action != "monitor" {
		t.Fatalf("unexpected external verdict: %+v", verdict)
	}
	if verdict.Provenance.Implementation != "botrange-local-grpc-fixture" || verdict.Provenance.ImplementationVer != "1.0.0" {
		t.Fatalf("external provenance missing: %+v", verdict.Provenance)
	}
}

func TestExternalResponseHeadersRemoveSecretsAndBoundValues(t *testing.T) {
	long := make([]byte, 5000)
	for index := range long {
		long[index] = 'a'
	}
	filtered := externalResponseHeaders(model.NewHeaders(map[string][]string{
		"Set-Cookie": {"private=value"}, "Authorization": {"Bearer secret"}, "X-Api-Key": {"secret"},
		"X-Private-Fixture": {"private"}, "X-Detector-Signal": {string(long)},
	}), map[string]bool{"x-private-fixture": true})
	if len(filtered) != 1 || len(filtered["X-Detector-Signal"]) != 4096 {
		t.Fatalf("unexpected filtered headers: %#v", filtered)
	}
}

func TestGRPCAdapterRejectsDeclarationDrift(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = adapterfixture.ServeListener(ctx, listener) }()
	if _, err := New("grpc-oci", map[string]string{"address": listener.Addr().String(), "expected_version": "changed"}); err == nil {
		t.Fatal("declaration drift was accepted")
	}
}

func TestGRPCAdapterAddressRequiresInspectedIP(t *testing.T) {
	for _, address := range []string{"10.88.0.3:8082", "[fd00::3]:8082", "127.0.0.1:49152"} {
		if !allowedGRPCAdapterAddress(address) {
			t.Fatalf("safe adapter address rejected: %s", address)
		}
	}
	for _, address := range []string{"detector-adapter:8082", "10.88.0.3:8083", "https://10.88.0.3:8082", "127.0.0.1:bad", "127.0.0.1:70000"} {
		if allowedGRPCAdapterAddress(address) {
			t.Fatalf("unsafe adapter address accepted: %s", address)
		}
	}
}
