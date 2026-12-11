package trafficadapter

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestFixtureAdapterRoundTripAndTokenValidation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ServeFixtureListener(ctx, listener) }()
	client, err := NewClient(address)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	declaration, err := client.Declaration(context.Background())
	if err != nil || declaration.Name != "botrange-local-challenge-fixture" || !declaration.FixtureOnly || declaration.HumanOperated {
		t.Fatalf("unexpected declaration: %+v, %v", declaration, err)
	}
	request := SolveRequest{Schema: RequestSchema, CellID: "0123456789abcdef01234567", ChallengeType: "synthetic-proof", ChallengeID: "challenge_123"}
	response, err := client.Solve(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if response.Token != FixtureToken(request.ChallengeID) || response.State != "observed" {
		t.Fatalf("unexpected challenge response: %+v", response)
	}
}

func TestTrafficAdapterRejectsUnsafeAddressesAndMetadata(t *testing.T) {
	if !allowedHost("10.88.0.4:8084") || !allowedHost("[fd00::4]:8084") {
		t.Fatal("inspected adapter IP address was rejected")
	}
	for _, address := range []string{"https://traffic-adapter:8084", "example.invalid:8084", "traffic-adapter:8084/path", "10.88.0.4:8085", "127.0.0.1:bad", "127.0.0.1:70000"} {
		if _, err := NewClient(address); err == nil {
			t.Fatalf("unsafe address accepted: %s", address)
		}
	}
	if err := ValidateSolveRequest(SolveRequest{Schema: RequestSchema, CellID: "0123456789abcdef01234567", ChallengeType: "synthetic-proof", ChallengeID: "bad\nvalue"}); err == nil {
		t.Fatal("unsafe challenge identifier accepted")
	}
	if err := ValidateSolveResponse(SolveResponse{Schema: ResponseSchema, State: "observed", Token: "secret\nleak", ExpiresAt: time.Now().Add(time.Minute)}, time.Now()); err == nil {
		t.Fatal("unsafe token accepted")
	}
	if err := ValidateSolveResponse(SolveResponse{Schema: ResponseSchema, State: "observed", Token: "secret leak", ExpiresAt: time.Now().Add(time.Minute)}, time.Now()); err == nil {
		t.Fatal("token containing non-visible separator accepted")
	}
}
