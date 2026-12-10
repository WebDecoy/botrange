package trafficadapter

import (
	"context"
	"errors"
	"net"
	"time"

	trafficadapterv1 "github.com/webdecoy/botrange/sdk/go/trafficadapterv1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type fixtureServer struct {
	trafficadapterv1.UnimplementedTrafficAdapterServer
}

func (fixtureServer) Declare(context.Context, *trafficadapterv1.DeclarationRequest) (*trafficadapterv1.Declaration, error) {
	return &trafficadapterv1.Declaration{Schema: DeclarationSchema, Name: "botrange-local-challenge-fixture", Version: "1.0.0", Capabilities: []string{"challenge-token"}, ApplicableOat: []string{"OAT-009"}, HumanOperated: false, FixtureOnly: true}, nil
}

func (fixtureServer) Solve(_ context.Context, input *trafficadapterv1.SolveRequest) (*trafficadapterv1.SolveResponse, error) {
	request := SolveRequest{Schema: input.GetSchema(), CellID: input.GetCellId(), ChallengeType: input.GetChallengeType(), ChallengeID: input.GetChallengeId()}
	if err := ValidateSolveRequest(request); err != nil {
		return &trafficadapterv1.SolveResponse{Schema: ResponseSchema, State: "adapter_error", Reason: err.Error()}, nil
	}
	return &trafficadapterv1.SolveResponse{Schema: ResponseSchema, State: "observed", Token: FixtureToken(request.ChallengeID), ExpiresAt: timestamppb.New(time.Now().UTC().Add(2 * time.Minute))}, nil
}

func ServeFixture(ctx context.Context, listen string) error {
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	return ServeFixtureListener(ctx, listener)
}

func ServeFixtureListener(ctx context.Context, listener net.Listener) error {
	server := grpc.NewServer(grpc.MaxRecvMsgSize(maxMessageBytes), grpc.MaxSendMsgSize(maxMessageBytes), grpc.MaxConcurrentStreams(8))
	trafficadapterv1.RegisterTrafficAdapterServer(server, fixtureServer{})
	go func() {
		<-ctx.Done()
		server.GracefulStop()
	}()
	err := server.Serve(listener)
	if errors.Is(err, grpc.ErrServerStopped) || ctx.Err() != nil {
		return nil
	}
	return err
}
