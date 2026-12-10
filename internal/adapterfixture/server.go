package adapterfixture

import (
	"context"
	"net"
	"slices"
	"strings"

	adapterv1 "github.com/webdecoy/botrange/sdk/go/adapterv1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type Server struct {
	adapterv1.UnimplementedDetectorAdapterServer
}

func (Server) Declare(context.Context, *adapterv1.DeclarationRequest) (*adapterv1.Declaration, error) {
	return &adapterv1.Declaration{
		Schema: "detector.v1", Name: "botrange-local-grpc-fixture", Version: "1.0.0",
		EvidencePlanes: []string{"target"}, ApplicableRuntimes: []string{"R0", "R1", "R2"},
		ApplicableOat: []string{"OAT-008", "OAT-011", "OAT-018"}, SupportsAsync: false,
	}, nil
}

func (Server) Evaluate(_ context.Context, request *adapterv1.EvaluateRequest) (*adapterv1.Verdict, error) {
	verdict := &adapterv1.Verdict{Schema: "verdict.v1", CellId: request.GetCellId(), Classification: "unknown", Identity: "unresolved", Action: "unknown"}
	if err := adapterv1.ValidateEvaluateRequest(request); err != nil {
		verdict.State = "adapter_error"
		verdict.Reason = err.Error()
		return verdict, nil
	}
	if !slices.Contains([]string{"R0", "R1", "R2"}, request.Runtime) || !intersects(request.Oat, []string{"OAT-008", "OAT-011", "OAT-018"}) {
		verdict.State = "not_applicable"
		verdict.Reason = "local fixture declaration does not cover this runtime and OAT"
		return verdict, nil
	}
	for _, observation := range request.Observations {
		classification := header(observation.ResponseHeaders, "x-botrange-reference-classification")
		action := header(observation.ResponseHeaders, "x-botrange-reference-action")
		signal := header(observation.ResponseHeaders, "x-botrange-reference-signal")
		if classification == "" || action == "" || signal == "control-plane" {
			continue
		}
		verdict.Classification = classification
		verdict.Action = action
		verdict.Identity = header(observation.ResponseHeaders, "x-botrange-reference-identity")
		if !slices.Contains([]string{"not_presented", "verified", "invalid", "unresolved"}, verdict.Identity) {
			verdict.Identity = "unresolved"
		}
		verdict.State = "observed"
		if observation.ObservedAt != nil && observation.ObservedAt.IsValid() {
			verdict.ObservedAt = timestamppb.New(observation.ObservedAt.AsTime())
		}
		return verdict, nil
	}
	verdict.State = "unavailable"
	verdict.Reason = "target-observed reference verdict headers were absent"
	return verdict, nil
}

func Serve(ctx context.Context, listen string) error {
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	return ServeListener(ctx, listener)
}

func ServeListener(ctx context.Context, listener net.Listener) error {
	server := grpc.NewServer(grpc.MaxRecvMsgSize(1<<20), grpc.MaxSendMsgSize(1<<20))
	adapterv1.RegisterDetectorAdapterServer(server, Server{})
	go func() {
		<-ctx.Done()
		server.GracefulStop()
	}()
	return server.Serve(listener)
}

func header(values map[string]string, key string) string {
	for candidate, value := range values {
		if strings.EqualFold(candidate, key) {
			return value
		}
	}
	return ""
}

func intersects(left, right []string) bool {
	for _, value := range left {
		if slices.Contains(right, value) {
			return true
		}
	}
	return false
}
