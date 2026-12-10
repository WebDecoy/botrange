package adapterconformance

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	adapterv1 "github.com/webdecoy/botrange/sdk/go/adapterv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type Case struct {
	Name     string `json:"name"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
	Passed   bool   `json:"passed"`
}

type Result struct {
	Schema      string `json:"schema"`
	AdapterName string `json:"adapter_name"`
	Version     string `json:"version"`
	Cases       []Case `json:"cases"`
	Passed      bool   `json:"passed"`
	Limitation  string `json:"limitation"`
}

func Run(parent context.Context, address string) (Result, error) {
	if err := validateAddress(address); err != nil {
		return Result{}, err
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	connection, err := grpc.NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return Result{}, err
	}
	defer connection.Close()
	client := adapterv1.NewDetectorAdapterClient(connection)
	declaration, err := client.Declare(ctx, &adapterv1.DeclarationRequest{})
	if err != nil {
		return Result{}, fmt.Errorf("Declare RPC: %w", err)
	}
	if err := adapterv1.ValidateDeclaration(declaration); err != nil {
		return Result{}, err
	}
	result := Result{Schema: "adapter-conformance-result.v1", AdapterName: declaration.Name, Version: declaration.Version, Cases: []Case{}, Passed: true, Limitation: "This first-party runner does not satisfy the PRD independent conformance gate."}
	requests := []*adapterv1.EvaluateRequest{
		{Schema: "adapter-request.v1", CellId: "conformance-observed", Runtime: "R0", Oat: []string{"OAT-018"}, Observations: []*adapterv1.Observation{{Sequence: 1, ResponseStatus: 403}}},
		{Schema: "adapter-request.v1", CellId: "conformance-na", Runtime: "R3", Oat: []string{"OAT-018"}, Observations: []*adapterv1.Observation{{Sequence: 1, ResponseStatus: 200}}},
		{Schema: "adapter-request.v1", CellId: "conformance-unavailable", Runtime: "R0", Oat: []string{"OAT-011"}},
	}
	expected := []string{"observed", "not_applicable", "unavailable"}
	for index, request := range requests {
		if err := adapterv1.ValidateEvaluateRequest(request); err != nil {
			return result, err
		}
		verdict, callErr := client.Evaluate(ctx, request)
		item := Case{Name: []string{"observed verdict", "unsupported runtime", "missing evidence"}[index], Expected: expected[index]}
		if callErr != nil {
			item.Actual = "rpc_error"
		} else if validationErr := adapterv1.ValidateVerdict(verdict, request.CellId); validationErr != nil {
			item.Actual = "invalid_verdict"
		} else {
			item.Actual = verdict.State
			item.Passed = verdict.State == item.Expected
		}
		result.Passed = result.Passed && item.Passed
		result.Cases = append(result.Cases, item)
	}
	return result, nil
}

func validateAddress(address string) error {
	if strings.HasPrefix(address, "unix://") {
		return nil
	}
	parsed, err := url.Parse("dns://" + address)
	if err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		return errors.New("adapter conformance address must be a loopback host:port or unix socket")
	}
	if host != "127.0.0.1" && host != "::1" && !strings.EqualFold(host, "localhost") {
		return errors.New("adapter conformance TCP is restricted to loopback")
	}
	return nil
}
