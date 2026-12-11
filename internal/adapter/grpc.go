package adapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	adapterv1 "github.com/webdecoy/botrange/sdk/go/adapterv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type grpcAdapter struct {
	connection  *grpc.ClientConn
	client      adapterv1.DetectorAdapterClient
	declaration *adapterv1.Declaration
	redact      map[string]bool
}

func newGRPCAdapter(options map[string]string) (*grpcAdapter, error) {
	address := strings.TrimSpace(options["address"])
	if address == "" {
		return nil, errors.New("grpc-oci adapter address is injected only by the isolated run orchestrator")
	}
	if !allowedGRPCAdapterAddress(address) {
		return nil, errors.New("grpc-oci adapter address must be an inspected IP on port 8082 or a loopback preflight address")
	}
	connection, err := grpc.NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(1<<20), grpc.MaxCallSendMsgSize(1<<20)))
	if err != nil {
		return nil, err
	}
	client := adapterv1.NewDetectorAdapterClient(connection)
	var declaration *adapterv1.Declaration
	var lastErr error
	for attempt := 0; attempt < 40; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		declaration, lastErr = client.Declare(ctx, &adapterv1.DeclarationRequest{})
		cancel()
		if lastErr == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if lastErr != nil {
		_ = connection.Close()
		return nil, fmt.Errorf("external adapter Declare RPC: %w", lastErr)
	}
	if err := adapterv1.ValidateDeclaration(declaration); err != nil {
		_ = connection.Close()
		return nil, fmt.Errorf("external adapter declaration: %w", err)
	}
	if declaration.SupportsAsync && (declaration.VerdictWindowSeconds == 0 || declaration.VerdictWindowSeconds > 60) {
		_ = connection.Close()
		return nil, errors.New("asynchronous adapter verdict window must be 1..60 seconds")
	}
	if expected := options["expected_name"]; expected != "" && declaration.Name != expected {
		_ = connection.Close()
		return nil, fmt.Errorf("external adapter name changed after preflight: got %q want %q", declaration.Name, expected)
	}
	if expected := options["expected_version"]; expected != "" && declaration.Version != expected {
		_ = connection.Close()
		return nil, fmt.Errorf("external adapter version changed after preflight: got %q want %q", declaration.Version, expected)
	}
	redact := map[string]bool{}
	if raw := options["redact_headers_json"]; raw != "" {
		var names []string
		if err := json.Unmarshal([]byte(raw), &names); err != nil || len(names) > 128 {
			_ = connection.Close()
			return nil, errors.New("injected adapter header-redaction policy is invalid")
		}
		for _, name := range names {
			name = strings.ToLower(strings.TrimSpace(name))
			if name == "" || strings.ContainsAny(name, "\r\n") {
				_ = connection.Close()
				return nil, errors.New("injected adapter header-redaction policy contains an invalid name")
			}
			redact[name] = true
		}
	}
	return &grpcAdapter{connection: connection, client: client, declaration: declaration, redact: redact}, nil
}

func allowedGRPCAdapterAddress(address string) bool {
	host, port, splitErr := net.SplitHostPort(address)
	parsedIP := net.ParseIP(host)
	portNumber, portErr := strconv.Atoi(port)
	return splitErr == nil && parsedIP != nil && portErr == nil && portNumber >= 1 && portNumber <= 65535 && (portNumber == 8082 || parsedIP.IsLoopback())
}

func (g *grpcAdapter) Declaration() Declaration {
	capabilities := []string{"grpc", "synchronous"}
	if g.declaration.SupportsAsync {
		capabilities[1] = "asynchronous"
	}
	return Declaration{
		Schema:             g.declaration.Schema,
		ID:                 g.declaration.Name,
		Version:            g.declaration.Version,
		Capabilities:       capabilities,
		EvidencePlanes:     append([]string(nil), g.declaration.EvidencePlanes...),
		ApplicableRuntimes: append([]string(nil), g.declaration.ApplicableRuntimes...),
		ApplicableOAT:      append([]string(nil), g.declaration.ApplicableOat...),
	}
}

func (g *grpcAdapter) Evaluate(cell model.Cell, observations []model.HTTPObservation) model.Verdict {
	return g.EvaluateContext(context.Background(), cell, observations)
}

func (g *grpcAdapter) EvaluateContext(parent context.Context, cell model.Cell, observations []model.HTTPObservation) model.Verdict {
	declaration := g.Declaration()
	defer g.connection.Close()
	if !slices.Contains(declaration.ApplicableRuntimes, cell.Runtime) || !hasIntersection(declaration.ApplicableOAT, cell.OAT) {
		verdict := baseVerdict(cell, "external gRPC adapter "+declaration.ID)
		verdict.State = "not_applicable"
		verdict.Reason = "external adapter declaration does not cover this runtime and OAT combination"
		return verdict
	}
	request := &adapterv1.EvaluateRequest{Schema: "adapter-request.v1", CellId: cell.ID, Runtime: cell.Runtime, Oat: append([]string(nil), cell.OAT...)}
	for _, observation := range observations {
		item := &adapterv1.Observation{Sequence: uint32(observation.Sequence), ResponseStatus: uint32(observation.ResponseStatus), ResponseHeaders: externalResponseHeaders(observation.ResponseHeaders, g.redact)}
		if !observation.FinishedAt.IsZero() {
			item.ObservedAt = timestamppb.New(observation.FinishedAt)
		}
		request.Observations = append(request.Observations, item)
	}
	if err := adapterv1.ValidateEvaluateRequest(request); err != nil {
		return externalFailure(cell, declaration, "adapter_error", err.Error())
	}
	timeout := 10 * time.Second
	if g.declaration.SupportsAsync {
		timeout = time.Duration(g.declaration.VerdictWindowSeconds)*time.Second + time.Second
	}
	started := time.Now().UTC()
	ctx, cancel := context.WithTimeout(parent, timeout)
	response, err := g.client.Evaluate(ctx, request)
	cancel()
	latency := time.Since(started).Milliseconds()
	if err != nil {
		return externalFailure(cell, declaration, "adapter_error", "external adapter Evaluate RPC: "+err.Error())
	}
	if err := adapterv1.ValidateVerdict(response, cell.ID); err != nil {
		return externalFailure(cell, declaration, "adapter_error", "external adapter returned an invalid verdict: "+err.Error())
	}
	verdict := model.Verdict{
		Schema: response.Schema, CellID: response.CellId, Classification: response.Classification,
		Identity: response.Identity, Action: response.Action, BusinessEffect: "unobserved",
		State: response.State, Reason: response.Reason, Applicable: response.State == "observed",
		LatencyMillis: &latency,
		Provenance: model.Provenance{Observer: model.PlaneDetector, Implementation: declaration.ID, ImplementationVer: declaration.Version,
			CapturedAt: time.Now().UTC(), TransportAttribution: "verdict supplied by an OCI-isolated gRPC adapter from bounded response metadata"},
	}
	if response.ObservedAt != nil && response.ObservedAt.IsValid() {
		observed := response.ObservedAt.AsTime()
		verdict.ObservedAt = &observed
	} else if response.State == "observed" {
		observed := time.Now().UTC()
		verdict.ObservedAt = &observed
	}
	return verdict
}

func externalFailure(cell model.Cell, declaration Declaration, state, reason string) model.Verdict {
	verdict := baseVerdict(cell, "external gRPC adapter "+declaration.ID)
	verdict.State = state
	verdict.Reason = reason
	verdict.Provenance.ImplementationVer = declaration.Version
	return verdict
}

func externalResponseHeaders(headers model.Headers, redact map[string]bool) map[string]string {
	out := map[string]string{}
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		values := headers[key]
		lower := strings.ToLower(strings.TrimSpace(key))
		if lower == "" || len(key) > 256 || len(values) == 0 || redact[lower] || sensitiveAdapterHeader(lower) || len(out) >= 128 {
			continue
		}
		value := values[0]
		if len(value) > 4096 {
			value = value[:4096]
		}
		out[key] = value
	}
	return out
}

func sensitiveAdapterHeader(lower string) bool {
	return lower == "set-cookie" || lower == "cookie" || lower == "authorization" || lower == "proxy-authorization" ||
		strings.Contains(lower, "api-key") || strings.Contains(lower, "token") || strings.Contains(lower, "secret")
}

func hasIntersection(left, right []string) bool {
	for _, value := range left {
		if slices.Contains(right, value) {
			return true
		}
	}
	return false
}
