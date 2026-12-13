package adapterv1

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/test/bufconn"
)

type conformanceFixtures struct {
	Cases []struct {
		Name    string `json:"name"`
		Request struct {
			Schema  string   `json:"schema"`
			CellID  string   `json:"cell_id"`
			Runtime string   `json:"runtime"`
			OAT     []string `json:"oat"`
			Status  int      `json:"status"`
		} `json:"request"`
		Verdict struct {
			State string `json:"state"`
		} `json:"verdict"`
	} `json:"cases"`
}

func loadConformanceFixtures(t *testing.T) conformanceFixtures {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "conformance", "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixtures conformanceFixtures
	if err := json.Unmarshal(data, &fixtures); err != nil || len(fixtures.Cases) == 0 {
		t.Fatalf("invalid shared conformance fixture: %v", err)
	}
	return fixtures
}

type fixtureAdapter struct {
	UnimplementedDetectorAdapterServer
}

func (fixtureAdapter) Declare(context.Context, *DeclarationRequest) (*Declaration, error) {
	return &Declaration{Schema: "detector.v1", Name: "conformance-fixture", Version: "1.0.0", EvidencePlanes: []string{"target"}, ApplicableRuntimes: []string{"R0", "R1", "R2"}, ApplicableOat: []string{"OAT-008", "OAT-011", "OAT-018"}}, nil
}

func (fixtureAdapter) Evaluate(_ context.Context, request *EvaluateRequest) (*Verdict, error) {
	verdict := &Verdict{Schema: "verdict.v1", CellId: request.CellId, Classification: "unknown", Identity: "unresolved", Action: "unknown"}
	if request.Runtime == "R3" {
		verdict.State, verdict.Reason = "not_applicable", "runtime is not declared by adapter"
	} else if len(request.Observations) == 0 || request.Observations[0].ResponseStatus != 403 {
		verdict.State, verdict.Reason = "unavailable", "detector evidence was not supplied"
	} else {
		verdict.State, verdict.Classification, verdict.Action = "observed", "automation", "block"
	}
	return verdict, nil
}

func TestLoopbackGRPCConformanceAndUnavailableSemantics(t *testing.T) {
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	RegisterDetectorAdapterServer(server, fixtureAdapter{})
	go func() { _ = server.Serve(listener) }()
	defer server.Stop()
	connection, err := grpc.NewClient("passthrough:///bufnet", grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }), grpc.WithInsecure())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	client := NewDetectorAdapterClient(connection)
	declaration, err := client.Declare(context.Background(), &DeclarationRequest{})
	if err != nil || ValidateDeclaration(declaration) != nil {
		t.Fatalf("invalid declaration: %+v %v", declaration, err)
	}
	fixtures := loadConformanceFixtures(t)
	for index, fixture := range fixtures.Cases {
		request := &EvaluateRequest{Schema: fixture.Request.Schema, CellId: fixture.Request.CellID, Runtime: fixture.Request.Runtime, Oat: fixture.Request.OAT, Observations: []*Observation{{Sequence: 1, ResponseStatus: uint32(fixture.Request.Status)}}}
		if err := ValidateEvaluateRequest(request); err != nil {
			t.Fatal(err)
		}
		verdict, err := client.Evaluate(context.Background(), request)
		if err != nil || ValidateVerdict(verdict, request.CellId) != nil || verdict.State != fixture.Verdict.State {
			t.Fatalf("case %d %q failed: %+v %v", index, fixture.Name, verdict, err)
		}
	}
}

func TestRejectsFabricatedUnavailableVerdict(t *testing.T) {
	verdict := &Verdict{Schema: "verdict.v1", CellId: "cell", Classification: "automation", Identity: "unresolved", Action: "block", State: "unavailable", Reason: "missing"}
	if err := ValidateVerdict(verdict, "cell"); err == nil {
		t.Fatal("unavailable verdict fabricated a detection outcome")
	}
}
