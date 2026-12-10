package trafficadapter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	trafficadapterv1 "github.com/webdecoy/botrange/sdk/go/trafficadapterv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	DeclarationSchema = "traffic-adapter.v1"
	RequestSchema     = "challenge-request.v1"
	ResponseSchema    = "challenge-response.v1"
	IsolatedAddress   = "traffic-adapter:8084"
	maxMessageBytes   = 64 << 10
)

var safeIdentifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
var safeDeclarationValue = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

type Declaration struct {
	Schema        string   `json:"schema"`
	Name          string   `json:"name"`
	Version       string   `json:"version"`
	Capabilities  []string `json:"capabilities"`
	ApplicableOAT []string `json:"applicable_oat"`
	HumanOperated bool     `json:"human_operated"`
	FixtureOnly   bool     `json:"fixture_only"`
}

type SolveRequest struct {
	Schema        string `json:"schema"`
	CellID        string `json:"cell_id"`
	ChallengeType string `json:"challenge_type"`
	ChallengeID   string `json:"challenge_id"`
}

type SolveResponse struct {
	Schema    string    `json:"schema"`
	State     string    `json:"state"`
	Token     string    `json:"token,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

type Client struct {
	connection *grpc.ClientConn
	client     trafficadapterv1.TrafficAdapterClient
}

func NewClient(address string) (*Client, error) {
	if !allowedHost(address) {
		return nil, errors.New("traffic adapter address must be the isolated service alias or a loopback preflight address")
	}
	connection, err := grpc.NewClient(address,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDisableRetry(),
		grpc.WithNoProxy(),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxMessageBytes), grpc.MaxCallSendMsgSize(maxMessageBytes)),
	)
	if err != nil {
		return nil, fmt.Errorf("create traffic adapter client: %w", err)
	}
	return &Client{connection: connection, client: trafficadapterv1.NewTrafficAdapterClient(connection)}, nil
}

func (c *Client) Declaration(ctx context.Context) (Declaration, error) {
	callContext, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	value, err := c.client.Declare(callContext, &trafficadapterv1.DeclarationRequest{})
	if err != nil {
		return Declaration{}, fmt.Errorf("traffic adapter declaration RPC failed: %w", err)
	}
	declaration := Declaration{Schema: value.GetSchema(), Name: value.GetName(), Version: value.GetVersion(), Capabilities: value.GetCapabilities(), ApplicableOAT: value.GetApplicableOat(), HumanOperated: value.GetHumanOperated(), FixtureOnly: value.GetFixtureOnly()}
	return declaration, ValidateDeclaration(declaration)
}

func (c *Client) Solve(ctx context.Context, request SolveRequest) (SolveResponse, error) {
	if err := ValidateSolveRequest(request); err != nil {
		return SolveResponse{}, err
	}
	callContext, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	value, err := c.client.Solve(callContext, &trafficadapterv1.SolveRequest{Schema: request.Schema, CellId: request.CellID, ChallengeType: request.ChallengeType, ChallengeId: request.ChallengeID})
	if err != nil {
		return SolveResponse{}, fmt.Errorf("traffic adapter solve RPC failed: %w", err)
	}
	response := SolveResponse{Schema: value.GetSchema(), State: value.GetState(), Token: value.GetToken(), Reason: value.GetReason()}
	if value.GetExpiresAt() != nil {
		response.ExpiresAt = value.GetExpiresAt().AsTime()
	}
	if err := ValidateSolveResponse(response, time.Now().UTC()); err != nil {
		return SolveResponse{}, err
	}
	return response, nil
}

func (c *Client) Close() error { return c.connection.Close() }

func ValidateDeclaration(value Declaration) error {
	if value.Schema != DeclarationSchema || !safeDeclarationValue.MatchString(value.Name) || !safeDeclarationValue.MatchString(value.Version) {
		return errors.New("traffic adapter declaration requires schema, name, and version")
	}
	if len(value.Capabilities) == 0 || len(value.Capabilities) > 16 || len(value.ApplicableOAT) == 0 || len(value.ApplicableOAT) > 16 {
		return errors.New("traffic adapter declaration lists are outside compiled bounds")
	}
	for _, item := range append(append([]string{}, value.Capabilities...), value.ApplicableOAT...) {
		if !safeDeclarationValue.MatchString(item) {
			return errors.New("traffic adapter declaration contains an unsafe identifier")
		}
	}
	if !slices.Contains(value.Capabilities, "challenge-token") || !slices.Contains(value.ApplicableOAT, "OAT-009") {
		return errors.New("traffic adapter must explicitly declare challenge-token and OAT-009")
	}
	if value.HumanOperated && value.FixtureOnly {
		return errors.New("fixture-only traffic adapter cannot claim human operation")
	}
	return nil
}

func ValidateSolveRequest(value SolveRequest) error {
	if value.Schema != RequestSchema || len(value.CellID) != 24 || !isLowerHex(value.CellID) || value.ChallengeType != "synthetic-proof" || !safeIdentifier.MatchString(value.ChallengeID) {
		return errors.New("challenge request has an invalid schema, cell binding, type, or identifier")
	}
	return nil
}

func ValidateSolveResponse(value SolveResponse, now time.Time) error {
	if value.Schema != ResponseSchema || !slices.Contains([]string{"observed", "unavailable", "adapter_error"}, value.State) {
		return errors.New("challenge response schema or state is invalid")
	}
	if value.State != "observed" {
		if value.Token != "" || !safeReason(value.Reason) {
			return errors.New("non-observed challenge response requires a reason and cannot contain a token")
		}
		return nil
	}
	if value.Reason != "" || !visibleToken(value.Token) {
		return errors.New("observed challenge response contains invalid token metadata")
	}
	if value.ExpiresAt.IsZero() || value.ExpiresAt.Before(now.Add(-5*time.Second)) || value.ExpiresAt.After(now.Add(10*time.Minute)) {
		return errors.New("observed challenge response expiry is outside the compiled window")
	}
	return nil
}

func allowedHost(hostport string) bool {
	if hostport == "traffic-adapter:8084" {
		return true
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil || host != "127.0.0.1" {
		return false
	}
	value, err := strconv.Atoi(port)
	return err == nil && value >= 1 && value <= 65535
}

func visibleToken(value string) bool {
	if value == "" || len(value) > 2048 {
		return false
	}
	for index := 0; index < len(value); index++ {
		if value[index] < 0x21 || value[index] > 0x7e {
			return false
		}
	}
	return true
}

func safeReason(value string) bool {
	return value != "" && len(value) <= 512 && !strings.ContainsAny(value, "\r\n\x00")
}

func FixtureToken(challengeID string) string {
	sum := sha256.Sum256([]byte("botrange-local-challenge-v1\x00" + challengeID))
	return hex.EncodeToString(sum[:])
}

func isLowerHex(value string) bool {
	for _, character := range value {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}
