package ownership

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/schemaio"
	"golang.org/x/net/dns/dnsmessage"
)

func TestProofBindsCompleteScopeAndThirtyDayExpiry(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	target, _ := url.Parse("https://example.test:8443")
	nonce := "0123456789abcdef"
	proof := Proof{Schema: "ownership-proof.v1", Nonce: nonce, Scheme: "https", Host: "example.test", Port: 8443, MaxPosture: "observe", ExpiresAt: now.Add(29 * 24 * time.Hour)}
	if err := Validate(proof, target, nonce, false, "observe", 8443, now); err != nil {
		t.Fatal(err)
	}
	mutations := []func(*Proof){func(p *Proof) { p.Nonce = "wrong" }, func(p *Proof) { p.Port = 443 }, func(p *Proof) { p.AllowSubdomains = true }, func(p *Proof) { p.MaxPosture = "aggressive" }, func(p *Proof) { p.ExpiresAt = now.Add(31 * 24 * time.Hour) }}
	for i, mutate := range mutations {
		copy := proof
		mutate(&copy)
		if err := Validate(copy, target, nonce, false, "observe", 8443, now); err == nil {
			t.Errorf("mutation %d accepted", i)
		}
	}
}

func TestProofMatchesPublishedSchema(t *testing.T) {
	proof := Proof{Schema: "ownership-proof.v1", Nonce: "0123456789abcdef", Scheme: "https", Host: "owned.example", Port: 443, MaxPosture: "observe", ExpiresAt: time.Unix(1_800_000_000, 0).UTC()}
	data, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "proof.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := schemaio.ValidateFile(filepath.Join("..", "..", "schemas", "ownership-proof.v1.schema.json"), path); err != nil {
		t.Fatal(err)
	}
}

func TestProofDecoderRejectsUnknownFieldsAndTrailingValues(t *testing.T) {
	for _, raw := range []string{
		`{"schema":"ownership-proof.v1","unexpected":true}`,
		`{"schema":"ownership-proof.v1"} {"schema":"ownership-proof.v1"}`,
	} {
		var proof Proof
		if err := decodeProof([]byte(raw), &proof); err == nil {
			t.Fatalf("invalid proof was accepted: %s", raw)
		}
	}
}

func TestVerifyUsesResolverBackedDNSProofWithoutTargetConnection(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	proof := Proof{
		Schema: "ownership-proof.v1", Nonce: "local-fixture-nonce", Scheme: "https", Host: "owned.example", Port: 443,
		MaxPosture: "observe", ExpiresAt: now.Add(24 * time.Hour),
	}
	proofJSON, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	resolver, queries := newLocalDNSResolver(t, Prefix+string(proofJSON))
	target := model.TargetConfig{Mode: model.TargetExternal, BaseURL: "https://owned.example", VerificationNonce: proof.Nonce}
	record, err := verifyWithResolver(context.Background(), target, "observe", now, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if record.Method != "dns_txt" || record.Proof != proof || !record.VerifiedAt.Equal(now) {
		t.Fatalf("unexpected ownership record: %+v", record)
	}
	queries.Lock()
	defer queries.Unlock()
	if queries.names["owned.example."] == 0 || queries.names["_botrange.owned.example."] == 0 {
		t.Fatalf("resolver did not receive both address and proof queries: %+v", queries.names)
	}
}

type dnsQueries struct {
	sync.Mutex
	names map[string]int
}

func newLocalDNSResolver(t *testing.T, proofTXT string) (*net.Resolver, *dnsQueries) {
	t.Helper()
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = packet.Close() })
	queries := &dnsQueries{names: map[string]int{}}
	go func() {
		buffer := make([]byte, 2048)
		for {
			count, peer, readErr := packet.ReadFrom(buffer)
			if readErr != nil {
				return
			}
			var parser dnsmessage.Parser
			header, parseErr := parser.Start(buffer[:count])
			if parseErr != nil {
				continue
			}
			question, parseErr := parser.Question()
			if parseErr != nil {
				continue
			}
			name := question.Name.String()
			queries.Lock()
			queries.names[name]++
			queries.Unlock()
			builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, Authoritative: true, RecursionAvailable: true})
			builder.EnableCompression()
			if builder.StartQuestions() != nil || builder.Question(question) != nil || builder.StartAnswers() != nil {
				continue
			}
			resourceHeader := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}
			switch {
			case name == "owned.example." && question.Type == dnsmessage.TypeA:
				resourceHeader.Type = dnsmessage.TypeA
				if builder.AResource(resourceHeader, dnsmessage.AResource{A: [4]byte{8, 8, 8, 8}}) != nil {
					continue
				}
			case name == "_botrange.owned.example." && question.Type == dnsmessage.TypeTXT:
				resourceHeader.Type = dnsmessage.TypeTXT
				if builder.TXTResource(resourceHeader, dnsmessage.TXTResource{TXT: []string{proofTXT}}) != nil {
					continue
				}
			}
			response, buildErr := builder.Finish()
			if buildErr == nil {
				_, _ = packet.WriteTo(response, peer)
			}
		}
	}()
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", packet.LocalAddr().String())
		},
	}
	return resolver, queries
}
