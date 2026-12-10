package scope

import (
	"context"
	"net/netip"
	"net/url"
	"testing"

	"github.com/webdecoy/botrange/internal/model"
)

func TestLocalPolicyRejectsScopeEscapes(t *testing.T) {
	p, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:8787"})
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"https://127.0.0.1:8787/", "http://127.0.0.1:9999/", "http://localhost:8787/", "http://169.254.169.254:8787/"} {
		u, _ := url.Parse(raw)
		if _, err := p.ValidateURL(context.Background(), u); err == nil {
			t.Errorf("expected denial for %s", raw)
		}
	}
}

type sequenceResolver struct {
	answers [][]netip.Addr
	index   int
}

func (r *sequenceResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	answer := r.answers[r.index]
	if r.index < len(r.answers)-1 {
		r.index++
	}
	return answer, nil
}

func TestExternalPolicyRevalidatesEveryDNSAnswer(t *testing.T) {
	p, err := New(model.TargetConfig{Mode: model.TargetExternal, BaseURL: "https://owned.example"})
	if err != nil {
		t.Fatal(err)
	}
	p.resolver = &sequenceResolver{answers: [][]netip.Addr{{netip.MustParseAddr("8.8.8.8")}, {netip.MustParseAddr("169.254.169.254")}}}
	u, _ := url.Parse("https://owned.example/")
	if _, err := p.ValidateURL(context.Background(), u); err != nil {
		t.Fatalf("first public answer rejected: %v", err)
	}
	if _, err := p.ValidateURL(context.Background(), u); err == nil {
		t.Fatal("rebound metadata answer was allowed")
	}
}

func TestExternalPolicyRejectsNAT64AndSpecialUseBypasses(t *testing.T) {
	for _, address := range []string{"64:ff9b::a9fe:a9fe", "64:ff9b:1::1", "100.64.0.1", "198.18.0.1", "240.0.0.1"} {
		host := address
		if netip.MustParseAddr(address).Is6() {
			host = "[" + address + "]"
		}
		p, err := New(model.TargetConfig{Mode: model.TargetExternal, BaseURL: "https://" + host})
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse("https://" + host + "/")
		if _, err := p.ValidateURL(context.Background(), u); err == nil {
			t.Errorf("special destination %s was allowed", address)
		}
	}
}

func TestDialContextRejectsUDPAndQUICNetworks(t *testing.T) {
	p, err := New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://127.0.0.1:8787"})
	if err != nil {
		t.Fatal(err)
	}
	for _, network := range []string{"udp", "udp4", "udp6", "unix"} {
		if _, err := p.DialContext(context.Background(), network, "127.0.0.1:8787"); err == nil {
			t.Errorf("network %s was allowed", network)
		}
	}
}

func TestExternalPolicyRejectsReservedAddresses(t *testing.T) {
	p, err := New(model.TargetConfig{Mode: model.TargetExternal, BaseURL: "https://192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://192.0.2.1/")
	if _, err := p.ValidateURL(context.Background(), u); err == nil {
		t.Fatal("documentation address was allowed")
	}
}
