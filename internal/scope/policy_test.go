package scope

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"strings"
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

type familyResolver struct {
	answers  map[string][]netip.Addr
	errors   map[string]error
	networks []string
}

func (r *familyResolver) LookupNetIP(_ context.Context, network, _ string) ([]netip.Addr, error) {
	r.networks = append(r.networks, network)
	return r.answers[network], r.errors[network]
}

func TestLocalPolicyResolvesIPv4WithoutWaitingForUnrelatedAAAA(t *testing.T) {
	resolver := &familyResolver{answers: map[string][]netip.Addr{
		"ip4": {netip.MustParseAddr("10.88.0.2")},
	}}
	p, err := NewWithResolver(model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://reference:8080"}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("http://reference:8080/catalog")
	addresses, err := p.ValidateURL(context.Background(), u)
	if err != nil {
		t.Fatal(err)
	}
	if len(addresses) != 1 || addresses[0].String() != "10.88.0.2" {
		t.Fatalf("unexpected local addresses: %v", addresses)
	}
	if len(resolver.networks) != 1 || resolver.networks[0] != "ip4" {
		t.Fatalf("local reference lookup queried unexpected families: %v", resolver.networks)
	}
}

func TestLocalPolicyFallsBackToIPv6WhenIPv4IsUnavailable(t *testing.T) {
	resolver := &familyResolver{
		answers: map[string][]netip.Addr{"ip6": {netip.MustParseAddr("fd00::2")}},
		errors:  map[string]error{"ip4": errors.New("no IPv4 answer")},
	}
	p, err := NewWithResolver(model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://reference:8080"}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("http://reference:8080/catalog")
	addresses, err := p.ValidateURL(context.Background(), u)
	if err != nil {
		t.Fatal(err)
	}
	if len(addresses) != 1 || addresses[0].String() != "fd00::2" {
		t.Fatalf("unexpected IPv6 fallback addresses: %v", addresses)
	}
	if got := strings.Join(resolver.networks, ","); got != "ip4,ip6" {
		t.Fatalf("unexpected local lookup order: %s", got)
	}
}

func TestLocalPolicyUsesPinnedOCIAddressWithoutChangingHostname(t *testing.T) {
	policy, err := NewWithPinnedAddresses(model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://reference:8080"}, []string{"10.88.0.7"})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("http://reference:8080/catalog")
	addresses, err := policy.ValidateURL(context.Background(), u)
	if err != nil || len(addresses) != 1 || addresses[0].String() != "10.88.0.7" {
		t.Fatalf("pinned resolution = %v, error = %v", addresses, err)
	}
	for _, test := range []struct {
		name   string
		target model.TargetConfig
		value  string
	}{
		{name: "external mode", target: model.TargetConfig{Mode: model.TargetExternal, BaseURL: "https://owned.example"}, value: "8.8.8.8"},
		{name: "public local address", target: model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://reference:8080"}, value: "8.8.8.8"},
		{name: "hostname", target: model.TargetConfig{Mode: model.TargetLocal, BaseURL: "http://reference:8080"}, value: "reference"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewWithPinnedAddresses(test.target, []string{test.value}); err == nil {
				t.Fatal("unsafe pinned target address accepted")
			}
		})
	}
}

func TestExternalPolicyStillRevalidatesAllAddressFamilies(t *testing.T) {
	resolver := &familyResolver{answers: map[string][]netip.Addr{
		"ip": {netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("2001:4860:4860::8888")},
	}}
	p, err := NewWithResolver(model.TargetConfig{Mode: model.TargetExternal, BaseURL: "https://owned.example"}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://owned.example/")
	addresses, err := p.ValidateURL(context.Background(), u)
	if err != nil {
		t.Fatal(err)
	}
	if len(addresses) != 2 {
		t.Fatalf("external answer families were lost: %v", addresses)
	}
	if len(resolver.networks) != 1 || resolver.networks[0] != "ip" {
		t.Fatalf("external lookup did not request all address families: %v", resolver.networks)
	}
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
