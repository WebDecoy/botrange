package scope

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/webdecoy/botrange/internal/model"
)

type Policy struct {
	mode            model.TargetMode
	scheme          string
	host            string
	port            string
	allowSubdomains bool
	resolver        Resolver
}

type Resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

type pinnedResolver struct {
	addresses []netip.Addr
}

func (r pinnedResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return append([]netip.Addr(nil), r.addresses...), nil
}

func New(target model.TargetConfig) (*Policy, error) {
	return NewWithResolver(target, net.DefaultResolver)
}

func NewWithPinnedAddresses(target model.TargetConfig, raw []string) (*Policy, error) {
	if target.Mode != model.TargetLocal {
		return nil, errors.New("pinned target addresses are limited to local OCI targets")
	}
	if len(raw) == 0 || len(raw) > 8 {
		return nil, errors.New("pinned target addresses require 1..8 entries")
	}
	addresses := make([]netip.Addr, 0, len(raw))
	for _, value := range raw {
		address, err := netip.ParseAddr(value)
		if err != nil {
			return nil, fmt.Errorf("invalid pinned target address %q", value)
		}
		address = address.Unmap()
		if !address.IsLoopback() && !address.IsPrivate() {
			return nil, fmt.Errorf("pinned target address %s is not local or private", address)
		}
		addresses = append(addresses, address)
	}
	return NewWithResolver(target, pinnedResolver{addresses: addresses})
}

func NewWithResolver(target model.TargetConfig, resolver Resolver) (*Policy, error) {
	if resolver == nil {
		return nil, errors.New("resolver is required")
	}
	u, err := url.Parse(target.BaseURL)
	if err != nil {
		return nil, err
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return &Policy{mode: target.Mode, scheme: u.Scheme, host: strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")), port: port, allowSubdomains: target.AllowSubdomains, resolver: resolver}, nil
}

func (p *Policy) ValidateURL(ctx context.Context, candidate *url.URL) ([]netip.Addr, error) {
	if candidate == nil || candidate.User != nil {
		return nil, errors.New("URL is missing or contains userinfo")
	}
	if candidate.Scheme != p.scheme {
		return nil, fmt.Errorf("scheme %q is outside verified scope", candidate.Scheme)
	}
	host := strings.ToLower(strings.TrimSuffix(candidate.Hostname(), "."))
	if host != p.host && !(p.allowSubdomains && strings.HasSuffix(host, "."+p.host)) {
		return nil, fmt.Errorf("host %q is outside verified scope", host)
	}
	port := candidate.Port()
	if port == "" {
		if candidate.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	if port != p.port {
		return nil, fmt.Errorf("port %q is outside verified scope", port)
	}
	addresses, err := p.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, address := range addresses {
		if err := p.validateAddress(address); err != nil {
			return nil, fmt.Errorf("resolved address %s: %w", address, err)
		}
	}
	return addresses, nil
}

func (p *Policy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("network %q is denied", network)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	u := &url.URL{Scheme: p.scheme, Host: net.JoinHostPort(host, port)}
	addresses, err := p.ValidateURL(ctx, u)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{}
	var failures []error
	for _, resolved := range addresses {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(resolved.String(), port))
		if err == nil {
			return conn, nil
		}
		failures = append(failures, err)
	}
	return nil, errors.Join(failures...)
}

func (p *Policy) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if address, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{address.Unmap()}, nil
	}
	network := "ip"
	if p.mode == model.TargetLocal {
		// Rootless OCI DNS implementations may return the private IPv4 answer
		// immediately but leave the concurrent AAAA lookup unanswered until the
		// resolver's five-second timeout. The local reference networks created by
		// BotRange are IPv4 networks, so resolve that family directly. Fall back
		// to IPv6 for an explicitly IPv6-only local fixture. External targets keep
		// resolving both families so every reachable answer is revalidated.
		network = "ip4"
	}
	values, err := p.resolver.LookupNetIP(ctx, network, host)
	if p.mode == model.TargetLocal && (err != nil || len(values) == 0) {
		ipv4Err := err
		values, err = p.resolver.LookupNetIP(ctx, "ip6", host)
		if err != nil && ipv4Err != nil {
			err = errors.Join(ipv4Err, err)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("resolve %q: %w", host, err)
	}
	if len(values) == 0 {
		return nil, fmt.Errorf("resolve %q returned no addresses", host)
	}
	out := make([]netip.Addr, 0, len(values))
	for _, value := range values {
		out = append(out, value.Unmap())
	}
	return out, nil
}

func (p *Policy) validateAddress(address netip.Addr) error {
	if p.mode == model.TargetLocal {
		if !address.IsLoopback() && !address.IsPrivate() {
			return errors.New("local reference scope requires loopback or an isolated private network")
		}
		return nil
	}
	if !address.IsValid() || address.IsUnspecified() || address.IsLoopback() || address.IsPrivate() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() {
		return errors.New("non-public destination denied for external scope")
	}
	if isDocumentation(address) || isCloudMetadata(address) {
		return errors.New("reserved destination denied for external scope")
	}
	if embedded, ok := nat64IPv4(address); ok {
		if err := p.validateAddress(embedded); err != nil {
			return fmt.Errorf("NAT64 embedded destination %s denied: %w", embedded, err)
		}
	}
	if isSpecialUse(address) {
		return errors.New("special-use destination denied for external scope")
	}
	return nil
}

func isDocumentation(a netip.Addr) bool {
	prefixes := []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"}
	for _, raw := range prefixes {
		p := netip.MustParsePrefix(raw)
		if p.Contains(a) {
			return true
		}
	}
	return false
}
func isCloudMetadata(a netip.Addr) bool {
	return a == netip.MustParseAddr("169.254.169.254") || a == netip.MustParseAddr("100.100.100.200")
}

func isSpecialUse(a netip.Addr) bool {
	prefixes := []string{"100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4", "64:ff9b:1::/48"}
	for _, raw := range prefixes {
		if netip.MustParsePrefix(raw).Contains(a) {
			return true
		}
	}
	return false
}

func nat64IPv4(a netip.Addr) (netip.Addr, bool) {
	if !netip.MustParsePrefix("64:ff9b::/96").Contains(a) {
		return netip.Addr{}, false
	}
	bytes := a.As16()
	return netip.AddrFrom4([4]byte{bytes[12], bytes[13], bytes[14], bytes[15]}), true
}
func CanonicalPort(raw string) (int, error) {
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > 65535 {
		return 0, errors.New("invalid port")
	}
	return value, nil
}
