package sitecheck

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// commonNames are the subdomains most sites use. They are checked by DNS
// only, so finding them contacts no third party.
var commonNames = []string{"www", "api", "app", "dashboard", "docs", "blog", "shop", "store", "admin", "login", "auth", "account", "my", "portal", "support", "help", "status", "cdn", "static", "m", "dev", "staging"}

const (
	subdomainLookupTimeout = 4 * time.Second
	certificateLogTimeout  = 15 * time.Second
	certificateLogBytes    = 4 << 20
)

// SubdomainOptions bound subdomain discovery.
type SubdomainOptions struct {
	// Max is the most hosts returned, the site itself included.
	Max int
	// CertificateLog also asks the public certificate transparency search at
	// crt.sh which names have had certificates. It sends the domain name to
	// that service.
	CertificateLog bool
	// Lookup resolves a host. Nil uses the system resolver.
	Lookup func(ctx context.Context, host string) ([]string, error)
	// CertificateLogURL overrides the search address, for tests.
	CertificateLogURL string
	// Scheme is the scheme the hosts will be checked with. Empty is https.
	Scheme string
	// Reach reports whether a host accepts a connection. Nil uses Reachable.
	Reach func(ctx context.Context, host string) error
}

// Subdomains returns hosts under the site's domain that resolve, the site's
// own host first. Names come from a short list of common subdomains and,
// when asked, from public certificate records. Discovery is best effort: a
// name that neither source knows is not found.
func Subdomains(ctx context.Context, host string, options SubdomainOptions) (hosts []string, notes []string) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	domain := strings.TrimPrefix(host, "www.")
	lookup := options.Lookup
	if lookup == nil {
		lookup = net.DefaultResolver.LookupHost
	}
	candidates := []string{host, domain}
	for _, name := range commonNames {
		candidates = append(candidates, name+"."+domain)
	}
	if options.CertificateLog {
		logged, err := certificateNames(ctx, domain, options.CertificateLogURL)
		if err != nil {
			notes = append(notes, "certificate records were unavailable ("+err.Error()+"); only common names were tried")
		}
		candidates = append(candidates, logged...)
	}
	reach := options.Reach
	if reach == nil {
		scheme := options.Scheme
		if scheme == "" {
			scheme = "https"
		}
		reach = func(ctx context.Context, name string) error {
			return Reachable(ctx, &url.URL{Scheme: scheme, Host: name, Path: "/"})
		}
	}
	resolve := func(name string) []string {
		resolveCtx, cancel := context.WithTimeout(ctx, subdomainLookupTimeout)
		defer cancel()
		addresses, err := lookup(resolveCtx, name)
		if err != nil {
			return nil
		}
		slices.Sort(addresses)
		return addresses
	}
	// A domain with a wildcard record resolves every name, so resolving says
	// nothing there. A made-up name shows what the wildcard answers with:
	// names that resolve the same way are kept only when the made-up name
	// serves nothing and they do.
	madeUp := madeUpLabel() + "." + domain
	wildcard := resolve(madeUp)
	wildcardServes := len(wildcard) > 0 && reach(ctx, madeUp) == nil
	leftOut := 0
	seen := map[string]bool{}
	for _, candidate := range candidates {
		if seen[candidate] || !validHost(candidate, domain) {
			continue
		}
		seen[candidate] = true
		addresses := resolve(candidate)
		if len(addresses) == 0 {
			continue
		}
		if len(wildcard) > 0 && candidate != host && candidate != domain && slices.Equal(addresses, wildcard) {
			if wildcardServes || reach(ctx, candidate) != nil {
				leftOut++
				continue
			}
		}
		hosts = append(hosts, candidate)
		if options.Max > 0 && len(hosts) == options.Max {
			notes = append(notes, "stopped at the limit of hosts to check; raise --max-subdomains for more")
			break
		}
	}
	if leftOut > 0 {
		notes = append(notes, fmt.Sprintf("this domain resolves every name, so %d names that answered like a made-up name were left out", leftOut))
	}
	return hosts, notes
}

func madeUpLabel() string {
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		return "botrange-check-0000000000000000"
	}
	return "botrange-check-" + hex.EncodeToString(random)
}

// validHost keeps names inside the domain and drops wildcards and anything
// that is not a plain DNS name.
func validHost(candidate, domain string) bool {
	if candidate != domain && !strings.HasSuffix(candidate, "."+domain) {
		return false
	}
	if len(candidate) > 253 {
		return false
	}
	for _, label := range strings.Split(candidate, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, character := range label {
			if !(character >= 'a' && character <= 'z') && !(character >= '0' && character <= '9') && character != '-' {
				return false
			}
		}
	}
	return true
}

func certificateNames(ctx context.Context, domain, override string) ([]string, error) {
	address := "https://crt.sh/"
	if override != "" {
		address = override
	}
	query := url.Values{"q": {"%." + domain}, "output": {"json"}}
	ctx, cancel := context.WithTimeout(ctx, certificateLogTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address+"?"+query.Encode(), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "botrange-check")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return nil, errShort("the search did not answer")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errShort("the search returned HTTP " + http.StatusText(response.StatusCode))
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, certificateLogBytes))
	if err != nil {
		return nil, errShort("the search answer was unreadable")
	}
	var records []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, errShort("the search answer was unreadable")
	}
	names := []string{}
	for _, record := range records {
		for _, name := range strings.Split(record.NameValue, "\n") {
			name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
			if name != "" && !strings.Contains(name, "*") && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return names, nil
}

type errShort string

func (e errShort) Error() string { return string(e) }
