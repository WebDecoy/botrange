package ownership

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/scope"
)

const Prefix = "botrange-verification="

type Proof struct {
	Schema          string    `json:"schema"`
	Nonce           string    `json:"nonce"`
	Scheme          string    `json:"scheme"`
	Host            string    `json:"host"`
	Port            int       `json:"port"`
	AllowSubdomains bool      `json:"allow_subdomains"`
	MaxPosture      string    `json:"max_posture"`
	ExpiresAt       time.Time `json:"expires_at"`
}

type Record struct {
	Proof      Proof     `json:"proof"`
	Method     string    `json:"method"`
	VerifiedAt time.Time `json:"verified_at"`
}

func Verify(ctx context.Context, target model.TargetConfig, maxPosture string, now time.Time) (Record, error) {
	return verifyWithResolver(ctx, target, maxPosture, now, net.DefaultResolver)
}

type proofResolver interface {
	scope.Resolver
	LookupTXT(context.Context, string) ([]string, error)
}

func verifyWithResolver(ctx context.Context, target model.TargetConfig, maxPosture string, now time.Time, resolver proofResolver) (Record, error) {
	if target.Mode != model.TargetExternal {
		return Record{}, errors.New("ownership proof is only used for verified_external targets")
	}
	u, err := url.Parse(target.BaseURL)
	if err != nil {
		return Record{}, err
	}
	policy, err := scope.NewWithResolver(target, resolver)
	if err != nil {
		return Record{}, err
	}
	if _, err := policy.ValidateURL(ctx, u); err != nil {
		return Record{}, fmt.Errorf("target scope rejected before verification: %w", err)
	}
	expectedPort := 80
	if u.Scheme == "https" {
		expectedPort = 443
	}
	if u.Port() != "" {
		expectedPort, _ = strconv.Atoi(u.Port())
	}
	validate := func(proof Proof) error {
		return Validate(proof, u, target.VerificationNonce, target.AllowSubdomains, maxPosture, expectedPort, now)
	}
	texts, dnsErr := resolver.LookupTXT(ctx, "_botrange."+u.Hostname())
	var dnsProblems []error
	if dnsErr != nil {
		dnsProblems = append(dnsProblems, dnsErr)
	}
	matchingTXT := false
	for _, text := range texts {
		if !strings.HasPrefix(text, Prefix) {
			continue
		}
		matchingTXT = true
		var proof Proof
		if err := decodeProof([]byte(strings.TrimPrefix(text, Prefix)), &proof); err != nil {
			dnsProblems = append(dnsProblems, fmt.Errorf("decode TXT proof: %w", err))
			continue
		}
		if err := validate(proof); err != nil {
			dnsProblems = append(dnsProblems, fmt.Errorf("validate TXT proof: %w", err))
			continue
		}
		return Record{Proof: proof, Method: "dns_txt", VerifiedAt: now.UTC()}, nil
	}
	if !matchingTXT && dnsErr == nil {
		dnsProblems = append(dnsProblems, errors.New("matching TXT proof is absent"))
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DialContext: policy.DialContext}, Timeout: 5 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return errors.New("ownership proof redirects are denied")
	}}
	proofURL := u.Scheme + "://" + u.Host + "/.well-known/botrange-verification.json"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, proofURL, nil)
	response, httpErr := client.Do(req)
	if httpErr == nil {
		defer response.Body.Close()
		body, readErr := io.ReadAll(io.LimitReader(response.Body, (16<<10)+1))
		switch {
		case readErr != nil:
			httpErr = fmt.Errorf("read well-known proof: %w", readErr)
		case len(body) > 16<<10:
			httpErr = errors.New("well-known proof exceeds 16 KiB")
		case response.StatusCode != http.StatusOK:
			httpErr = fmt.Errorf("well-known proof returned HTTP %d", response.StatusCode)
		default:
			var proof Proof
			if err := decodeProof(body, &proof); err != nil {
				httpErr = fmt.Errorf("decode well-known proof: %w", err)
			} else if err := validate(proof); err != nil {
				httpErr = fmt.Errorf("validate well-known proof: %w", err)
			} else {
				return Record{Proof: proof, Method: "well_known", VerifiedAt: now.UTC()}, nil
			}
		}
	}
	return Record{}, fmt.Errorf("ownership verification failed (dns: %v; well-known: %v)", errors.Join(dnsProblems...), httpErr)
}

func decodeProof(data []byte, proof *Proof) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(proof); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

func Validate(proof Proof, target *url.URL, nonce string, allowSubdomains bool, maxPosture string, port int, now time.Time) error {
	if proof.Schema != "ownership-proof.v1" {
		return errors.New("proof schema must be ownership-proof.v1")
	}
	if len(proof.Nonce) < 16 || len(proof.Nonce) > 256 || proof.Nonce != nonce {
		return errors.New("proof nonce mismatch")
	}
	if proof.Scheme != target.Scheme || !strings.EqualFold(strings.TrimSuffix(proof.Host, "."), strings.TrimSuffix(target.Hostname(), ".")) || proof.Port != port {
		return errors.New("proof scope mismatch")
	}
	if proof.AllowSubdomains != allowSubdomains {
		return errors.New("proof subdomain scope mismatch")
	}
	if proof.MaxPosture != maxPosture {
		return errors.New("proof posture mismatch")
	}
	if proof.ExpiresAt.Before(now) {
		return errors.New("proof expired")
	}
	if proof.ExpiresAt.After(now.Add(30 * 24 * time.Hour)) {
		return errors.New("proof expiry exceeds 30-day ceiling")
	}
	return nil
}

func Write(path string, record Record) error {
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}
