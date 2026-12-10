package ownership

import (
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
	if target.Mode != model.TargetExternal {
		return Record{}, errors.New("ownership proof is only used for verified_external targets")
	}
	u, err := url.Parse(target.BaseURL)
	if err != nil {
		return Record{}, err
	}
	policy, err := scope.New(target)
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
	texts, dnsErr := net.DefaultResolver.LookupTXT(ctx, "_botrange."+u.Hostname())
	for _, text := range texts {
		if !strings.HasPrefix(text, Prefix) {
			continue
		}
		var proof Proof
		if err := json.Unmarshal([]byte(strings.TrimPrefix(text, Prefix)), &proof); err == nil {
			if err := validate(proof); err == nil {
				return Record{Proof: proof, Method: "dns_txt", VerifiedAt: now.UTC()}, nil
			}
		}
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DialContext: policy.DialContext}, Timeout: 5 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return errors.New("ownership proof redirects are denied")
	}}
	proofURL := u.Scheme + "://" + u.Host + "/.well-known/botrange-verification.json"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, proofURL, nil)
	response, httpErr := client.Do(req)
	if httpErr == nil {
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 16<<10))
		if err == nil && response.StatusCode == http.StatusOK {
			var proof Proof
			if err := json.Unmarshal(body, &proof); err == nil {
				if err := validate(proof); err == nil {
					return Record{Proof: proof, Method: "well_known", VerifiedAt: now.UTC()}, nil
				}
			}
		}
	}
	return Record{}, fmt.Errorf("ownership verification failed (dns: %v; well-known: %v)", dnsErr, httpErr)
}

func Validate(proof Proof, target *url.URL, nonce string, allowSubdomains bool, maxPosture string, port int, now time.Time) error {
	if proof.Schema != "ownership-proof.v1" {
		return errors.New("proof schema must be ownership-proof.v1")
	}
	if proof.Nonce == "" || proof.Nonce != nonce {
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
