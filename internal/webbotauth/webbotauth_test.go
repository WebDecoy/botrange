package webbotauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func TestLocalSignVerifyInvalidAndUnresolved(t *testing.T) {
	dir := t.TempDir()
	privatePath, jwksPath := filepath.Join(dir, "private.pem"), filepath.Join(dir, "jwks.json")
	if _, err := GenerateFiles(privatePath, jwksPath); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1796916000, 0)
	check, err := Sign("https://reference.invalid/catalog", "https://agent.invalid/.well-known/http-message-signatures-directory", "GET", now, 5*time.Minute, privatePath)
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := os.ReadFile(jwksPath)
	if err != nil {
		t.Fatal(err)
	}
	if result := Verify(check, jwks, now.Add(time.Minute)); result.Outcome != "verified" {
		t.Fatalf("valid signature failed: %+v", result)
	}
	tampered := check
	tampered.Request.Path = "/admin"
	if result := Verify(tampered, jwks, now.Add(time.Minute)); result.Outcome != "invalid" {
		t.Fatalf("tampered path accepted: %+v", result)
	}
	missing := check
	missing.KeyID = strings.Repeat("x", 43)
	missing.SignatureAgent, missing.SignatureInput = canonicalHeaders(missing)
	if result := Verify(missing, jwks, now.Add(time.Minute)); result.Outcome != "unresolved" {
		t.Fatalf("missing key did not remain unresolved: %+v", result)
	}
	if result := Verify(check, jwks, now.Add(6*time.Minute)); result.Outcome != "invalid" || !strings.Contains(result.Reason, "currently valid") {
		t.Fatalf("expired signature accepted: %+v", result)
	}
}

func TestCurrentDraftEd25519Vector(t *testing.T) {
	const publicPEM = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAJrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=\n-----END PUBLIC KEY-----\n"
	block, _ := pem.Decode([]byte(publicPEM))
	value, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := value.(ed25519.PublicKey)
	base := "\"@authority\": example.com\n\"signature-agent\";key=\"sig2\": \"https://signature-agent.test\"\n\"@signature-params\": (\"@authority\" \"signature-agent\";key=\"sig2\");created=1735689600;keyid=\"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U\";alg=\"ed25519\";expires=4889289600;nonce=\"n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==\";tag=\"web-bot-auth\""
	signature, err := base64.StdEncoding.DecodeString("CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6O+ek3zQgDMAzjiXtLVfqE00xnABCQ==")
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(publicKey, []byte(base), signature) {
		t.Fatal("draft-ietf-webbotauth-httpsig-protocol-01 Ed25519 vector did not verify")
	}
}

func TestDirectoryFetchAndOperatorChosenKid(t *testing.T) {
	dir := t.TempDir()
	privatePath, jwksPath := filepath.Join(dir, "private.pem"), filepath.Join(dir, "jwks.json")
	if _, err := GenerateFiles(privatePath, jwksPath); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1796916000, 0)
	check, err := Sign("https://reference.invalid/catalog", "https://agent.invalid/keys.json?tenant=fixture", "GET", now, 5*time.Minute, privatePath)
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := os.ReadFile(jwksPath)
	if err != nil {
		t.Fatal(err)
	}
	jwks = bytes.Replace(jwks, []byte(check.KeyID), []byte("operator-label"), 1)
	parsed, _ := url.Parse(check.AgentURL)
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.String() != check.AgentURL || request.Header.Get("Accept") == "" {
			t.Fatalf("unexpected directory request: %+v", request)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/jwk-set+json"}},
			Body:       io.NopCloser(bytes.NewReader(jwks)),
		}, nil
	})}
	resolution := DirectoryResolution{RequestedURL: check.AgentURL, IdentifierURL: "https://agent.invalid/keys.json", FetchedAt: now, Outcome: "unresolved"}
	resolution, resolved := fetchDirectory(context.Background(), client, parsed, resolution)
	if resolution.Outcome != "resolved" || resolution.NetworkRequests != 1 || resolution.JWKSHash == "" {
		t.Fatalf("unexpected resolution: %+v", resolution)
	}
	if result := Verify(check, resolved, now.Add(time.Minute)); result.Outcome != "verified" {
		t.Fatalf("thumbprint fallback did not verify operator-chosen kid: %+v", result)
	}
}

func TestDirectoryFetchFailsClosed(t *testing.T) {
	now := time.Unix(1796916000, 0)
	for _, test := range []struct {
		name        string
		path        string
		status      int
		contentType string
		body        []byte
	}{
		{name: "redirect", path: "/keys", status: http.StatusFound, contentType: "application/json", body: []byte(`{"keys":[]}`)},
		{name: "wrong well-known media", path: "/.well-known/http-message-signatures-directory", status: http.StatusOK, contentType: "application/json", body: []byte(`{"keys":[{"kty":"RSA","n":"x","e":"AQAB"}]}`)},
		{name: "oversized", path: "/keys", status: http.StatusOK, contentType: "application/json", body: bytes.Repeat([]byte("x"), maxDirectoryBytes+1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			parsed, _ := url.Parse("https://agent.invalid" + test.path)
			client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: test.status, Header: http.Header{"Content-Type": []string{test.contentType}}, Body: io.NopCloser(bytes.NewReader(test.body)), ContentLength: int64(len(test.body))}, nil
			})}
			resolution, data := fetchDirectory(context.Background(), client, parsed, DirectoryResolution{FetchedAt: now, Outcome: "unresolved"})
			if resolution.Outcome != "unresolved" || resolution.Reason == "" || data != nil {
				t.Fatalf("directory failure was not explicit: %+v", resolution)
			}
		})
	}
}

func TestExternalDirectoryRejectsLocalDestinationBeforeTraffic(t *testing.T) {
	resolution, data := ResolveDirectory(context.Background(), "https://127.0.0.1/keys", time.Unix(1796916000, 0))
	if resolution.Outcome != "unresolved" || resolution.NetworkRequests != 0 || data != nil || !strings.Contains(resolution.Reason, "denied") {
		t.Fatalf("local SSRF destination was not refused before traffic: %+v", resolution)
	}
}

func TestRequestSignerAllowsHTTPSAndOnlyFixedLocalHTTP(t *testing.T) {
	dir := t.TempDir()
	privatePath, jwksPath := filepath.Join(dir, "private.pem"), filepath.Join(dir, "jwks.json")
	if _, err := GenerateFiles(privatePath, jwksPath); err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(privatePath, "https://agent.invalid/keys")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1796916000, 0)
	for _, target := range []string{"https://owned.example/catalog", "http://reference:8080/catalog"} {
		if _, err := signer.SignRequest(target, "GET", now, time.Minute); err != nil {
			t.Fatalf("valid signing target %s rejected: %v", target, err)
		}
	}
	for _, target := range []string{"http://owned.example/catalog", "http://reference:9999/catalog", "file:///etc/passwd"} {
		if _, err := signer.SignRequest(target, "GET", now, time.Minute); err == nil {
			t.Fatalf("unsafe signing target %s accepted", target)
		}
	}
}
