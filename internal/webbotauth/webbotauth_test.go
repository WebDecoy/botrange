package webbotauth

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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
