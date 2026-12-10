package tlsboundary

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net"
	"os"
	"testing"
	"time"
)

func TestGenerateCreatesTargetScopedShortLivedBoundary(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	files, err := Generate(dir, "https://127.0.0.1:8443", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{files.CACertificatePath, files.CAPrivateKeyPath, files.ServerCertificatePath, files.ServerPrivateKeyPath} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode=%o", path, info.Mode().Perm())
		}
	}
	serverPEM, err := os.ReadFile(files.ServerCertificatePath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(serverPEM)
	if block == nil {
		t.Fatal("server certificate PEM did not decode")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := certificate.VerifyHostname("127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := certificate.VerifyHostname("127.0.0.2"); err == nil {
		t.Fatal("certificate was valid for an unconfigured IP address")
	}
	if certificate.NotAfter.Sub(certificate.NotBefore) > 25*time.Hour {
		t.Fatalf("certificate lifetime=%s", certificate.NotAfter.Sub(certificate.NotBefore))
	}
	spki, err := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(spki)
	if files.ServerSPKIPin != base64.StdEncoding.EncodeToString(digest[:]) {
		t.Fatal("SPKI pin does not match the generated server certificate")
	}
	if err := ValidateSPKIPin(files.ServerSPKIPin); err != nil {
		t.Fatal(err)
	}
}

func TestGenerateAllowsOnlyConfiguredDNSNameAndOptionalSubdomains(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	files, err := Generate(dir, "https://owned.example", true)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(files.ServerCertificatePath)
	block, _ := pem.Decode(data)
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"owned.example", "api.owned.example"} {
		if err := certificate.VerifyHostname(host); err != nil {
			t.Fatalf("%s: %v", host, err)
		}
	}
	for _, host := range []string{"other.example", "deep.api.owned.example", net.IPv4(127, 0, 0, 1).String()} {
		if err := certificate.VerifyHostname(host); err == nil {
			t.Fatalf("certificate unexpectedly covered %s", host)
		}
	}
}

func TestAuthorityIssuesExactAuthorizedConnectionCertificateWithStablePin(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	files, err := Generate(dir, "https://owned.example", true)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := LoadAuthority(files.CACertificatePath, files.CAPrivateKeyPath, files.ServerPrivateKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	config, err := authority.TLSConfig("deep.api.owned.example")
	if err != nil {
		t.Fatal(err)
	}
	certificate := config.Certificates[0]
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname("deep.api.owned.example"); err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname("owned.example"); err == nil {
		t.Fatal("per-connection certificate covered the parent authority")
	}
	spki, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(spki)
	if files.ServerSPKIPin != base64.StdEncoding.EncodeToString(digest[:]) {
		t.Fatal("dynamic certificate changed the pinned server public key")
	}
}

func TestGenerateRejectsBroadDirectoryPermissionsAndInvalidPin(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(dir, "https://owned.example", false); err == nil {
		t.Fatal("broad secret directory permissions were accepted")
	}
	for _, value := range []string{"", "not-base64", base64.StdEncoding.EncodeToString(make([]byte, 31))} {
		if err := ValidateSPKIPin(value); err == nil {
			t.Fatalf("invalid SPKI pin accepted: %q", value)
		}
	}
}
