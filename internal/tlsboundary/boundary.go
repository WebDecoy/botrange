package tlsboundary

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// Files describes a per-run trust boundary. Only the CA certificate and SPKI
// pin are intended to be shared with workers. Both private keys must be
// mounted only into the egress gateway.
type Files struct {
	CACertificatePath     string
	CAPrivateKeyPath      string
	ServerCertificatePath string
	ServerPrivateKeyPath  string
	ServerSPKIPin         string
}

// Generate creates a short-lived CA and a target-scoped server certificate.
// The caller is responsible for creating and removing dir with private
// permissions.
func Generate(dir, target string, allowSubdomains bool) (Files, error) {
	parsed, err := url.Parse(target)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return Files{}, errors.New("TLS boundary target must be an absolute HTTP or HTTPS URL")
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return Files{}, errors.New("TLS boundary directory must exist without group or other permissions")
	}
	now := time.Now().UTC()
	caSerial, err := randomSerial()
	if err != nil {
		return Files{}, err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Files{}, err
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "BotRange ephemeral egress CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return Files{}, err
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Files{}, err
	}
	host := parsed.Hostname()
	serverSerial, err := randomSerial()
	if err != nil {
		return Files{}, err
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: serverSerial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if address := net.ParseIP(host); address != nil {
		serverTemplate.IPAddresses = []net.IP{address}
	} else {
		serverTemplate.DNSNames = []string{host}
		if allowSubdomains {
			serverTemplate.DNSNames = append(serverTemplate.DNSNames, "*."+host)
		}
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caTemplate, &serverKey.PublicKey, caKey)
	if err != nil {
		return Files{}, err
	}
	caPath := filepath.Join(dir, "egress-ca.pem")
	caKeyPath := filepath.Join(dir, "egress-ca-key.pem")
	certPath := filepath.Join(dir, "egress-server.pem")
	keyPath := filepath.Join(dir, "egress-server-key.pem")
	if err := writePEM(caPath, 0o600, "CERTIFICATE", caDER); err != nil {
		return Files{}, err
	}
	caKeyDER, err := x509.MarshalPKCS8PrivateKey(caKey)
	if err != nil {
		return Files{}, err
	}
	if err := writePEM(caKeyPath, 0o600, "PRIVATE KEY", caKeyDER); err != nil {
		return Files{}, err
	}
	if err := writePEM(certPath, 0o600, "CERTIFICATE", serverDER); err != nil {
		return Files{}, err
	}
	serverKeyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		return Files{}, err
	}
	if err := writePEM(keyPath, 0o600, "PRIVATE KEY", serverKeyDER); err != nil {
		return Files{}, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&serverKey.PublicKey)
	if err != nil {
		return Files{}, err
	}
	pin := sha256.Sum256(spki)
	return Files{CACertificatePath: caPath, CAPrivateKeyPath: caKeyPath, ServerCertificatePath: certPath, ServerPrivateKeyPath: keyPath, ServerSPKIPin: base64.StdEncoding.EncodeToString(pin[:])}, nil
}

func ValidateSPKIPin(value string) error {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size {
		return errors.New("egress certificate SPKI pin must be a base64-encoded SHA-256 digest")
	}
	return nil
}

// Authority issues short-lived target certificates using one stable server
// public key. The stable key keeps Chromium's per-run SPKI pin valid across
// explicitly authorized subdomain connections.
type Authority struct {
	ca        *x509.Certificate
	caKey     crypto.Signer
	serverKey crypto.Signer
}

func LoadAuthority(caCertificateFile, caPrivateKeyFile, serverPrivateKeyFile string) (*Authority, error) {
	ca, err := readCertificate(caCertificateFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS boundary CA certificate: %w", err)
	}
	if !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("TLS boundary CA certificate cannot sign certificates")
	}
	now := time.Now().UTC()
	if now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) {
		return nil, errors.New("TLS boundary CA certificate is not currently valid")
	}
	caKey, err := readSigner(caPrivateKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS boundary CA private key: %w", err)
	}
	if !publicKeysEqual(ca.PublicKey, caKey.Public()) {
		return nil, errors.New("TLS boundary CA certificate and private key do not match")
	}
	serverKey, err := readSigner(serverPrivateKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS boundary server private key: %w", err)
	}
	return &Authority{ca: ca, caKey: caKey, serverKey: serverKey}, nil
}

func (a *Authority) TLSConfig(host string) (*tls.Config, error) {
	if a == nil || a.ca == nil || a.caKey == nil || a.serverKey == nil {
		return nil, errors.New("TLS boundary authority is unavailable")
	}
	if host == "" {
		return nil, errors.New("TLS boundary certificate host is empty")
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	notAfter := now.Add(24 * time.Hour)
	if a.ca.NotAfter.Before(notAfter) {
		notAfter = a.ca.NotAfter
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if address := net.ParseIP(host); address != nil {
		template.IPAddresses = []net.IP{address}
	} else {
		template.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.ca, a.serverKey.Public(), a.caKey)
	if err != nil {
		return nil, err
	}
	certificate := tls.Certificate{Certificate: [][]byte{der, a.ca.Raw}, PrivateKey: a.serverKey, Leaf: template}
	return &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}, nil
}

func readCertificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return nil, errors.New("invalid certificate PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

func readSigner(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
		return nil, errors.New("invalid PKCS#8 private key PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("private key is not a signer")
	}
	return signer, nil
}

func publicKeysEqual(first, second crypto.PublicKey) bool {
	firstDER, firstErr := x509.MarshalPKIXPublicKey(first)
	secondDER, secondErr := x509.MarshalPKIXPublicKey(second)
	return firstErr == nil && secondErr == nil && string(firstDER) == string(secondDER)
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	value, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	return value, nil
}

func writePEM(path string, mode os.FileMode, kind string, der []byte) error {
	data := pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
	if data == nil {
		return errors.New("encode TLS boundary PEM")
	}
	return os.WriteFile(path, data, mode)
}
