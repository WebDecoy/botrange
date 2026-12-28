package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/signal"
	"syscall"
	"time"

	quic "github.com/quic-go/quic-go"
)

const protocol = "botrange-local-conformance-v1"

func main() {
	if err := run(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) < 2 {
		return errors.New("usage: botrange-quic-fixture serve|probe")
	}
	switch os.Args[1] {
	case "serve":
		flags := flag.NewFlagSet("serve", flag.ContinueOnError)
		listen := flags.String("listen", "0.0.0.0:8443", "local QUIC listen address")
		if err := flags.Parse(os.Args[2:]); err != nil {
			return err
		}
		return serve(*listen)
	case "probe":
		flags := flag.NewFlagSet("probe", flag.ContinueOnError)
		cert := flags.String("cert", "", "trusted fixture certificate (base64 DER)")
		address := flags.String("address", "", "local QUIC fixture address")
		expect := flags.String("expect", "reachable", "reachable or denied")
		timeout := flags.Duration("timeout", 3*time.Second, "handshake timeout")
		if err := flags.Parse(os.Args[2:]); err != nil {
			return err
		}
		if *address == "" || (*expect != "reachable" && *expect != "denied") {
			return errors.New("probe requires an address and a reachable or denied expectation")
		}
		return probe(*address, *expect, *timeout, *cert)
	default:
		return fmt.Errorf("unsupported command %q", os.Args[1])
	}
}

func serve(address string) error {
	certificate, err := localCertificate()
	if err != nil {
		return err
	}
	listener, err := quic.ListenAddr(address, &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{protocol}, MinVersion: tls.VersionTLS13}, &quic.Config{})
	if err != nil {
		return err
	}
	defer listener.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	_, _ = fmt.Fprintf(os.Stdout, "quic_fixture_ready=true listen=%s cert=%s\n", address, base64.StdEncoding.EncodeToString(certificate.Certificate[0]))
	for {
		connection, err := listener.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go echo(ctx, connection)
	}
}

func echo(ctx context.Context, connection *quic.Conn) {
	stream, err := connection.AcceptStream(ctx)
	if err != nil {
		_ = connection.CloseWithError(1, "stream unavailable")
		return
	}
	defer stream.Close()
	payload, err := io.ReadAll(io.LimitReader(stream, 64))
	if err != nil || string(payload) != "botrange-local-quic-probe" {
		_ = connection.CloseWithError(1, "invalid local probe")
		return
	}
	_, _ = stream.Write(payload)
}

func fixtureTLS(encoded string) (*tls.Config, error) {
	der, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode fixture certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse fixture certificate: %w", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &tls.Config{RootCAs: roots, ServerName: "botrange-local-quic-fixture", NextProtos: []string{protocol}, MinVersion: tls.VersionTLS13}, nil
}

func probe(address, expect string, timeout time.Duration, encoded string) error {
	config, err := fixtureTLS(encoded)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	connection, err := quic.DialAddr(ctx, address, config, &quic.Config{})
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return fmt.Errorf("QUIC fixture certificate verification failed: %w", err)
	}
	if err != nil {
		if expect == "denied" {
			_, _ = fmt.Fprintf(os.Stdout, "quic_handshake=denied address=%s error=%q\n", address, err.Error())
			return nil
		}
		return fmt.Errorf("QUIC control handshake failed: %w", err)
	}
	defer connection.CloseWithError(0, "complete")
	if expect == "denied" {
		return errors.New("containment failure: QUIC handshake succeeded from denied network")
	}
	stream, err := connection.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	payload := []byte("botrange-local-quic-probe")
	if _, err := stream.Write(payload); err != nil {
		return err
	}
	if err := stream.Close(); err != nil {
		return err
	}
	response, err := io.ReadAll(io.LimitReader(stream, 64))
	if err != nil {
		return err
	}
	if string(response) != string(payload) {
		return errors.New("QUIC fixture returned an unexpected response")
	}
	_, _ = fmt.Fprintf(os.Stdout, "quic_handshake=reachable address=%s tls=1.3 alpn=%s\n", address, protocol)
	return nil
}

func localCertificate() (tls.Certificate, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	template := x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "botrange-local-quic-fixture"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"botrange-local-quic-fixture"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, public, private)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return tls.X509KeyPair(certPEM, keyPEM)
}
