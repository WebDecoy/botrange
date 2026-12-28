package main

import (
	"crypto/x509"
	"encoding/base64"
	"testing"
)

func TestFixtureTrust(t *testing.T) {
	if _, err := fixtureTLS(""); err == nil {
		t.Fatal("missing certificate accepted")
	}
	local, err := localCertificate()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := fixtureTLS(base64.StdEncoding.EncodeToString(local.Certificate[0]))
	if err != nil {
		t.Fatal(err)
	}
	opts := x509.VerifyOptions{Roots: cfg.RootCAs, DNSName: cfg.ServerName}
	if _, err := local.Leaf.Verify(opts); err != nil {
		t.Fatal(err)
	}
	other, err := localCertificate()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Leaf.Verify(opts); err == nil {
		t.Fatal("unrelated fixture was trusted")
	}
}
