package evidence

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/model"
)

func TestBundlesRedactBeforeDurableWriteAndEncryptPrivateEvidence(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	secret := "secret-value"
	observations := []model.HTTPObservation{{URL: "http://reference/search?token=" + secret, RequestHeaders: model.NewHeaders(map[string][]string{"Authorization": {"Bearer " + secret}}), ResponseHeaders: model.NewHeaders(map[string][]string{"Set-Cookie": {"session=" + secret}}), StartedAt: time.Now(), FinishedAt: time.Now()}}
	cfg := model.EvidenceConfig{RedactHeaders: []string{"authorization", "set-cookie"}, RedactQuery: []string{"token"}}
	summaries, err := WriteBundles(dir, model.Cell{ID: "cell"}, model.Verdict{State: "observed"}, observations, nil, cfg, key, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(summaries) != 3 {
		t.Fatal("missing bundles")
	}
	for _, name := range []string{"shareable.json", "private.enc.json", "session.har.json"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), secret) {
			t.Fatalf("%s leaked secret", name)
		}
	}
	encrypted, _ := os.ReadFile(filepath.Join(dir, "private.enc.json"))
	var envelope Envelope
	if err := json.Unmarshal(encrypted, &envelope); err != nil {
		t.Fatal(err)
	}
	nonce, _ := base64.StdEncoding.DecodeString(envelope.Nonce)
	ciphertext, _ := base64.StdEncoding.DecodeString(envelope.Ciphertext)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	plain, err := gcm.Open(nil, nonce, ciphertext, []byte("cell"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plain), secret) {
		t.Fatal("decrypted private bundle contains pre-redaction secret")
	}
	if !strings.Contains(string(plain), "[REDACTED]") {
		t.Fatal("redaction marker missing")
	}
}

func TestBundlesPersistOnlyAlreadyRedactedScreenshot(t *testing.T) {
	dir := t.TempDir()
	png := append([]byte("\x89PNG\r\n\x1a\n"), []byte("redacted-fixture")...)
	cfg := model.EvidenceConfig{RedactSelectors: []string{"input"}}
	summaries, err := WriteBundles(dir, model.Cell{ID: "browser-cell"}, model.Verdict{State: "observed"}, nil, png, cfg, make([]byte, 32), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(summaries) != 4 {
		t.Fatalf("summaries=%d", len(summaries))
	}
	stored, err := os.ReadFile(filepath.Join(dir, "screenshot.png"))
	if err != nil {
		t.Fatal(err)
	}
	if string(stored) != string(png) {
		t.Fatal("stored screenshot differs")
	}
	shareable, err := os.ReadFile(filepath.Join(dir, "shareable.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(shareable), "screenshot.png") || !strings.Contains(string(shareable), "input") {
		t.Fatal("shareable screenshot metadata missing")
	}
}

func TestDecryptDerivedCellBundleAndRejectTampering(t *testing.T) {
	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i + 1)
	}
	cellID := "cell-derived"
	plain := []byte(`{"schema":"finding.v1","value":"redacted"}`)
	envelope, err := encrypt(plain, DeriveCellKey(master, cellID), []byte(cellID), CellKeyDerivation)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := Decrypt(encoded, master, cellID)
	if err != nil {
		t.Fatal(err)
	}
	if string(decrypted) != string(plain) {
		t.Fatal("derived bundle did not round trip")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(envelope.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext[0] ^= 0xff
	envelope.Ciphertext = base64.StdEncoding.EncodeToString(ciphertext)
	tampered, _ := json.Marshal(envelope)
	if _, err := Decrypt(tampered, master, cellID); err == nil {
		t.Fatal("tampered bundle decrypted")
	}
}

func TestDecryptUnlabeledLegacyAndTransitionBundles(t *testing.T) {
	master := bytes.Repeat([]byte{0x24}, 32)
	cellID := "cell-transition"
	plain := []byte(`{"redacted":true}`)
	for name, key := range map[string][]byte{
		"legacy-master":      master,
		"transition-derived": DeriveCellKey(master, cellID),
	} {
		t.Run(name, func(t *testing.T) {
			envelope, err := encrypt(plain, key, []byte(cellID), "")
			if err != nil {
				t.Fatal(err)
			}
			encoded, _ := json.Marshal(envelope)
			decrypted, err := Decrypt(encoded, master, cellID)
			if err != nil {
				t.Fatal(err)
			}
			if string(decrypted) != string(plain) {
				t.Fatal("unlabeled bundle did not round trip")
			}
		})
	}
}
