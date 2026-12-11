package evidence

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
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
	requestText := "password=" + secret + "&username=fixture"
	responseText := `{"result":"ok","nested":{"token":"` + secret + `"}}`
	observations := []model.HTTPObservation{{
		Method: "POST", URL: "http://reference/search?token=" + secret,
		RequestHeaders:  model.NewHeaders(map[string][]string{"Authorization": {"Bearer " + secret}, "Content-Type": {"application/x-www-form-urlencoded"}}),
		ResponseHeaders: model.NewHeaders(map[string][]string{"Set-Cookie": {"session=" + secret}, "Content-Type": {"application/json"}}),
		RequestBody:     &model.CapturedBody{ContentType: "application/x-www-form-urlencoded", Text: requestText, Bytes: int64(len(requestText))},
		ResponseBody:    &model.CapturedBody{ContentType: "application/json", Text: responseText, Bytes: int64(len(responseText))},
		StartedAt:       time.Now(), FinishedAt: time.Now(),
	}}
	cfg := model.EvidenceConfig{RedactHeaders: []string{"authorization", "set-cookie"}, RedactQuery: []string{"token"}, RedactBodyFields: []string{"password", "token"}, MaxCapturedBodyByte: 1024}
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
	har, err := os.ReadFile(filepath.Join(dir, "session.har.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(har), `"postData"`) || !strings.Contains(string(har), `"text": "{\"nested\":{\"token\":\"[REDACTED]\"}`) {
		t.Fatalf("HAR does not contain safely redacted opt-in bodies: %s", har)
	}
}

func TestBodyRedactionOmitsUnsafeOrUnparseableBodies(t *testing.T) {
	fields := map[string]bool{"password": true}
	tests := []struct {
		name string
		body *model.CapturedBody
	}{
		{"truncated", &model.CapturedBody{ContentType: "application/json", Text: `{"password":"secret"}`, Bytes: 2049, Truncated: true}},
		{"malformed-json", &model.CapturedBody{ContentType: "application/json", Text: `{"password":`, Bytes: 12}},
		{"unsupported", &model.CapturedBody{ContentType: "text/plain", Text: "password=secret", Bytes: 15}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			redacted := redactBody(test.body, fields, 1024)
			if redacted.Text != "" || redacted.OmittedReason == "" || !redacted.Redacted {
				t.Fatalf("unsafe body was not fail-closed: %+v", redacted)
			}
		})
	}
}

func TestHARExcludesBodiesWithoutOptInCapture(t *testing.T) {
	data, err := buildHAR([]model.HTTPObservation{{Method: "POST", URL: "http://reference/login", StartedAt: time.Now(), FinishedAt: time.Now()}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "postData") || strings.Contains(string(data), `"text"`) {
		t.Fatalf("HAR unexpectedly included body content: %s", data)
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

func TestScreenshotMetadataSerializesEmptyRedactionSelectorsAsArray(t *testing.T) {
	dir := t.TempDir()
	png := append([]byte("\x89PNG\r\n\x1a\n"), []byte("redacted-fixture")...)
	if _, err := WriteBundles(dir, model.Cell{ID: "browser-cell"}, model.Verdict{State: "observed"}, nil, png, model.EvidenceConfig{}, make([]byte, 32), ""); err != nil {
		t.Fatal(err)
	}
	shareable, err := os.ReadFile(filepath.Join(dir, "shareable.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(shareable), `"redaction_selectors": []`) {
		t.Fatalf("empty screenshot selectors must remain a JSON array: %s", shareable)
	}
}

func TestBundleWriteFailureRemovesPartialEvidence(t *testing.T) {
	dir := t.TempDir()
	writes := 0
	injected := errors.New("injected evidence filesystem failure")
	writer := func(path string, data []byte, mode os.FileMode) error {
		writes++
		if writes == 2 {
			return injected
		}
		return os.WriteFile(path, data, mode)
	}
	_, err := writeBundles(dir, model.Cell{ID: "failure-cell"}, model.Verdict{State: "observed"}, nil, nil, model.EvidenceConfig{}, make([]byte, 32), "", writer)
	if !errors.Is(err, injected) {
		t.Fatalf("injected filesystem failure was not returned: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("partial evidence remained after write failure: %v", entries)
	}
}

func TestBundlesRefuseToOverwriteEvidence(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "shareable.json")
	if err := os.WriteFile(existing, []byte("existing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := WriteBundles(dir, model.Cell{ID: "existing-cell"}, model.Verdict{}, nil, nil, model.EvidenceConfig{}, make([]byte, 32), "")
	if err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("existing evidence was not protected: %v", err)
	}
	data, err := os.ReadFile(existing)
	if err != nil || string(data) != "existing\n" {
		t.Fatalf("existing evidence changed: data=%q err=%v", data, err)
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

func TestPlainTextJSONErrorsAreRedactedBeforeCapture(t *testing.T) {
	for _, body := range []string{`{"error":"unauthorized","nested":{"password":"private"}}`, `{"password":"private"} trailing`, `{"password":`, `"private"`} {
		redacted := redactBody(&model.CapturedBody{ContentType: "text/plain; charset=utf-8", Text: body, Bytes: int64(len(body))}, map[string]bool{"password": true}, 1024)
		if strings.Contains(redacted.Text, "private") {
			t.Fatal("private field retained")
		}
		if json.Valid([]byte(body)) && strings.HasPrefix(body, "{") {
			if !strings.Contains(redacted.Text, "unauthorized") || !strings.Contains(redacted.Text, "[REDACTED]") || redacted.ContentType != "text/plain; charset=utf-8" {
				t.Fatalf("redacted=%+v", redacted)
			}
		} else if redacted.Text != "" || redacted.OmittedReason == "" {
			t.Fatalf("unsafe body=%+v", redacted)
		}
	}
}
