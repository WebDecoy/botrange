package evidence

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/model"
)

type Envelope struct {
	Schema        string `json:"schema"`
	Algorithm     string `json:"algorithm"`
	KeyDerivation string `json:"key_derivation,omitempty"`
	Nonce         string `json:"nonce"`
	Ciphertext    string `json:"ciphertext"`
}

const CellKeyDerivation = "hmac-sha256-cell-v1"

func DeriveCellKey(master []byte, cellID string) []byte {
	mac := hmac.New(sha256.New, master)
	_, _ = mac.Write([]byte("botrange-evidence-cell-v1\x00"))
	_, _ = mac.Write([]byte(cellID))
	return mac.Sum(nil)
}

func LoadKey(cfg model.EvidenceConfig) ([]byte, error) {
	var raw string
	if override := os.Getenv("BOTRANGE_EVIDENCE_KEY_FILE"); override != "" {
		data, err := os.ReadFile(override)
		if err != nil {
			return nil, err
		}
		raw = strings.TrimSpace(string(data))
	} else if cfg.PrivateKeyEnv != "" {
		raw = os.Getenv(cfg.PrivateKeyEnv)
		if raw == "" {
			return nil, fmt.Errorf("evidence key environment variable %s is empty", cfg.PrivateKeyEnv)
		}
	} else {
		data, err := os.ReadFile(cfg.PrivateKeyFile)
		if err != nil {
			return nil, err
		}
		raw = strings.TrimSpace(string(data))
	}
	key, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, errors.New("evidence key must be base64")
	}
	if len(key) != 32 {
		return nil, errors.New("evidence key must decode to 32 bytes")
	}
	return key, nil
}

func Redact(observations []model.HTTPObservation, cfg model.EvidenceConfig) []model.HTTPObservation {
	out := make([]model.HTTPObservation, len(observations))
	copy(out, observations)
	redactHeaders := map[string]bool{}
	for _, key := range cfg.RedactHeaders {
		redactHeaders[strings.ToLower(key)] = true
	}
	redactQuery := map[string]bool{}
	for _, key := range cfg.RedactQuery {
		redactQuery[strings.ToLower(key)] = true
	}
	for i := range out {
		out[i].RequestHeaders = redactHeaderMap(out[i].RequestHeaders, redactHeaders)
		out[i].ResponseHeaders = redactHeaderMap(out[i].ResponseHeaders, redactHeaders)
		parsed, err := url.Parse(out[i].URL)
		if err == nil {
			query := parsed.Query()
			for key := range query {
				if redactQuery[strings.ToLower(key)] {
					query.Set(key, "[REDACTED]")
				}
			}
			parsed.RawQuery = query.Encode()
			out[i].URL = parsed.String()
		}
		if strings.Contains(strings.ToLower(out[i].Error), "authorization") {
			out[i].Error = "request failed after sensitive detail redaction"
		}
	}
	return out
}

func redactHeaderMap(input model.Headers, keys map[string]bool) model.Headers {
	out := make(model.Headers, len(input))
	for key, values := range input {
		if keys[strings.ToLower(key)] {
			out[key] = []string{"[REDACTED]"}
		} else {
			out[key] = append([]string(nil), values...)
		}
	}
	return out
}

func WriteBundles(dir string, cell model.Cell, verdict model.Verdict, observations []model.HTTPObservation, screenshot []byte, cfg model.EvidenceConfig, key []byte, keyDerivation string) ([]model.EvidenceSummary, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	redacted := Redact(observations, cfg)
	capturedAt := time.Now().UTC()
	provenance := model.Provenance{Observer: model.PlaneWorker, Implementation: "botrange evidence writer", ImplementationVer: "1", CapturedAt: capturedAt, TransportAttribution: "none"}
	type screenshotReference struct {
		Path               string           `json:"path"`
		SHA256             string           `json:"sha256"`
		RedactionSelectors []string         `json:"redaction_selectors"`
		Provenance         model.Provenance `json:"provenance"`
	}
	var screenshotRef *screenshotReference
	var screenshotData string
	limitations := []string{"response bodies are excluded by default", "transport fingerprints require target- or detector-side instrumentation"}
	if len(screenshot) > 0 {
		if len(screenshot) < 8 || string(screenshot[:8]) != "\x89PNG\r\n\x1a\n" {
			return nil, errors.New("screenshot must be a PNG redacted before durable write")
		}
		screenshotPath := filepath.Join(dir, "screenshot.png")
		if err := os.WriteFile(screenshotPath, screenshot, 0o640); err != nil {
			return nil, err
		}
		screenshotRef = &screenshotReference{Path: "screenshot.png", SHA256: digest(screenshot), RedactionSelectors: append([]string(nil), cfg.RedactSelectors...), Provenance: provenance}
		screenshotData = base64.StdEncoding.EncodeToString(screenshot)
	} else {
		limitations = append(limitations, "no screenshot was captured by this non-browser runner")
	}
	shareable := struct {
		Schema       string                  `json:"schema"`
		Cell         model.Cell              `json:"cell"`
		Verdict      model.Verdict           `json:"verdict"`
		Observations []model.HTTPObservation `json:"observations"`
		Screenshot   *screenshotReference    `json:"screenshot,omitempty"`
		Limitations  []string                `json:"limitations"`
	}{model.FindingSchema, cell, verdict, redacted, screenshotRef, limitations}
	shareData, err := json.MarshalIndent(shareable, "", "  ")
	if err != nil {
		return nil, err
	}
	shareData = append(shareData, '\n')
	sharePath := filepath.Join(dir, "shareable.json")
	if err := os.WriteFile(sharePath, shareData, 0o640); err != nil {
		return nil, err
	}
	privateData, err := json.Marshal(struct {
		Schema       string                  `json:"schema"`
		Cell         model.Cell              `json:"cell"`
		Verdict      model.Verdict           `json:"verdict"`
		Observations []model.HTTPObservation `json:"observations"`
		Screenshot   string                  `json:"redacted_screenshot_png_base64,omitempty"`
	}{model.FindingSchema, cell, verdict, redacted, screenshotData})
	if err != nil {
		return nil, err
	}
	envelope, err := encrypt(privateData, key, []byte(cell.ID), keyDerivation)
	if err != nil {
		return nil, err
	}
	encrypted, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return nil, err
	}
	encrypted = append(encrypted, '\n')
	privatePath := filepath.Join(dir, "private.enc.json")
	if err := os.WriteFile(privatePath, encrypted, 0o600); err != nil {
		return nil, err
	}
	harData, err := buildHAR(redacted)
	if err != nil {
		return nil, err
	}
	harPath := filepath.Join(dir, "session.har.json")
	if err := os.WriteFile(harPath, harData, 0o640); err != nil {
		return nil, err
	}
	summaries := []model.EvidenceSummary{{Kind: "finding-shareable", Path: sharePath, SHA256: digest(shareData), Shareable: true, Encrypted: false, Provenance: provenance}, {Kind: "finding-private", Path: privatePath, SHA256: digest(encrypted), Shareable: false, Encrypted: true, Provenance: provenance}, {Kind: "session-har-shareable", Path: harPath, SHA256: digest(harData), Shareable: true, Encrypted: false, Provenance: provenance}}
	if screenshotRef != nil {
		summaries = append(summaries, model.EvidenceSummary{Kind: "browser-screenshot-shareable", Path: filepath.Join(dir, screenshotRef.Path), SHA256: screenshotRef.SHA256, Shareable: true, Encrypted: false, Provenance: provenance})
	}
	return summaries, nil
}

func buildHAR(observations []model.HTTPObservation) ([]byte, error) {
	entries := make([]map[string]any, 0, len(observations))
	for _, observation := range observations {
		duration := observation.FinishedAt.Sub(observation.StartedAt).Seconds() * 1000
		if duration < 0 {
			duration = 0
		}
		parsed, _ := url.Parse(observation.URL)
		query := []map[string]string{}
		if parsed != nil {
			valuesByKey := parsed.Query()
			keys := make([]string, 0, len(valuesByKey))
			for key := range valuesByKey {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				values := valuesByKey[key]
				for _, value := range values {
					query = append(query, map[string]string{"name": key, "value": value})
				}
			}
		}
		entries = append(entries, map[string]any{
			"startedDateTime": observation.StartedAt.UTC().Format(time.RFC3339Nano),
			"time":            duration,
			"request": map[string]any{
				"method": observation.Method, "url": observation.URL, "httpVersion": "unknown",
				"headers": harHeaders(observation.RequestHeaders), "queryString": query,
				"cookies": []any{}, "headersSize": -1, "bodySize": observation.RequestBytes,
			},
			"response": map[string]any{
				"status": observation.ResponseStatus, "statusText": "", "httpVersion": "unknown",
				"headers": harHeaders(observation.ResponseHeaders), "cookies": []any{},
				"content":     map[string]any{"size": observation.ResponseBytes, "mimeType": observation.ResponseHeaders.Get("Content-Type")},
				"redirectURL": "", "headersSize": -1, "bodySize": observation.ResponseBytes,
			},
			"cache":                map[string]any{},
			"timings":              map[string]any{"send": 0, "wait": duration, "receive": 0},
			"_botrange_provenance": observation.Provenance,
			"_botrange_error":      observation.Error,
		})
	}
	har := map[string]any{"log": map[string]any{"version": "1.2", "creator": map[string]string{"name": "BotRange", "version": "0.1.0-alpha.1"}, "entries": entries}}
	data, err := json.MarshalIndent(har, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func harHeaders(headers model.Headers) []map[string]string {
	out := []map[string]string{}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		values := headers[name]
		for _, value := range values {
			out = append(out, map[string]string{"name": name, "value": value})
		}
	}
	return out
}

func encrypt(plain, key, additional []byte, keyDerivation string) (Envelope, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return Envelope{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Envelope{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Envelope{}, err
	}
	sealed := gcm.Seal(nil, nonce, plain, additional)
	return Envelope{Schema: "encrypted-evidence.v1", Algorithm: "AES-256-GCM", KeyDerivation: keyDerivation, Nonce: base64.StdEncoding.EncodeToString(nonce), Ciphertext: base64.StdEncoding.EncodeToString(sealed)}, nil
}

func Decrypt(data, master []byte, cellID string) ([]byte, error) {
	var envelope Envelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		return nil, err
	}
	if envelope.Schema != "encrypted-evidence.v1" || envelope.Algorithm != "AES-256-GCM" {
		return nil, errors.New("unsupported encrypted evidence envelope")
	}
	keys := [][]byte{master}
	switch envelope.KeyDerivation {
	case "":
		// Legacy bundles used the master directly. A short transition build used
		// per-cell keys before recording the derivation name, so authenticate both.
		keys = append(keys, DeriveCellKey(master, cellID))
	case CellKeyDerivation:
		keys = [][]byte{DeriveCellKey(master, cellID)}
	default:
		return nil, fmt.Errorf("unsupported evidence key derivation %q", envelope.KeyDerivation)
	}
	block, err := aes.NewCipher(keys[0])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(envelope.Nonce)
	if err != nil || len(nonce) != gcm.NonceSize() {
		return nil, errors.New("invalid encrypted evidence nonce")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(envelope.Ciphertext)
	if err != nil {
		return nil, errors.New("invalid encrypted evidence ciphertext")
	}
	for _, key := range keys {
		block, cipherErr := aes.NewCipher(key)
		if cipherErr != nil {
			continue
		}
		candidateGCM, cipherErr := cipher.NewGCM(block)
		if cipherErr != nil {
			continue
		}
		if plain, openErr := candidateGCM.Open(nil, nonce, ciphertext, []byte(cellID)); openErr == nil {
			return plain, nil
		}
	}
	return nil, errors.New("encrypted evidence authentication failed")
}
func digest(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
