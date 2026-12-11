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
	"io"
	"mime"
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
	redactBodyFields := map[string]bool{}
	for _, key := range cfg.RedactBodyFields {
		redactBodyFields[strings.ToLower(key)] = true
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
		out[i].RequestBody = redactBody(out[i].RequestBody, redactBodyFields, cfg.MaxCapturedBodyByte)
		out[i].ResponseBody = redactBody(out[i].ResponseBody, redactBodyFields, cfg.MaxCapturedBodyByte)
	}
	return out
}

func redactBody(input *model.CapturedBody, fields map[string]bool, limit int64) *model.CapturedBody {
	if input == nil {
		return nil
	}
	out := *input
	out.Redacted = true
	if input.Truncated || input.OmittedReason != "" || limit <= 0 || input.Bytes > limit {
		out.Text = ""
		out.Truncated = input.Truncated || input.Bytes > limit
		if out.OmittedReason == "" {
			out.OmittedReason = "body exceeded the configured capture limit"
		}
		return &out
	}
	mediaType, _, err := mime.ParseMediaType(input.ContentType)
	if err != nil {
		out.Text = ""
		out.OmittedReason = "body omitted because its content type was invalid"
		return &out
	}
	switch strings.ToLower(mediaType) {
	case "application/x-www-form-urlencoded":
		values, err := url.ParseQuery(input.Text)
		if err != nil {
			out.Text = ""
			out.OmittedReason = "body omitted because form decoding failed"
			return &out
		}
		for key := range values {
			if fields[strings.ToLower(key)] {
				values[key] = []string{"[REDACTED]"}
			}
		}
		out.Text = values.Encode()
		out.Bytes = int64(len(out.Text))
		return &out
	case "application/json", "text/plain":
		// Go http.Error commonly labels JSON error objects as text/plain.
		// Parse and redact those objects; never retain arbitrary plain text.
		if strings.EqualFold(mediaType, "text/plain") && !strings.HasPrefix(strings.TrimSpace(input.Text), "{") {
			out.Text = ""
			out.OmittedReason = "plain text body is not a JSON object"
			return &out
		}
		decoder := json.NewDecoder(strings.NewReader(input.Text))
		decoder.UseNumber()
		var value any
		if err := decoder.Decode(&value); err != nil {
			out.Text = ""
			out.OmittedReason = "body omitted because JSON decoding failed"
			return &out
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			out.Text = ""
			out.OmittedReason = "body omitted because JSON contained trailing data"
			return &out
		}
		redactJSON(value, fields)
		encoded, err := json.Marshal(value)
		if err != nil {
			out.Text = ""
			out.OmittedReason = "body omitted because JSON encoding failed"
			return &out
		}
		out.Text = string(encoded)
		out.Bytes = int64(len(encoded))
		return &out
	default:
		out.Text = ""
		out.OmittedReason = "body omitted because its content type has no configured redactor"
		return &out
	}
}

func redactJSON(value any, fields map[string]bool) {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if fields[strings.ToLower(key)] {
				typed[key] = "[REDACTED]"
				continue
			}
			redactJSON(child, fields)
		}
	case []any:
		for _, child := range typed {
			redactJSON(child, fields)
		}
	}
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
	return writeBundles(dir, cell, verdict, observations, screenshot, cfg, key, keyDerivation, os.WriteFile)
}

func writeBundles(dir string, cell model.Cell, verdict model.Verdict, observations []model.HTTPObservation, screenshot []byte, cfg model.EvidenceConfig, key []byte, keyDerivation string, writeFile func(string, []byte, os.FileMode) error) (summaries []model.EvidenceSummary, resultErr error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	for _, name := range []string{"screenshot.png", "shareable.json", "private.enc.json", "session.har.json"} {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path); err == nil {
			return nil, fmt.Errorf("refusing to overwrite existing evidence file %s", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	written := []string{}
	write := func(path string, data []byte, mode os.FileMode) error {
		if err := writeFile(path, data, mode); err != nil {
			_ = os.Remove(path)
			return err
		}
		written = append(written, path)
		return nil
	}
	defer func() {
		if resultErr != nil {
			for _, path := range written {
				_ = os.Remove(path)
			}
		}
	}()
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
	limitations := []string{"response bodies are excluded by default unless both config and scenario opt in", "target-observed transport fields describe the gateway-owned final connection; the worker TLS, HTTP/2/3 fingerprint, and JA4 remain unavailable after trusted egress termination"}
	if len(screenshot) > 0 {
		if len(screenshot) < 8 || string(screenshot[:8]) != "\x89PNG\r\n\x1a\n" {
			return nil, errors.New("screenshot must be a PNG redacted before durable write")
		}
		screenshotPath := filepath.Join(dir, "screenshot.png")
		if err := write(screenshotPath, screenshot, 0o640); err != nil {
			return nil, err
		}
		screenshotRef = &screenshotReference{Path: "screenshot.png", SHA256: digest(screenshot), RedactionSelectors: append([]string{}, cfg.RedactSelectors...), Provenance: provenance}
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
	if err := write(sharePath, shareData, 0o640); err != nil {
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
	if err := write(privatePath, encrypted, 0o600); err != nil {
		return nil, err
	}
	harData, err := buildHAR(redacted)
	if err != nil {
		return nil, err
	}
	harPath := filepath.Join(dir, "session.har.json")
	if err := write(harPath, harData, 0o640); err != nil {
		return nil, err
	}
	summaries = []model.EvidenceSummary{{Kind: "finding-shareable", Path: sharePath, SHA256: digest(shareData), Shareable: true, Encrypted: false, Provenance: provenance}, {Kind: "finding-private", Path: privatePath, SHA256: digest(encrypted), Shareable: false, Encrypted: true, Provenance: provenance}, {Kind: "session-har-shareable", Path: harPath, SHA256: digest(harData), Shareable: true, Encrypted: false, Provenance: provenance}}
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
		request := map[string]any{
			"method": observation.Method, "url": observation.URL, "httpVersion": "unknown",
			"headers": harHeaders(observation.RequestHeaders), "queryString": query,
			"cookies": []any{}, "headersSize": -1, "bodySize": observation.RequestBytes,
		}
		if observation.RequestBody != nil && observation.RequestBody.Text != "" {
			request["postData"] = map[string]any{"mimeType": observation.RequestBody.ContentType, "text": observation.RequestBody.Text}
		}
		content := map[string]any{"size": observation.ResponseBytes, "mimeType": observation.ResponseHeaders.Get("Content-Type")}
		if observation.ResponseBody != nil && observation.ResponseBody.Text != "" {
			content["text"] = observation.ResponseBody.Text
		}
		entries = append(entries, map[string]any{
			"startedDateTime": observation.StartedAt.UTC().Format(time.RFC3339Nano),
			"time":            duration,
			"request":         request,
			"response": map[string]any{
				"status": observation.ResponseStatus, "statusText": "", "httpVersion": "unknown",
				"headers": harHeaders(observation.ResponseHeaders), "cookies": []any{},
				"content":     content,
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
