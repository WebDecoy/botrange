package webbotauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	Draft              = "draft-ietf-webbotauth-httpsig-protocol-01"
	Schema             = "agent-check.v1"
	label              = "sig1"
	identityConclusion = "A valid signature identifies the key published for the agent URL. It does not grant authorization or prove benign intent."
)

type Request struct {
	Method    string `json:"method"`
	Authority string `json:"authority"`
	Path      string `json:"path"`
}

type Check struct {
	Schema         string  `json:"schema"`
	Draft          string  `json:"draft"`
	Request        Request `json:"request"`
	AgentURL       string  `json:"agent_url"`
	KeyID          string  `json:"key_id"`
	Created        int64   `json:"created"`
	Expires        int64   `json:"expires"`
	SignatureAgent string  `json:"signature_agent"`
	SignatureInput string  `json:"signature_input"`
	Signature      string  `json:"signature"`
}

type JWK struct {
	KeyType string `json:"kty"`
	Curve   string `json:"crv"`
	X       string `json:"x"`
	KeyID   string `json:"kid"`
	Use     string `json:"use,omitempty"`
	Alg     string `json:"alg,omitempty"`
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

type Result struct {
	Outcome    string `json:"outcome"`
	AgentURL   string `json:"agent_url"`
	KeyID      string `json:"key_id"`
	Draft      string `json:"draft"`
	Reason     string `json:"reason,omitempty"`
	Conclusion string `json:"conclusion"`
}

type Signer struct {
	privateKey ed25519.PrivateKey
	agentURL   string
}

func GenerateFiles(privatePath, jwksPath string) (string, error) {
	if privatePath == "" || jwksPath == "" || filepath.Clean(privatePath) == filepath.Clean(jwksPath) {
		return "", errors.New("distinct private key and JWKS paths are required")
	}
	for _, path := range []string{privatePath, jwksPath} {
		if _, err := os.Stat(path); err == nil {
			return "", fmt.Errorf("refusing to overwrite existing file %s", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(privatePath), 0o750); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(jwksPath), 0o750); err != nil {
		return "", err
	}
	if err := os.WriteFile(privatePath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), 0o600); err != nil {
		return "", err
	}
	keyID := Thumbprint(publicKey)
	data, err := json.MarshalIndent(JWKS{Keys: []JWK{{KeyType: "OKP", Curve: "Ed25519", X: base64.RawURLEncoding.EncodeToString(publicKey), KeyID: keyID, Use: "sig", Alg: "ed25519"}}}, "", "  ")
	if err != nil {
		_ = os.Remove(privatePath)
		return "", err
	}
	if err := os.WriteFile(jwksPath, append(data, '\n'), 0o644); err != nil {
		_ = os.Remove(privatePath)
		return "", err
	}
	if err := os.Chmod(jwksPath, 0o644); err != nil {
		_ = os.Remove(privatePath)
		_ = os.Remove(jwksPath)
		return "", err
	}
	return keyID, nil
}

func Sign(targetURL, agentURL string, method string, created time.Time, lifetime time.Duration, privatePath string) (Check, error) {
	signer, err := NewSigner(privatePath, agentURL)
	if err != nil {
		return Check{}, err
	}
	target, err := url.Parse(targetURL)
	if err != nil || target.Scheme != "https" || target.Host == "" || target.User != nil || target.Fragment != "" {
		return Check{}, errors.New("target URL must be an absolute HTTPS URL without user info or fragment")
	}
	return signer.signURL(target, method, created, lifetime)
}

func NewSigner(privatePath, agentURL string) (*Signer, error) {
	privateKey, err := loadPrivate(privatePath)
	if err != nil {
		return nil, err
	}
	agent, err := url.Parse(agentURL)
	if err != nil || agent.Scheme != "https" || agent.Host == "" || agent.User != nil || agent.Fragment != "" {
		return nil, errors.New("agent URL must be an absolute HTTPS URL without user info or fragment")
	}
	if !safeSFString(agentURL) {
		return nil, errors.New("agent URL contains characters unsupported by the pinned structured-field subset")
	}
	return &Signer{privateKey: privateKey, agentURL: agentURL}, nil
}

// SignLocalReference signs only the fixed internal URL used by the
// purpose-built reference fixture. It never relaxes the public Sign API.
func (s *Signer) SignLocalReference(targetURL, method string, created time.Time, lifetime time.Duration) (Check, error) {
	target, err := url.Parse(targetURL)
	if err != nil || target.Scheme != "http" || target.Host != "reference:8080" || target.User != nil || target.Fragment != "" {
		return Check{}, errors.New("local agent signing is restricted to http://reference:8080")
	}
	return s.signURL(target, method, created, lifetime)
}

// SignRequest signs a production HTTPS request or the exact local reference
// fixture URL. Network scope and ownership remain the caller's responsibility.
func (s *Signer) SignRequest(targetURL, method string, created time.Time, lifetime time.Duration) (Check, error) {
	target, err := url.Parse(targetURL)
	if err != nil || target.Host == "" || target.User != nil || target.Fragment != "" {
		return Check{}, errors.New("agent request URL must be absolute and contain no user info or fragment")
	}
	if target.Scheme != "https" && !(target.Scheme == "http" && target.Host == "reference:8080") {
		return Check{}, errors.New("agent request signing requires HTTPS or the fixed local reference fixture")
	}
	return s.signURL(target, method, created, lifetime)
}

func (s *Signer) signURL(target *url.URL, method string, created time.Time, lifetime time.Duration) (Check, error) {
	if lifetime <= 0 || lifetime > 24*time.Hour {
		return Check{}, errors.New("signature lifetime must be greater than zero and at most 24 hours")
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" || strings.ContainsAny(method, " \t\r\n") {
		return Check{}, errors.New("method is invalid")
	}
	path := target.EscapedPath()
	if path == "" {
		path = "/"
	}
	request := Request{Method: method, Authority: target.Host, Path: path}
	keyID := Thumbprint(s.privateKey.Public().(ed25519.PublicKey))
	createdUnix := created.UTC().Unix()
	expiresUnix := created.Add(lifetime).UTC().Unix()
	check := Check{Schema: Schema, Draft: Draft, Request: request, AgentURL: s.agentURL, KeyID: keyID, Created: createdUnix, Expires: expiresUnix}
	check.SignatureAgent, check.SignatureInput = canonicalHeaders(check)
	base := signatureBase(check)
	check.Signature = label + "=:" + base64.StdEncoding.EncodeToString(ed25519.Sign(s.privateKey, []byte(base))) + ":"
	return check, nil
}

func Verify(check Check, jwksData []byte, now time.Time) Result {
	result := Result{Outcome: "invalid", AgentURL: check.AgentURL, KeyID: check.KeyID, Draft: check.Draft, Conclusion: identityConclusion}
	if check.Schema != Schema || check.Draft != Draft {
		result.Reason = "unsupported agent-check schema or draft pin"
		return result
	}
	if check.Expires <= check.Created || check.Expires-check.Created > int64((24*time.Hour)/time.Second) {
		result.Reason = "invalid signature validity window"
		return result
	}
	nowUnix := now.UTC().Unix()
	if nowUnix < check.Created-300 || nowUnix > check.Expires {
		result.Reason = "signature is not currently valid"
		return result
	}
	agent, err := url.Parse(check.AgentURL)
	if err != nil || agent.Scheme != "https" || agent.Host == "" || !safeSFString(check.AgentURL) {
		result.Reason = "invalid HTTPS Signature-Agent URL"
		return result
	}
	expectedAgent, expectedInput := canonicalHeaders(check)
	if check.SignatureAgent != expectedAgent || check.SignatureInput != expectedInput {
		result.Reason = "non-canonical or altered Web Bot Auth headers"
		return result
	}
	publicKey, outcome, reason := resolveKey(jwksData, check.KeyID)
	if outcome != "" {
		result.Outcome, result.Reason = outcome, reason
		return result
	}
	prefix, suffix := label+"=:", ":"
	if !strings.HasPrefix(check.Signature, prefix) || !strings.HasSuffix(check.Signature, suffix) {
		result.Reason = "invalid Signature field"
		return result
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(check.Signature, prefix), suffix))
	if err != nil || !ed25519.Verify(publicKey, []byte(signatureBase(check)), signature) {
		result.Reason = "Ed25519 HTTP Message Signature verification failed"
		return result
	}
	result.Outcome = "verified"
	return result
}

func Thumbprint(publicKey ed25519.PublicKey) string {
	canonical := []byte(`{"crv":"Ed25519","kty":"OKP","x":"` + base64.RawURLEncoding.EncodeToString(publicKey) + `"}`)
	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func ValidateKeyPair(privatePath, jwksPath string) (string, error) {
	privateKey, err := loadPrivate(privatePath)
	if err != nil {
		return "", fmt.Errorf("load agent private key: %w", err)
	}
	data, err := os.ReadFile(jwksPath)
	if err != nil {
		return "", fmt.Errorf("read agent JWKS: %w", err)
	}
	keyID := Thumbprint(privateKey.Public().(ed25519.PublicKey))
	if _, outcome, reason := resolveKey(data, keyID); outcome != "" {
		return "", fmt.Errorf("agent private key and JWKS do not match: %s", reason)
	}
	return keyID, nil
}

func canonicalHeaders(check Check) (string, string) {
	agent := label + `="` + check.AgentURL + `"`
	params := fmt.Sprintf(`("@authority" "@method" "@path" "signature-agent";key="%s");created=%d;expires=%d;keyid="%s";alg="ed25519";tag="web-bot-auth"`, label, check.Created, check.Expires, check.KeyID)
	return agent, label + "=" + params
}

func signatureBase(check Check) string {
	params := strings.TrimPrefix(check.SignatureInput, label+"=")
	return fmt.Sprintf("\"@authority\": %s\n\"@method\": %s\n\"@path\": %s\n\"signature-agent\";key=\"%s\": \"%s\"\n\"@signature-params\": %s", check.Request.Authority, check.Request.Method, check.Request.Path, label, check.AgentURL, params)
}

func resolveKey(data []byte, keyID string) (ed25519.PublicKey, string, string) {
	set, err := parseJWKS(data)
	if err != nil {
		return nil, "unresolved", "local JWKS is invalid"
	}
	for _, item := range set.Keys {
		if item.KeyID != keyID {
			continue
		}
		return validateJWK(item, keyID)
	}
	for _, item := range set.Keys {
		publicKey, valid := jwkPublicKey(item)
		if !valid || Thumbprint(publicKey) != keyID {
			continue
		}
		return validateJWK(item, keyID)
	}
	return nil, "unresolved", "key ID is absent from the supplied local JWKS"
}

func parseJWKS(data []byte) (JWKS, error) {
	var envelope struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil || len(envelope.Keys) == 0 || len(envelope.Keys) > 64 {
		return JWKS{}, errors.New("JWKS must contain 1..64 keys")
	}
	set := JWKS{Keys: make([]JWK, 0, len(envelope.Keys))}
	for _, raw := range envelope.Keys {
		var item JWK
		if err := json.Unmarshal(raw, &item); err != nil || item.KeyType == "" {
			return JWKS{}, errors.New("JWKS contains a malformed key")
		}
		set.Keys = append(set.Keys, item)
	}
	return set, nil
}

func validateJWK(item JWK, keyID string) (ed25519.PublicKey, string, string) {
	if item.KeyType != "OKP" || item.Curve != "Ed25519" || (item.Alg != "" && !strings.EqualFold(item.Alg, "ed25519")) || (item.Use != "" && item.Use != "sig") {
		return nil, "invalid", "matching JWK has incompatible key metadata"
	}
	publicKey, valid := jwkPublicKey(item)
	if !valid {
		return nil, "invalid", "matching JWK has invalid Ed25519 material"
	}
	if Thumbprint(publicKey) != keyID {
		return nil, "invalid", "matching JWK does not match the RFC 7638 thumbprint key ID"
	}
	return publicKey, "", ""
}

func jwkPublicKey(item JWK) (ed25519.PublicKey, bool) {
	if item.KeyType != "OKP" || item.Curve != "Ed25519" {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(item.X)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(raw), true
}

func loadPrivate(path string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("agent private key permissions must not allow group or other access")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("agent private key must be PKCS#8 PEM")
	}
	value, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := value.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("agent private key is not Ed25519")
	}
	return key, nil
}

func safeSFString(value string) bool {
	return !strings.ContainsAny(value, "\\\"\r\n")
}
