package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const MediaType = "botrange-manifest+jws"

type header struct {
	Algorithm string `json:"alg"`
	Type      string `json:"typ"`
	KeyID     string `json:"kid"`
}

func GenerateFiles(privatePath, publicPath string) (string, error) {
	if privatePath == "" || publicPath == "" || filepath.Clean(privatePath) == filepath.Clean(publicPath) {
		return "", errors.New("distinct private and public key paths are required")
	}
	for _, path := range []string{privatePath, publicPath} {
		if _, err := os.Stat(path); err == nil {
			return "", fmt.Errorf("refusing to overwrite existing key %s", path)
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
	publicDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(privatePath), 0o750); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(publicPath), 0o750); err != nil {
		return "", err
	}
	if err := os.WriteFile(privatePath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(publicPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}), 0o640); err != nil {
		_ = os.Remove(privatePath)
		return "", err
	}
	return KeyID(publicKey), nil
}

func SignFile(manifestPath, privatePath, outputPath string) (string, error) {
	payload, err := os.ReadFile(manifestPath)
	if err != nil {
		return "", err
	}
	privateKey, err := loadPrivate(privatePath)
	if err != nil {
		return "", err
	}
	value, keyID, err := Sign(payload, privateKey)
	if err != nil {
		return "", err
	}
	if outputPath == "" {
		outputPath = manifestPath + ".jws"
	}
	if err := os.WriteFile(outputPath, []byte(value+"\n"), 0o640); err != nil {
		return "", err
	}
	return keyID, nil
}

// SignBytesWithFile signs exact bytes using a caller-selected local key file.
// It is intended for explicit offline artifact workflows, never implicit signing.
func SignBytesWithFile(payload []byte, privatePath string) (string, string, error) {
	privateKey, err := loadPrivate(privatePath)
	if err != nil {
		return "", "", err
	}
	return Sign(payload, privateKey)
}

func VerifyFile(manifestPath, jwsPath, publicPath string) (string, error) {
	manifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return "", err
	}
	serialized, err := os.ReadFile(jwsPath)
	if err != nil {
		return "", err
	}
	publicKey, err := loadPublic(publicPath)
	if err != nil {
		return "", err
	}
	payload, keyID, err := Verify(strings.TrimSpace(string(serialized)), publicKey)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(payload, manifest) {
		return "", errors.New("JWS payload does not exactly match the manifest bytes")
	}
	return keyID, nil
}

// VerifyBytesWithFile verifies that a compact JWS authenticates exact payload
// bytes using the independently selected public key file.
func VerifyBytesWithFile(payload []byte, serialized, publicPath string) (string, error) {
	publicKey, err := loadPublic(publicPath)
	if err != nil {
		return "", err
	}
	verified, keyID, err := Verify(strings.TrimSpace(serialized), publicKey)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(verified, payload) {
		return "", errors.New("JWS payload does not exactly match the inventory bytes")
	}
	return keyID, nil
}

func Sign(payload []byte, privateKey ed25519.PrivateKey) (string, string, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return "", "", errors.New("invalid Ed25519 private key")
	}
	keyID := KeyID(privateKey.Public().(ed25519.PublicKey))
	headerData, err := json.Marshal(header{Algorithm: "EdDSA", Type: MediaType, KeyID: keyID})
	if err != nil {
		return "", "", err
	}
	protected := base64.RawURLEncoding.EncodeToString(headerData)
	body := base64.RawURLEncoding.EncodeToString(payload)
	input := protected + "." + body
	signature := ed25519.Sign(privateKey, []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(signature), keyID, nil
}

func Verify(serialized string, publicKey ed25519.PublicKey) ([]byte, string, error) {
	parts := strings.Split(serialized, ".")
	if len(parts) != 3 || len(publicKey) != ed25519.PublicKeySize {
		return nil, "", errors.New("invalid compact JWS")
	}
	headerData, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, "", errors.New("invalid JWS protected header encoding")
	}
	var protected header
	decoder := json.NewDecoder(bytes.NewReader(headerData))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&protected); err != nil || protected.Algorithm != "EdDSA" || protected.Type != MediaType {
		return nil, "", errors.New("unsupported JWS protected header")
	}
	expectedKeyID := KeyID(publicKey)
	if protected.KeyID != expectedKeyID {
		return nil, "", errors.New("JWS key ID does not match the public key")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, "", errors.New("invalid JWS payload encoding")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(publicKey, []byte(parts[0]+"."+parts[1]), signature) {
		return nil, "", errors.New("Ed25519 JWS signature verification failed")
	}
	return payload, expectedKeyID, nil
}

func KeyID(publicKey ed25519.PublicKey) string {
	sum := sha256.Sum256(publicKey)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func loadPrivate(path string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("private signing key permissions must not allow group or other access")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("signing private key must be PKCS#8 PEM")
	}
	value, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := value.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("signing private key is not Ed25519")
	}
	return key, nil
}

func loadPublic(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("signing public key must be PKIX PEM")
	}
	value, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := value.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("signing public key is not Ed25519")
	}
	return key, nil
}
