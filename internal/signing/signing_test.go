package signing

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompactJWSBindsExactManifestBytes(t *testing.T) {
	dir := t.TempDir()
	privatePath, publicPath := filepath.Join(dir, "private.pem"), filepath.Join(dir, "public.pem")
	keyID, err := GenerateFiles(privatePath, publicPath)
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(manifestPath, []byte("{\"schema\":\"manifest.v1\"}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	jwsPath := filepath.Join(dir, "manifest.jws")
	if signedBy, err := SignFile(manifestPath, privatePath, jwsPath); err != nil || signedBy != keyID {
		t.Fatalf("sign failed: kid=%s err=%v", signedBy, err)
	}
	if verifiedBy, err := VerifyFile(manifestPath, jwsPath, publicPath); err != nil || verifiedBy != keyID {
		t.Fatalf("verify failed: kid=%s err=%v", verifiedBy, err)
	}
	if err := os.WriteFile(manifestPath, []byte("{\"schema\":\"manifest.v1\"} \n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(manifestPath, jwsPath, publicPath); err == nil || !strings.Contains(err.Error(), "exactly match") {
		t.Fatalf("changed manifest accepted: %v", err)
	}
}

func TestGenerateRefusesOverwriteAndUsesPrivateMode(t *testing.T) {
	dir := t.TempDir()
	privatePath, publicPath := filepath.Join(dir, "private.pem"), filepath.Join(dir, "public.pem")
	if _, err := GenerateFiles(privatePath, publicPath); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode=%o", info.Mode().Perm())
	}
	if _, err := GenerateFiles(privatePath, publicPath); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("overwrite was not refused: %v", err)
	}
}
