package evidencebundle

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/signing"
)

func fixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "evidence"), 0o750); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"assessment.json": `{"schema":"assessment.v1"}`, "index.html": "safe", "evidence/one.json": `{}`} {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(value), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestCreateReadDeterministicUnsignedBundle(t *testing.T) {
	root := fixture(t)
	a, b := filepath.Join(t.TempDir(), "a.brbundle"), filepath.Join(t.TempDir(), "b.brbundle")
	if _, err := Create(root, a); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(root, b); err != nil {
		t.Fatal(err)
	}
	ab, _ := os.ReadFile(a)
	bb, _ := os.ReadFile(b)
	if !bytes.Equal(ab, bb) {
		t.Fatal("bundle was not deterministic")
	}
	result, err := Read(a)
	if err != nil || result.Status != "unsigned" || !strings.Contains(string(result.Assessment), "assessment.v1") {
		t.Fatalf("read: %+v %v", result, err)
	}
}

func TestSignedBundleRequiresIndependentTrustedIdentity(t *testing.T) {
	keys := t.TempDir()
	privateKey, publicKey := filepath.Join(keys, "private.pem"), filepath.Join(keys, "public.pem")
	identity, err := signing.GenerateFiles(privateKey, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "signed.brbundle")
	inv, err := CreateSigned(fixture(t), bundle, privateKey)
	if err != nil || inv.Authentication.Identity != identity {
		t.Fatalf("create: %+v %v", inv, err)
	}
	untrusted, err := Read(bundle)
	if err != nil || untrusted.Status != "untrusted" {
		t.Fatalf("unsigned trust: %+v %v", untrusted, err)
	}
	verified, err := ReadTrusted(bundle, publicKey)
	if err != nil || verified.Status != "verified" {
		t.Fatalf("verify: %+v %v", verified, err)
	}
	otherPrivate, otherPublic := filepath.Join(keys, "other-private.pem"), filepath.Join(keys, "other-public.pem")
	if _, err := signing.GenerateFiles(otherPrivate, otherPublic); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTrusted(bundle, otherPublic); err == nil || !strings.Contains(err.Error(), "untrusted") {
		t.Fatal("wrong identity accepted")
	}

	malformed := filepath.Join(t.TempDir(), "malformed-identity.brbundle")
	in, err := zip.OpenReader(bundle)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(malformed)
	if err != nil {
		t.Fatal(err)
	}
	out := zip.NewWriter(f)
	for _, entry := range in.File {
		r, _ := entry.Open()
		data, _ := io.ReadAll(r)
		r.Close()
		if entry.Name == InventoryName {
			data = []byte(strings.Replace(string(data), identity, "not-a-key-identity", 1))
		}
		header := entry.FileHeader
		w, _ := out.CreateHeader(&header)
		w.Write(data)
	}
	out.Close()
	f.Close()
	in.Close()
	if _, err := Read(malformed); err == nil || !strings.Contains(err.Error(), "invalid inventory") {
		t.Fatal("malformed signing identity accepted")
	}
}

func TestRejectUnsafeChangedMissingUnexpectedDuplicateAndBomb(t *testing.T) {
	root := fixture(t)
	link := filepath.Join(root, "evidence", "link.json")
	if err := os.Symlink("one.json", link); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(root, filepath.Join(t.TempDir(), "bad")); err == nil {
		t.Fatal("symlink accepted")
	}
	os.Remove(link)
	unsafeName := filepath.Join(root, "evidence", "bad\nname.json")
	if err := os.WriteFile(unsafeName, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(root, filepath.Join(t.TempDir(), "bad-name")); err == nil {
		t.Fatal("noncanonical evidence filename accepted")
	}
	os.Remove(unsafeName)
	valid := filepath.Join(t.TempDir(), "valid")
	if _, err := Create(root, valid); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		entries map[string]string
	}{
		{"unsafe", map[string]string{"../assessment.json": "{}", InventoryName: `{"schema":"botrange-evidence-bundle.v1","files":[],"authentication":{"state":"unsigned"}}`}},
		{"unexpected", map[string]string{"extra.txt": "x", InventoryName: `{"schema":"botrange-evidence-bundle.v1","files":[],"authentication":{"state":"unsigned"}}`, "assessment.json": "{}"}},
		{"missing", map[string]string{InventoryName: `{"schema":"botrange-evidence-bundle.v1","files":[],"authentication":{"state":"unsigned"}}`, "assessment.json": "{}", "index.html": "x"}},
		{"bomb", map[string]string{InventoryName: `{"schema":"botrange-evidence-bundle.v1","files":[],"authentication":{"state":"unsigned"}}`, "assessment.json": strings.Repeat("a", 500000), "index.html": "x"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := filepath.Join(t.TempDir(), "bad.zip")
			f, _ := os.Create(name)
			zw := zip.NewWriter(f)
			for path, data := range tc.entries {
				w, _ := zw.Create(path)
				w.Write([]byte(data))
			}
			zw.Close()
			f.Close()
			if _, err := Read(name); err == nil {
				t.Fatal("invalid bundle accepted")
			}
		})
	}

	// Alter a payload without updating the inventory.
	name := filepath.Join(t.TempDir(), "changed.zip")
	in, _ := zip.OpenReader(valid)
	f, _ := os.Create(name)
	out := zip.NewWriter(f)
	for _, entry := range in.File {
		r, _ := entry.Open()
		data, _ := io.ReadAll(r)
		r.Close()
		if entry.Name == "assessment.json" {
			data = append(data, ' ')
		}
		w, _ := out.Create(entry.Name)
		w.Write(data)
	}
	out.Close()
	f.Close()
	in.Close()
	if _, err := Read(name); err == nil {
		t.Fatal("changed payload accepted")
	}

	// Repeat an otherwise valid payload entry. ZIP readers commonly expose both,
	// so duplicate detection must happen before selecting either copy.
	duplicate := filepath.Join(t.TempDir(), "duplicate.zip")
	in, _ = zip.OpenReader(valid)
	f, _ = os.Create(duplicate)
	out = zip.NewWriter(f)
	for _, entry := range in.File {
		r, _ := entry.Open()
		data, _ := io.ReadAll(r)
		r.Close()
		w, _ := out.Create(entry.Name)
		w.Write(data)
	}
	w, _ := out.Create("assessment.json")
	w.Write([]byte(`{"schema":"assessment.v1"}`))
	out.Close()
	f.Close()
	in.Close()
	if _, err := Read(duplicate); err == nil {
		t.Fatal("duplicate payload accepted")
	}

	special := filepath.Join(t.TempDir(), "special.zip")
	f, _ = os.Create(special)
	out = zip.NewWriter(f)
	for name, data := range map[string]string{
		InventoryName:     `{"schema":"botrange-evidence-bundle.v1","files":[],"authentication":{"state":"unsigned"}}`,
		"assessment.json": `{}`,
		"index.html":      "x",
	} {
		header := &zip.FileHeader{Name: name, Method: zip.Store}
		if name == "assessment.json" {
			header.SetMode(os.ModeDevice | 0o600)
		} else {
			header.SetMode(0o600)
		}
		w, _ := out.CreateHeader(header)
		w.Write([]byte(data))
	}
	out.Close()
	f.Close()
	if _, err := Read(special); err == nil {
		t.Fatal("special-mode archive entry accepted")
	}
}

func TestSingleGitHubDownloadEnvelope(t *testing.T) {
	file := filepath.Join(t.TempDir(), "example.brbundle")
	if _, err := Create(fixture(t), file); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	envelope := func(name string, data []byte, extra bool) []byte {
		t.Helper()
		var out bytes.Buffer
		z := zip.NewWriter(&out)
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
		if extra {
			if _, err := z.Create("other"); err != nil {
				t.Fatal(err)
			}
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	wrapped := envelope("assessment.brbundle", payload, false)
	for _, input := range [][]byte{payload, wrapped} {
		r, err := ReadBytes(input, "")
		if err != nil || r.Status != "unsigned" {
			t.Fatalf("unexpected status %v: %v", r.Status, err)
		}
	}
	for _, bad := range [][]byte{
		envelope("../assessment.brbundle", payload, false),
		envelope("assessment.brbundle", wrapped, false),
		envelope("assessment.brbundle", payload, true),
		envelope("assessment.brbundle", []byte("invalid"), false),
		envelope("assessment.brbundle", make([]byte, 1<<20), false),
	} {
		if _, err := ReadBytes(bad, ""); err == nil {
			t.Fatal("accepted invalid envelope")
		}
	}
}
