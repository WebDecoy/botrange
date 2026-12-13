package uiserver

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webdecoy/botrange/internal/evidencebundle"
)

func TestScopedHistoryPreservesPartialInvalidAndIndependentAttempts(t *testing.T) {
	v, err := compileSchemas(os.DirFS("../../schemas"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	valid, err := os.ReadFile("../../ui/public/samples/commerce.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"001-attempt", "002-retry"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name, "assessment.json"), valid, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "003-interrupted"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "003-interrupted", "manifest.json"), []byte(`{}`), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "004-invalid"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "004-invalid", "assessment.json"), []byte(`{}`), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "005-missing"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "006-bad-manifest"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "006-bad-manifest", "assessment.json"), valid, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "006-bad-manifest", "manifest.json"), []byte(`{}`), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "001-attempt"), filepath.Join(root, "007-link")); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(root, "zzz-not-a-report.txt"), []byte("skip"), 0o600); err != nil {
		t.Fatal(err)
	}
	history, err := v.loadHistory(root, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 7 {
		t.Fatalf("got %d history records", len(history))
	}
	parts := make([]string, len(history))
	for i, item := range history {
		parts[i] = item.Report + item.ID + item.Position + item.ManifestState
	}
	joined := strings.Join(parts, "\n")
	for _, want := range []string{`"state":"inconclusive"`, `"state":"invalid"`, `"state":"missing"`, "001-attempt", "002-retry", "006-bad-manifestpreviousinvalid", `"position":"current"`} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %s in %s", want, joined)
		}
	}
	if history[0] == history[1] {
		t.Fatal("independent attempts were collapsed")
	}
}

func TestHistoryRootMustBeExplicitDirectory(t *testing.T) {
	v, err := compileSchemas(os.DirFS("../../schemas"))
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "not-a-root")
	if err := os.WriteFile(file, []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := v.loadHistory(file, ""); err == nil {
		t.Fatal("file accepted as history root")
	}
}

func TestHistoryLibraryRecordBound(t *testing.T) {
	v, err := compileSchemas(os.DirFS("../../schemas"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for i := 0; i < maxHistoryRecords; i++ {
		if err := os.Mkdir(filepath.Join(root, fmt.Sprintf("%04d", i)), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	history, err := v.loadHistory(root, "")
	if err != nil || len(history) != maxHistoryRecords {
		t.Fatalf("bounded large history library: got %d records, %v", len(history), err)
	}
	if err := os.Mkdir(filepath.Join(root, fmt.Sprintf("%04d", maxHistoryRecords)), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := v.loadHistory(root, ""); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized history library was accepted: %v", err)
	}
}

func TestHistoryStoredBundleBound(t *testing.T) {
	v, err := compileSchemas(os.DirFS("../../schemas"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for i := 0; i < 5; i++ {
		path := filepath.Join(root, fmt.Sprintf("%04d.brbundle", i))
		file, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Truncate(evidencebundle.MaxArchiveBytes); err != nil {
			file.Close()
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := v.loadHistory(root, ""); err == nil || !strings.Contains(err.Error(), "256 MiB") {
		t.Fatalf("oversized stored history was accepted: %v", err)
	}
}
