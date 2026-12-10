package retention

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPurgeDeletesOnlyExpiredRunDirectories(t *testing.T) {
	root := t.TempDir()
	oldRun := filepath.Join(root, "20240101T000000Z-aaaaaaaaaaaa")
	newRun := filepath.Join(root, "20260101T000000Z-bbbbbbbbbbbb")
	misc := filepath.Join(root, "keep-me")
	for _, path := range []string{oldRun, newRun, misc} {
		if err := os.Mkdir(path, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "20230101T000000Z-cccccccccccc")
	if err := os.Symlink(oldRun, link); err != nil {
		t.Fatal(err)
	}
	removed, err := Purge(root, time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0].Path != oldRun {
		t.Fatalf("removed=%+v", removed)
	}
	if _, err := os.Stat(oldRun); !os.IsNotExist(err) {
		t.Fatalf("expired run still exists: %v", err)
	}
	for _, path := range []string{newRun, misc, link} {
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("expected retained path %s: %v", path, err)
		}
	}
}

func TestPurgeRefusesFilesystemRoot(t *testing.T) {
	if _, err := Purge(string(filepath.Separator), time.Now()); err == nil {
		t.Fatal("expected root refusal")
	}
}
