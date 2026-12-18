package coverage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixtureRecord(index int, states ...string) snapshot {
	return snapshot{Schema: snapshotSchema, Recorded: time.Unix(int64(index), 0).UTC(), Deployment: "local", Suite: "demo", Source: "synthetic", Policy: strings.Repeat("a", 64), Statuses: states}
}

func TestHistoryCarriesUnresolvedAcrossGaps(t *testing.T) {
	dir := t.TempDir()
	for _, s := range []snapshot{
		fixtureRecord(4, "pass", "fail"),
		fixtureRecord(1, "pass", "pass"),
		fixtureRecord(2, "fail", "pass"),
		fixtureRecord(3, "untested", "inconclusive"),
	} {
		if err := saveSnapshot(dir, s); err != nil {
			t.Fatal(err)
		}
	}
	h, err := ReadHistory(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Runs) != 4 || h.Runs[0].Changes != nil || h.Runs[0].Comparison != "baseline" {
		t.Fatal(h)
	}
	for i, want := range []Changes{{Regressions: 1}, {Lost: 2}, {Recoveries: 1, Regressions: 1, Restored: 2}} {
		row := h.Runs[i+1]
		if row.Changes == nil || *row.Changes != want || row.Unresolved != 1 {
			t.Fatalf("run %d: %+v %+v", i, row, row.Changes)
		}
	}
	if h.Runs[2].Total != (Counts{Untested: 1, Inconclusive: 1}) {
		t.Fatal(h.Runs[2])
	}
}

func TestHistoryComparisonBoundary(t *testing.T) {
	for _, reason := range []string{"source_changed", "policy_changed", "suite_changed"} {
		t.Run(reason, func(t *testing.T) {
			dir := t.TempDir()
			a, b := fixtureRecord(1, "fail"), fixtureRecord(2, "pass")
			switch reason {
			case "source_changed":
				b.Source = "owner"
			case "policy_changed":
				b.Policy = strings.Repeat("b", 64)
			case "suite_changed":
				b.Suite = "alternate"
			}
			for _, s := range []snapshot{a, b} {
				if err := saveSnapshot(dir, s); err != nil {
					t.Fatal(err)
				}
			}
			h, err := ReadHistory(dir)
			if err != nil || h.Runs[1].Changes != nil || h.Runs[1].Comparison != reason {
				t.Fatal(h, err)
			}
		})
	}
}

func TestHistoryRejectsInvalidAndCollidingRecords(t *testing.T) {
	for _, reason := range []string{"bad status", "case count", "link", "truncated", "duplicate key", "renamed", "oversized"} {
		t.Run(reason, func(t *testing.T) {
			dir := t.TempDir()
			a, b := fixtureRecord(1, "pass"), fixtureRecord(2, "fail")
			if err := saveSnapshot(dir, a); err != nil {
				t.Fatal(err)
			}
			if err := saveSnapshot(dir, a); err == nil {
				t.Fatal("overwrote existing snapshot")
			}
			path := filepath.Join(dir, b.Recorded.Format(stamp)+".json")
			var err error
			switch reason {
			case "bad status":
				b.Statuses[0] = "private"
				err = saveSnapshot(dir, b)
			case "case count":
				b.Statuses = append(b.Statuses, "pass")
				err = saveSnapshot(dir, b)
			case "link":
				err = os.Symlink(filepath.Join(dir, a.Recorded.Format(stamp)+".json"), path)
			case "truncated":
				err = os.WriteFile(path, []byte("{"), 0600)
			case "duplicate key":
				err = os.WriteFile(path, []byte(`{"schema":"private","schema":"other"}`), 0600)
			case "renamed":
				err = os.Rename(filepath.Join(dir, a.Recorded.Format(stamp)+".json"), path)
			case "oversized":
				err = os.WriteFile(path, make([]byte, snapshotLimit+1), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if h, err := ReadHistory(dir); err == nil || len(h.Runs) != 0 || strings.Contains(err.Error(), "private") {
				t.Fatalf("unsafe result %+v %v", h, err)
			}
		})
	}
}

func TestFullHistoryRemainsReadable(t *testing.T) {
	dir := t.TempDir()
	// Seed the first 999 records directly so setup does not repeatedly scan the directory.
	for i := 1; i < maxSnapshots; i++ {
		s := fixtureRecord(i, "pass")
		data, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, s.Recorded.Format(stamp)+".json"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := saveSnapshot(dir, fixtureRecord(maxSnapshots, "fail")); err != nil {
		t.Fatal(err)
	}
	if err := saveSnapshot(dir, fixtureRecord(maxSnapshots+1, "pass")); err == nil {
		t.Fatal("accepted a snapshot that makes the history unreadable")
	}
	h, err := ReadHistory(dir)
	if err != nil || len(h.Runs) != maxSnapshots || h.Runs[maxSnapshots-1].Unresolved != 1 {
		t.Fatalf("saved history changed: %d runs, err=%v", len(h.Runs), err)
	}
}
