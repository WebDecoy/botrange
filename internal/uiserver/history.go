package uiserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/webdecoy/botrange/internal/evidencebundle"
)

const maxHistoryRecords = 1000
const maxHistoryStoredBytes = 256 << 20

type historyRecord struct {
	Schema   string `json:"schema"`
	ID       string `json:"id"`
	Position string `json:"position"`
	State    string `json:"state"`
	Reason   string `json:"reason"`
}

type libraryItem struct {
	Report               string `json:"report"`
	ID                   string `json:"history_id,omitempty"`
	Position             string `json:"history_position,omitempty"`
	BundleIntegrity      string `json:"bundle_integrity,omitempty"`
	BundleAuthentication string `json:"bundle_authentication,omitempty"`
	BundleIdentity       string `json:"bundle_identity,omitempty"`
	ManifestState        string `json:"history_manifest,omitempty"`
}

func placeholder(id, position, state, reason string) string {
	b, _ := json.Marshal(historyRecord{Schema: "botrange-history-record.v1", ID: id, Position: position, State: state, Reason: reason})
	return string(b)
}

func readHistoryFile(filePath string) ([]byte, error) {
	info, err := os.Lstat(filePath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > maxReport {
		return nil, errors.New("history file must be a bounded regular file")
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	actual, statErr := f.Stat()
	if statErr != nil || !os.SameFile(info, actual) {
		f.Close()
		return nil, errors.New("history file changed while opening")
	}
	data, readErr := io.ReadAll(io.LimitReader(f, maxReport+1))
	closeErr := f.Close()
	if readErr != nil || closeErr != nil || int64(len(data)) != actual.Size() {
		return nil, errors.New("history file was incomplete")
	}
	return data, nil
}

// loadHistory reads only recognized report names immediately below an
// explicitly selected root. It never follows links and exposes no browse API.
func (v validators) loadHistory(root, trustedPublicKey string) ([]libraryItem, error) {
	if root == "" {
		return nil, nil
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("history root must be a real local directory")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	if len(entries) > maxHistoryRecords {
		return nil, fmt.Errorf("history root exceeds %d records", maxHistoryRecords)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	result := make([]libraryItem, 0, len(entries))
	total := 0
	var stored int64
	for _, entry := range entries {
		id, position := entry.Name(), "previous"
		entryInfo, err := entry.Info()
		if err != nil || entryInfo.Mode()&os.ModeSymlink != 0 {
			result = append(result, libraryItem{Report: placeholder(id, position, "invalid", "The history entry is unreadable or is a link."), ID: id, Position: position})
			continue
		}
		var data []byte
		var bundleResult *evidencebundle.Result
		manifestState := ""
		if entryInfo.IsDir() {
			reportPath := filepath.Join(root, id, "assessment.json")
			manifestPath := filepath.Join(root, id, "manifest.json")
			_, manifestErr := os.Lstat(manifestPath)
			_, reportErr := os.Lstat(reportPath)
			if (manifestErr != nil && !errors.Is(manifestErr, os.ErrNotExist)) || (reportErr != nil && !errors.Is(reportErr, os.ErrNotExist)) {
				result = append(result, libraryItem{Report: placeholder(id, position, "invalid", "The history record could not be inspected safely."), ID: id, Position: position, ManifestState: "unknown"})
				continue
			}
			if reportErr != nil {
				state, reason := "missing", "No assessment.json was recorded."
				manifestState = "missing"
				if manifestErr == nil {
					state, reason = "inconclusive", "A manifest exists but the assessment record is interrupted or partial."
					manifestState = "partial"
				}
				result = append(result, libraryItem{Report: placeholder(id, position, state, reason), ID: id, Position: position, ManifestState: manifestState})
				continue
			}
			data, err = readHistoryFile(reportPath)
			if err != nil {
				result = append(result, libraryItem{Report: placeholder(id, position, "invalid", "assessment.json is not a bounded stable regular file."), ID: id, Position: position, ManifestState: "unknown"})
				continue
			}
			stored += int64(len(data))
			if stored > maxHistoryStoredBytes {
				return nil, errors.New("history source files exceed 256 MiB")
			}
			manifestState = "missing"
			if manifestErr == nil {
				manifestData, manifestReadErr := readHistoryFile(manifestPath)
				stored += int64(len(manifestData))
				if stored > maxHistoryStoredBytes {
					return nil, errors.New("history source files exceed 256 MiB")
				}
				if manifestReadErr != nil || v.validateDocument(manifestData, "manifest.v1") != nil {
					result = append(result, libraryItem{Report: placeholder(id, position, "invalid", "The paired manifest failed bounded schema validation."), ID: id, Position: position, ManifestState: "invalid"})
					continue
				}
				var manifest struct {
					Target struct {
						Build string `json:"build"`
					} `json:"target"`
				}
				var report struct {
					Target struct {
						Revision string `json:"revision"`
					} `json:"target"`
				}
				if json.Unmarshal(manifestData, &manifest) != nil || json.Unmarshal(data, &report) != nil || (report.Target.Revision == "" || report.Target.Revision != manifest.Target.Build) {
					result = append(result, libraryItem{Report: placeholder(id, position, "incompatible", "The assessment revision does not match the paired manifest target build."), ID: id, Position: position, ManifestState: "incompatible"})
					continue
				}
				manifestState = "validated"
			}
		} else if strings.HasSuffix(strings.ToLower(id), ".brbundle") {
			stored += entryInfo.Size()
			if stored > maxHistoryStoredBytes {
				return nil, errors.New("history source files exceed 256 MiB")
			}
			var bundle evidencebundle.Result
			bundle, err = evidencebundle.ReadTrusted(filepath.Join(root, id), trustedPublicKey)
			data = bundle.Assessment
			bundleResult = &bundle
		} else {
			continue
		}
		if err != nil || v.check(data) != nil {
			result = append(result, libraryItem{Report: placeholder(id, position, "invalid", "The saved assessment or inventory failed validation."), ID: id, Position: position})
			continue
		}
		total += len(data)
		if total > maxLibrary {
			return nil, errors.New("history reports exceed 48 MiB")
		}
		item := libraryItem{Report: string(data), ID: id, Position: position, ManifestState: manifestState}
		if bundleResult != nil {
			item.BundleIntegrity = "verified"
			item.BundleAuthentication = bundleResult.Status
			item.BundleIdentity = verifiedBundle(*bundleResult).BundleIdentity
		}
		result = append(result, item)
	}
	if len(result) == 0 {
		id := filepath.Base(root)
		return []libraryItem{{Report: placeholder(id, "current", "missing", "No recognized saved assessment records were found."), ID: id, Position: "current"}}, nil
	}
	// Ignore unrelated files when choosing the newest attempt. Placeholders
	// also carry the position in their JSON for the detail view.
	last := &result[len(result)-1]
	last.Position = "current"
	var h historyRecord
	if json.Unmarshal([]byte(last.Report), &h) == nil && h.Schema == "botrange-history-record.v1" {
		last.Report = placeholder(h.ID, last.Position, h.State, h.Reason)
	}
	return result, nil
}
