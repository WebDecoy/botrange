package coverage

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// A snapshot has one status per case in sorted ID order. The policy digest
// binds that order and the expectations without retaining the input values.
type snapshot struct {
	Schema     string    `json:"schema"`
	Recorded   time.Time `json:"recorded"`
	Deployment string    `json:"deployment"`
	Suite      string    `json:"suite"`
	Source     string    `json:"source"`
	Policy     string    `json:"policy_sha256"`
	Statuses   []string  `json:"statuses"`
}

type History struct {
	Schema string       `json:"schema"`
	Runs   []HistoryRun `json:"runs"`
}

type HistoryRun struct {
	File       string    `json:"file"`
	Recorded   time.Time `json:"recorded"`
	Deployment string    `json:"deployment"`
	Suite      string    `json:"suite"`
	Source     string    `json:"source"`
	Policy     string    `json:"policy_sha256"`
	Total      Counts    `json:"total"`
	Unresolved int       `json:"unresolved"`
	Comparison string    `json:"comparison"`
	Changes    *Changes  `json:"changes,omitempty"`
}

type Changes struct {
	Regressions int `json:"regressions"`
	Recoveries  int `json:"recoveries"`
	Lost        int `json:"lost"`
	Restored    int `json:"restored"`
}

const snapshotSchema = "coverage-snapshot.v1"
const stamp = "20060102T150405.000000000Z"
const maxSnapshots = 1000
const snapshotLimit = 8192

var deploymentID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$`)
var suiteID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
var digestID = regexp.MustCompile(`^[a-f0-9]{64}$`)

// Record evaluates local inputs once. Preserve the ordinary report order,
// even when a policy's cases are reordered between deployments.
func Record(policyPath, evidencePath, dir, deployment string) (Report, error) {
	if !deploymentID.MatchString(deployment) {
		return Report{}, errors.New("use a deployment label of 1–80 letters, digits, dots, dashes or underscores starting with a letter or digit")
	}
	var p policy
	if err := read(policyPath, "policy", &p); err != nil {
		return Report{}, err
	}
	report, _, err := evaluateRecording(p, evidencePath)
	if err != nil {
		return Report{}, err
	}
	slices.SortFunc(p.Cases, func(a, b rule) int { return strings.Compare(a.ID, b.ID) })
	data, err := json.Marshal(p)
	if err != nil {
		return Report{}, err
	}
	s := snapshot{Schema: snapshotSchema, Recorded: time.Now().UTC(), Deployment: deployment, Suite: p.Suite, Source: report.Source, Policy: fmt.Sprintf("%x", sha256.Sum256(data))}
	status := make(map[string]string, len(report.Results))
	for _, r := range report.Results {
		status[r.ID] = r.Status
	}
	for _, c := range p.Cases {
		s.Statuses = append(s.Statuses, status[c.ID])
	}
	return report, saveSnapshot(dir, s)
}

func historyDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return errors.New("expected a local history directory without a symlink")
	}
	return nil
}

func saveSnapshot(dir string, s snapshot) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := historyDir(dir); err != nil {
		return err
	}
	if _, err := snapshotNames(os.DirFS(dir), maxSnapshots-1); err != nil {
		return err
	}
	// Link the finished file into place atomically without overwriting an
	// existing snapshot or exposing half-written JSON to concurrent readers.
	f, err := os.CreateTemp(dir, ".record-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	writeErr := json.NewEncoder(f).Encode(s)
	closeErr := f.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	return os.Link(f.Name(), filepath.Join(dir, s.Recorded.Format(stamp)+".json"))
}

func readSnapshot(root *os.Root, name string) (snapshot, error) {
	var s snapshot
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > snapshotLimit {
		return s, errors.New("expected a regular snapshot file up to 8 KiB")
	}
	f, err := root.Open(name)
	if err != nil {
		return s, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return s, errors.New("snapshot changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, snapshotLimit+1))
	if err != nil || int64(len(data)) != info.Size() || !jsontext.Value(data).IsValid() {
		return s, errors.New("expected one complete JSON document with unique keys")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&s) != nil || s.Schema != snapshotSchema || s.Recorded.IsZero() || s.Recorded.UTC().Format(stamp)+".json" != name ||
		!deploymentID.MatchString(s.Deployment) || !suiteID.MatchString(s.Suite) || !digestID.MatchString(s.Policy) ||
		(s.Source != "synthetic" && s.Source != "owner") || len(s.Statuses) == 0 || len(s.Statuses) > 256 {
		return s, errors.New("invalid snapshot or timestamp")
	}
	for _, v := range s.Statuses {
		switch v {
		case "pass", "fail", "untested", "inconclusive":
		default:
			return s, errors.New("invalid coverage status")
		}
	}
	return s, nil
}

// Use the same file rules for readers and writers. Reserve one slot before
// saving so a successful append cannot push a full history past its read limit.
func snapshotNames(dir fs.FS, limit int) ([]string, error) {
	entries, err := fs.ReadDir(dir, ".")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		if len(names) >= limit {
			return nil, fmt.Errorf("history limit of %d snapshots reached, archive older records first", maxSnapshots)
		}
		if _, err := time.Parse(stamp+".json", name); err != nil {
			return nil, errors.New("history contains an unexpected JSON filename, use a dedicated snapshot directory")
		}
		names = append(names, name)
	}
	return names, nil
}

// ReadHistory consumes only timestamped records. It never loads linked
// evidence or treats an invalid record as a successful deployment.
func ReadHistory(dir string) (History, error) {
	h := History{Schema: "coverage-history.v1"}
	if err := historyDir(dir); err != nil {
		return h, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return h, err
	}
	defer root.Close()
	names, err := snapshotNames(root.FS(), maxSnapshots)
	if err != nil {
		return h, err
	}
	var previous snapshot
	var lastKnown []string
	for _, name := range names {
		s, err := readSnapshot(root, name)
		if err != nil {
			return History{}, fmt.Errorf("history %s: %w", name, err)
		}
		r := HistoryRun{File: name, Recorded: s.Recorded, Deployment: s.Deployment, Source: s.Source, Suite: s.Suite, Policy: s.Policy}
		switch {
		case len(h.Runs) == 0:
			r.Comparison = "baseline"
		case previous.Suite != s.Suite:
			r.Comparison = "suite_changed"
		case previous.Source != s.Source:
			r.Comparison = "source_changed"
		case previous.Policy != s.Policy:
			r.Comparison = "policy_changed"
		case len(previous.Statuses) != len(s.Statuses):
			return History{}, fmt.Errorf("history %s: case count changed under the same policy", name)
		default:
			r.Comparison = "comparable"
			r.Changes = &Changes{}
		}
		if r.Changes == nil {
			lastKnown = make([]string, len(s.Statuses))
		}
		for i, current := range s.Statuses {
			r.Total.add(current)
			measured := current == "pass" || current == "fail"
			if c := r.Changes; c != nil {
				prior := previous.Statuses[i]
				wasMeasured := prior == "pass" || prior == "fail"
				if wasMeasured && !measured {
					c.Lost++
				}
				if !wasMeasured && measured {
					c.Restored++
				}
				if lastKnown[i] == "pass" && current == "fail" {
					c.Regressions++
				}
				if lastKnown[i] == "fail" && current == "pass" {
					c.Recoveries++
				}
			}
			if measured {
				lastKnown[i] = current
			}
			if lastKnown[i] == "fail" {
				r.Unresolved++
			}
		}
		h.Runs = append(h.Runs, r)
		previous = s
	}
	if len(h.Runs) == 0 {
		return History{}, errors.New("no history snapshots found, save a coverage run with --record first")
	}
	return h, nil
}
