package cli

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/coverage"
)

//go:embed review.html
var reviewHTML string

func reviewStamp(r coverage.Review) string {
	return r.Generated.Format(time.RFC3339Nano)
}

func observed(r coverage.Result) string {
	if r.Outcome == "" {
		return "none"
	}
	s := r.ObservedIdentity + " / " + r.Outcome
	if r.HTTPStatus != 0 {
		s += fmt.Sprintf(" · HTTP %d", r.HTTPStatus)
	}
	if r.DetectorAction != "" {
		s += " · detector " + r.DetectorAction
	}
	return s
}

func verdict(r coverage.ReviewedCase) string {
	if r.Evidence == "skipped" {
		return "skipped"
	}
	return r.Result.Status
}

func reviewText(r coverage.Review) []byte {
	var b bytes.Buffer
	c := r.Counts
	fmt.Fprintf(&b, "BotRange %s · %s · %s · %s evidence\n", r.Version, r.Schema, r.Permitted.Suite, r.Permitted.Source)
	fmt.Fprintf(&b, "Generated %s · %s\n", reviewStamp(r), r.Method)
	fmt.Fprintf(&b, "Build %s\n", r.Revision)
	fmt.Fprintf(&b, "Conclusive policy verdicts · %d of %d · %d passed · %d failed · %d inconclusive · %d skipped · %d untested\n\n", c.Measured, c.Planned, c.Passed, c.Failed, c.Inconclusive, c.Skipped, c.Untested)
	for _, row := range r.Cases {
		v := row.Result
		fmt.Fprintf(&b, "%s  %s (%s)\n  Expected %s / %s · Observed %s\n  %s\n", strings.ToUpper(verdict(row)), v.ID, v.Purpose, v.Identity, v.Expect, observed(v), row.Explanation)
	}
	fmt.Fprintln(&b)
	_ = interruptionTable(&b, r.Permitted)
	fmt.Fprintf(&b, "\n%s\n%s\n%s\nPolicy SHA-256        %s\nObservations SHA-256  %s\n", r.Rates, r.Scope, r.Limits, r.PolicyHash, r.EvidenceHash)
	return b.Bytes()
}

func exportReview(out io.Writer, policy, evidence, dir string, asJSON, strict bool) error {
	r, err := coverage.ReviewFiles(policy, evidence, Version)
	if err != nil {
		return err
	}
	text := reviewText(r)
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	t, err := template.New("review").Funcs(template.FuncMap{
		"stamp": reviewStamp, "observed": observed, "verdict": verdict,
		"metric": baselineMetric,
	}).Parse(reviewHTML)
	if err != nil {
		return err
	}
	var page bytes.Buffer
	if err := t.Execute(&page, r); err != nil {
		return err
	}
	files := map[string][]byte{"report.txt": text, "report.json": data, "report.html": page.Bytes()}
	if err := publishReview(dir, func(stage string) error {
		return writeReviewFiles(stage, files)
	}); err != nil {
		return err
	}
	if asJSON {
		text = data
	}
	if _, err := out.Write(text); err != nil {
		return err
	}
	if strict && r.Counts.Passed != r.Counts.Planned {
		return &ExitError{Code: 2, Err: errors.New("coverage requires every planned case to pass (--strict)")}
	}
	return nil
}

// Keep incomplete reports out of the requested directory. A sibling stage
// puts the final directory rename on the same filesystem as the destination.
func publishReview(dir string, write func(string) error) (err error) {
	dir = filepath.Clean(dir)
	if _, statErr := os.Lstat(dir); statErr == nil {
		return fmt.Errorf("--report requires a new directory: %s: %w", dir, os.ErrExist)
	} else if !os.IsNotExist(statErr) {
		return statErr
	}
	stage, err := os.MkdirTemp(filepath.Dir(dir), ".botrange-review-*")
	if err != nil {
		return fmt.Errorf("stage coverage review: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(stage))
		}
	}()
	if err = write(stage); err != nil {
		return err
	}
	return os.Rename(stage, dir)
}

func writeReviewFiles(dir string, files map[string][]byte) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	for name, content := range files {
		f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, err = f.Write(content)
		if err := errors.Join(err, f.Close()); err != nil {
			return err
		}
	}
	return nil
}
