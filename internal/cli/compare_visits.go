package cli

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/investigation"
)

// The saved-report reader is independent of the live investigation setup.
// It never follows evidence paths, invokes a provider or opens a connection.
func newCompareVisits() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "compare EVALUATION [SECOND_EVALUATION]",
		Short: "Compare recorded script and model visits or summarize changes across two runs",
		Example: `  botrange investigate compare evaluation.json --json
  botrange investigate compare before/evaluation.json after/evaluation.json`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			e, err := readVisitEvaluation(args[0])
			if err != nil {
				return err
			}
			var report interface{ Text() string }
			if len(args) == 2 {
				after, readErr := readVisitEvaluation(args[1])
				if readErr != nil {
					return readErr
				}
				report, err = investigation.CompareVisitRuns(e, after)
			} else {
				report, err = investigation.CompareVisits(e)
			}
			if err != nil {
				return err
			}
			if asJSON {
				encoder := json.NewEncoder(cmd.OutOrStdout())
				encoder.SetIndent("", "  ")
				return encoder.Encode(report)
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), report.Text())
			return err
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print visit-comparison.v1 for one run or visit-audit.v1 for two")
	return cmd
}

func readVisitEvaluation(path string) (investigation.Evaluation, error) {
	const limit = 16 << 20
	var e investigation.Evaluation
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return e, errors.New("expected a local evaluation file up to 16 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return e, errors.New("cannot open evaluation file")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit || !jsontext.Value(data).IsValid() {
		return e, errors.New("expected one bounded JSON evaluation with unique keys")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&e) != nil || investigation.ValidateEvaluation(e) != nil {
		return investigation.Evaluation{}, errors.New("expected a complete, matched investigation-evaluation.v1 document")
	}
	return e, nil
}

func writeVisitReports(cmd *cobra.Command, root string, e investigation.Evaluation) error {
	report, err := investigation.CompareVisits(e)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(root, 0750); err != nil {
		return err
	}
	jsonPath, textPath := filepath.Join(root, "visits.json"), filepath.Join(root, "visits.txt")
	if err := writeExclusive(jsonPath, append(data, '\n'), 0640); err != nil {
		return err
	}
	if err := writeExclusive(textPath, []byte(report.Text()), 0640); err != nil {
		return err
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "visits_json=%s\nvisits_text=%s\n", jsonPath, textPath)
	return err
}
