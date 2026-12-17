package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/coverage"
	"github.com/webdecoy/botrange/internal/sitecheck"
	"github.com/webdecoy/botrange/internal/visitorfixture"
)

func newVisitorReplay() *cobra.Command {
	var opts visitorfixture.Options
	var asJSON, strict bool
	cmd := &cobra.Command{
		Use:   "replay OBSERVATIONS",
		Short: "Repeat recorded visits on a fresh local fixture and compare responses",
		Example: `  botrange visitors --observations > visits.json
  botrange visitors replay visits.json
  botrange visitors replay visits.json --block-monitor --strict`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !opts.NoBrowser {
				opts.Chrome = sitecheck.FindChrome()
			}
			report, err := visitorfixture.Replay(cmd.Context(), args[0], opts)
			if err != nil {
				return err
			}
			if asJSON {
				err = json.NewEncoder(cmd.OutOrStdout()).Encode(report)
			} else {
				err = printReplay(cmd, report)
			}
			if err != nil {
				return err
			}
			if strict {
				for _, r := range report.Results {
					if r.Sequence != "same" || r.Response != "same" || r.Fresh.Status != "pass" || r.Recorded.Status != "pass" {
						return &ExitError{Code: 2, Err: errors.New("strict replay requires three passing visits in the same order with matching responses")}
					}
				}
			}
			return nil
		},
	}
	bindVisitorOptions(cmd, &opts)
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print a visitor-replay.v1 document")
	cmd.Flags().BoolVar(&strict, "strict", false, "Exit 2 on changes, missing evidence or policy failures")
	return cmd
}

func printReplay(cmd *cobra.Command, report visitorfixture.ReplayReport) error {
	cell := func(pos int, r coverage.Result) string {
		var b strings.Builder
		if pos > 0 {
			fmt.Fprintf(&b, "#%d ", pos)
		}
		if r.HTTPStatus != 0 {
			fmt.Fprintf(&b, "HTTP %d ", r.HTTPStatus)
		}
		if r.DetectorAction != "" {
			fmt.Fprintf(&b, "%s ", r.DetectorAction)
		}
		b.WriteString(r.Status)
		if len(r.Reasons) > 0 {
			fmt.Fprintf(&b, " [%s]", strings.Join(r.Reasons, ", "))
		}
		return b.String()
	}
	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "Synthetic visitors on a fresh local fixture")
	fmt.Fprintln(w, "VISITOR\tRECORDED\tFRESH\tSEQUENCE\tRESPONSE")
	for _, r := range report.Results {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", r.ID, cell(r.RecordedPosition, r.Recorded), cell(r.FreshPosition, r.Fresh), r.Sequence, r.Response)
	}
	return w.Flush()
}
