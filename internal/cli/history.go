package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/coverage"
	"github.com/webdecoy/botrange/internal/uiserver"
)

const defaultHistoryDir = ".botrange/history"

func newHistory() *cobra.Command {
	var asJSON, gate, ui bool
	cmd := &cobra.Command{
		Use:   "history [DIRECTORY]",
		Short: "Review deployment trends from saved local coverage snapshots",
		Example: `  botrange history
  botrange history --ui
  botrange history .botrange/history --json --fail-on-regression`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := defaultHistoryDir
			if len(args) == 1 {
				dir = args[0]
			}
			h, err := coverage.ReadHistory(dir)
			if err != nil {
				return err
			}
			if ui {
				return uiserver.RunCoverage(cmd.Context(), cmd.OutOrStdout(), h)
			}
			if asJSON {
				err = json.NewEncoder(cmd.OutOrStdout()).Encode(h)
			} else {
				err = writeHistory(cmd, h)
			}
			if err != nil {
				return err
			}
			if gate {
				last := h.Runs[len(h.Runs)-1]
				switch {
				case last.Changes == nil:
					return &ExitError{Code: 2, Err: errors.New("latest deployment lacks a comparable previous run")}
				case last.Changes.Regressions > 0:
					return &ExitError{Code: 2, Err: errors.New("latest deployment has a coverage regression")}
				case last.Total.Untested+last.Total.Inconclusive > 0:
					return &ExitError{Code: 2, Err: errors.New("latest coverage is incomplete")}
				}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print coverage-history.v1")
	cmd.Flags().BoolVar(&ui, "ui", false, "Open the read-only local workbench")
	cmd.Flags().BoolVar(&gate, "fail-on-regression", false, "Exit 2 for new failures, incomplete coverage or no comparable baseline on the latest deployment")
	cmd.MarkFlagsMutuallyExclusive("ui", "json")
	cmd.MarkFlagsMutuallyExclusive("ui", "fail-on-regression")
	return cmd
}

func writeHistory(cmd *cobra.Command, h coverage.History) error {
	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "UTC\tDEPLOYMENT\tSUITE\tSOURCE\tPASS\tFAIL\tINCONCLUSIVE\tUNTESTED\tUNRESOLVED\tREGRESSED\tRECOVERED\tLOST\tRESTORED\tCOMPARISON")
	for _, r := range h.Runs {
		delta := "-\t-\t-\t-"
		if c := r.Changes; c != nil {
			delta = fmt.Sprintf("%d\t%d\t%d\t%d", c.Regressions, c.Recoveries, c.Lost, c.Restored)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\t%s\t%s\n", r.Recorded.UTC().Format("2006-01-02 15:04:05"), r.Deployment, r.Suite, r.Source, r.Total.Pass, r.Total.Fail, r.Total.Inconclusive, r.Total.Untested, r.Unresolved, delta, strings.ReplaceAll(r.Comparison, "_", " "))
	}
	return w.Flush()
}
