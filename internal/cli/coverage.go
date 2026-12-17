package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/coverage"
)

func newCoverage() *cobra.Command {
	var asJSON, strict bool
	cmd := &cobra.Command{
		Use:   "coverage POLICY OBSERVATIONS",
		Short: "Compare automation policy with local, redacted observations",
		Long: `Evaluate two local JSON files without sending requests. Observations
come from your test suite or a synthetic fixture. The producer supplies
identity evidence. BotRange does not authenticate clients in this command.`,
		Example: `  botrange coverage examples/coverage/policy.json observations.json --strict`,
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			report, err := coverage.EvaluateFiles(args[0], args[1])
			if err != nil {
				return err
			}
			if asJSON {
				err = json.NewEncoder(cmd.OutOrStdout()).Encode(report)
			} else {
				_, err = fmt.Fprint(cmd.OutOrStdout(), coverageText(report))
			}
			if err != nil {
				return err
			}
			if strict && report.Total.Pass != len(report.Results) {
				return &ExitError{Code: 2, Err: errors.New("coverage requires every planned case to pass (--strict)")}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print a coverage-report.v1 document")
	cmd.Flags().BoolVar(&strict, "strict", false, "Exit 2 on failed, inconclusive or untested cases")
	return cmd
}

func coverageText(report coverage.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Automation coverage for %s (%s evidence)\n", report.Suite, report.Source)
	for _, r := range report.Results {
		fmt.Fprintf(&b, "%-12s  %s (%s)  expected %s %s", r.Status, r.ID, r.Purpose, r.Identity, r.Expect)
		if r.Outcome != "" {
			fmt.Fprintf(&b, ", observed %s %s", r.ObservedIdentity, r.Outcome)
		}
		if len(r.Reasons) > 0 {
			fmt.Fprintf(&b, "  [%s]", strings.Join(r.Reasons, ", "))
		}
		b.WriteByte('\n')
	}
	summary := func(label string, c coverage.Counts) {
		fmt.Fprintf(&b, "%-16s  %d pass, %d fail, %d inconclusive, %d untested\n", label, c.Pass, c.Fail, c.Inconclusive, c.Untested)
	}
	summary("Served controls", report.ServedControls)
	summary("Restrictions", report.Restrictions)
	summary("All cases", report.Total)
	return b.String()
}
