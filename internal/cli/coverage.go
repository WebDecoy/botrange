package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/coverage"
	"github.com/webdecoy/botrange/internal/sitecheck"
	"github.com/webdecoy/botrange/internal/visitorfixture"
)

func newCoverage() *cobra.Command {
	var deployment, dir, reviewDir string
	var asJSON, strict, interruptions bool
	cmd := &cobra.Command{
		Use:   "coverage POLICY OBSERVATIONS",
		Short: "Compare automation policy with local, redacted observations",
		Long: `Evaluate two local JSON files without sending requests. Observations
come from your test suite or a synthetic fixture. The producer supplies
identity evidence. BotRange does not authenticate clients in this command.`,
		Example: `  botrange coverage examples/coverage/policy.json observations.json --strict
  botrange coverage examples/coverage/review/policy.json examples/coverage/review/observations.json --report review`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("report") {
				return exportReview(cmd.OutOrStdout(), args[0], args[1], reviewDir, asJSON, strict)
			}
			var report coverage.Report
			var err error
			if cmd.Flags().Changed("record") {
				report, err = coverage.Record(args[0], args[1], dir, deployment)
			} else if cmd.Flags().Changed("history-dir") {
				return errors.New("--history-dir requires --record")
			} else {
				report, err = coverage.EvaluateFiles(args[0], args[1])
			}
			if err != nil {
				return err
			}
			if interruptions {
				return writeInterruptions(cmd.OutOrStdout(), report.PermittedVisits(), asJSON)
			}
			return writeCoverage(cmd, report, asJSON, strict)
		},
	}
	cmd.Flags().StringVar(&reviewDir, "report", "", "Write a coverage review as HTML, JSON and text in a new directory")
	cmd.Flags().BoolVar(&interruptions, "interruptions", false, "Summarize service interruptions and detector flags for permitted automation")
	cmd.Flags().StringVar(&deployment, "record", "", "Save local coverage history under this deployment label")
	cmd.Flags().StringVar(&dir, "history-dir", defaultHistoryDir, "Local directory for --record snapshots")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print the selected report as JSON")
	cmd.Flags().BoolVar(&strict, "strict", false, "Exit 2 on failed, inconclusive or untested cases")
	cmd.MarkFlagsMutuallyExclusive("interruptions", "strict")
	cmd.MarkFlagsMutuallyExclusive("report", "interruptions", "record")
	cmd.MarkFlagsMutuallyExclusive("report", "history-dir")
	return cmd
}

func newVisitors() *cobra.Command {
	var opts visitorfixture.Options
	var asJSON, strict, observations, printPolicy bool
	cmd := &cobra.Command{
		Use:   "visitors",
		Short: "Run a synthetic monitor, link preview and declared QA browser on a local fixture",
		Long: `Start a temporary loopback site and compare three declared visitors with
a fixed policy. No target URL is accepted. Chrome or Chromium is needed
for the QA case. Missing cases remain untested.`,
		Example: `  botrange visitors
  botrange visitors --block-monitor --strict
  botrange visitors --json
  botrange visitors --print-policy > policy.json
  botrange visitors --observations > observations.json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if printPolicy {
				_, err := fmt.Fprint(cmd.OutOrStdout(), visitorfixture.Policy())
				return err
			}
			if !opts.NoBrowser {
				opts.Chrome = sitecheck.FindChrome()
			}
			report, data, err := visitorfixture.Run(cmd.Context(), opts)
			if err != nil {
				return err
			}
			if observations {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(data))
				return err
			}
			return writeCoverage(cmd, report, asJSON, strict)
		},
	}
	bindVisitorOptions(cmd, &opts)
	cmd.AddCommand(newVisitorReplay())
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print a coverage-report.v1 document")
	cmd.Flags().BoolVar(&printPolicy, "print-policy", false, "Print the embedded coverage-policy.v1 without starting the fixture")
	cmd.Flags().BoolVar(&observations, "observations", false, "Print redacted coverage-observations.v1 for offline evaluation")
	cmd.Flags().BoolVar(&strict, "strict", false, "Exit 2 on failed, inconclusive or untested cases")
	cmd.MarkFlagsMutuallyExclusive("print-policy", "observations", "json")
	cmd.MarkFlagsMutuallyExclusive("print-policy", "observations", "strict")
	cmd.MarkFlagsMutuallyExclusive("print-policy", "block-monitor")
	cmd.MarkFlagsMutuallyExclusive("print-policy", "no-browser")
	cmd.MarkFlagsMutuallyExclusive("print-policy", "order")
	return cmd
}

func bindVisitorOptions(cmd *cobra.Command, opts *visitorfixture.Options) {
	cmd.Flags().BoolVar(&opts.BlockMonitor, "block-monitor", false, "Have the fixture block the permitted monitor to demonstrate a regression")
	cmd.Flags().BoolVar(&opts.NoBrowser, "no-browser", false, "Leave the QA browser case untested")
	cmd.Flags().StringSliceVar(&opts.Order, "order", nil, "Order of the three local cases, e.g. qa,preview,uptime")
}

func writeCoverage(cmd *cobra.Command, report coverage.Report, asJSON, strict bool) error {
	var err error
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
}

func coverageText(report coverage.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Automation coverage for %s (%s evidence)\n", report.Suite, report.Source)
	for _, r := range report.Results {
		fmt.Fprintf(&b, "%-12s  %s (%s)  expected %s %s", r.Status, r.ID, r.Purpose, r.Identity, r.Expect)
		if r.Outcome != "" {
			fmt.Fprintf(&b, ", observed %s %s", r.ObservedIdentity, r.Outcome)
		}
		if r.HTTPStatus != 0 {
			fmt.Fprintf(&b, ", HTTP %d", r.HTTPStatus)
		}
		if r.DetectorAction != "" {
			fmt.Fprintf(&b, ", detector %s", r.DetectorAction)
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
