package cli

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/releasediff"
	"github.com/webdecoy/botrange/internal/report"
)

func newDiff() *cobra.Command {
	var baselineManifest, baselineReport, currentManifest, currentReport, baselineSHA, outputJSON, outputHTML string
	cmd := &cobra.Command{Use: "diff", Short: "Create a pinned release-over-release finding diff without traffic", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		value, err := releasediff.Compare(baselineManifest, baselineReport, currentManifest, currentReport, baselineSHA)
		if err != nil {
			return err
		}
		if err := report.WriteJSON(outputJSON, value); err != nil {
			return err
		}
		if err := report.WriteHTML(outputHTML, value); err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "comparable=%t\nnew=%d\nfixed=%d\nunchanged=%d\nunavailable=%d\nreport_json=%s\nreport_html=%s\n", value.Diff.Comparable, value.Diff.New, value.Diff.Fixed, value.Diff.Unchanged, value.Diff.Unavailable, outputJSON, outputHTML)
		return err
	}}
	cmd.Flags().StringVar(&baselineManifest, "baseline-manifest", "", "explicit baseline manifest")
	cmd.Flags().StringVar(&baselineReport, "baseline-report", "", "baseline report")
	cmd.Flags().StringVar(&currentManifest, "current-manifest", "", "current manifest")
	cmd.Flags().StringVar(&currentReport, "current-report", "", "current report")
	cmd.Flags().StringVar(&baselineSHA, "baseline-sha256", "", "required exact SHA-256 pin for the baseline manifest")
	cmd.Flags().StringVar(&outputJSON, "output-json", "", "derived report.v1 JSON with diff block")
	cmd.Flags().StringVar(&outputHTML, "output-html", "", "derived offline HTML report with diff view")
	for _, name := range []string{"baseline-manifest", "baseline-report", "current-manifest", "current-report", "baseline-sha256", "output-json", "output-html"} {
		_ = cmd.MarkFlagRequired(name)
	}
	return cmd
}
