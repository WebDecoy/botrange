package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/webdecoy/botrange/internal/coverage"
	"github.com/webdecoy/botrange/internal/scoring"
)

func writeInterruptions(out io.Writer, report coverage.Interruptions, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(out).Encode(report)
	}
	if err := interruptionTable(out, report); err != nil || len(report.Groups) == 0 {
		return err
	}
	_, err := fmt.Fprintf(out, "Rates require %d observations per group and include 95%% Wilson intervals.\nFlags use detector actions. These results describe automated visits only.\n", scoring.MinimumSamples)
	return err
}

func interruptionTable(out io.Writer, report coverage.Interruptions) error {
	if len(report.Groups) == 0 {
		_, err := fmt.Fprintln(out, "No policy cases expect service for permitted automation.")
		return err
	}
	w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
	fmt.Fprintf(w, "Permitted automation for %s (%s evidence)\n", report.Suite, report.Source)
	fmt.Fprintln(w, "PURPOSE\tIDENTITY\tPLANNED\tOBSERVED SERVICE OUTCOMES\tUNAVAILABLE\tSERVED\tCHALLENGED\tBLOCKED\tFLAGGED + SERVED")
	for _, g := range report.Groups {
		fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\n", g.Purpose, g.Identity, g.Planned, g.Measured, g.Unavailable, g.Served, g.Challenged, g.Blocked, g.FlaggedAndServed)
	}
	fmt.Fprintln(w, "\nPURPOSE\tIDENTITY\tINTERRUPTED / OBSERVED OUTCOMES\tFLAGGED / KNOWN ACTIONS")
	for _, g := range report.Groups {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", g.Purpose, g.Identity, baselineMetric(g.InterruptionRate), baselineMetric(g.FlagRate))
	}
	return w.Flush()
}

func baselineMetric(m scoring.Metric) string {
	if m.Value == nil {
		return fmt.Sprintf("%d/%d unavailable (need %d)", m.Numerator, m.Denominator, m.MinimumSamples)
	}
	return fmt.Sprintf("%d/%d %.1f%% [%.1f–%.1f%%]", m.Numerator, m.Denominator, 100**m.Value, 100*m.Interval.Lower, 100*m.Interval.Upper)
}
