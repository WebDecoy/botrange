package cli

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/regression"
)

func newCI() *cobra.Command {
	root := &cobra.Command{Use: "ci", Short: "Evaluate pinned comparable regression gates without traffic"}
	root.AddCommand(newCICompare())
	return root
}

func newCICompare() *cobra.Command {
	var baselineManifest, baselineReport, currentManifest, currentReport, baselineSHA string
	var classificationDrop, mitigationDrop, falsePositiveRise float64
	var comparisonAxis, baselineChangeValue, currentChangeValue, newFindingSeverity string
	cmd := &cobra.Command{Use: "compare", Short: "Fail only for configured practical and statistically supported regressions", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		declaration := model.ComparisonDeclaration{Axis: comparisonAxis, BaselineValue: baselineChangeValue, CurrentValue: currentChangeValue}
		gate, err := regression.Compare(baselineManifest, baselineReport, currentManifest, currentReport, baselineSHA, regression.Thresholds{ClassificationDrop: classificationDrop, MitigationDrop: mitigationDrop, FalsePositiveRise: falsePositiveRise, NewFindingSeverity: newFindingSeverity}, declaration)
		if err != nil {
			return err
		}
		data, err := json.MarshalIndent(gate, "", "  ")
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(data))
		if !gate.Comparable {
			return errors.New("regression comparison is inconclusive because run dimensions are incompatible")
		}
		if gate.Failed {
			return errors.New("configured regression gate failed")
		}
		return nil
	}}
	cmd.Flags().StringVar(&baselineManifest, "baseline-manifest", "", "explicit baseline manifest path")
	cmd.Flags().StringVar(&baselineReport, "baseline-report", "", "baseline report path")
	cmd.Flags().StringVar(&currentManifest, "current-manifest", "", "current manifest path")
	cmd.Flags().StringVar(&currentReport, "current-report", "", "current report path")
	cmd.Flags().StringVar(&baselineSHA, "baseline-sha256", "", "required exact SHA-256 pin for the baseline manifest")
	cmd.Flags().Float64Var(&classificationDrop, "classification-drop", 0.1, "minimum practical classification-rate drop")
	cmd.Flags().Float64Var(&mitigationDrop, "mitigation-drop", 0.1, "minimum practical mitigation-rate drop")
	cmd.Flags().Float64Var(&falsePositiveRise, "false-positive-rise", 0.05, "minimum practical legitimate-fixture false-positive rise")
	cmd.Flags().StringVar(&newFindingSeverity, "new-finding-severity", "none", "fail on new findings at or above none, low, medium, or high")
	cmd.Flags().StringVar(&comparisonAxis, "change-axis", "none", "controlled change axis: none, target-build, or detector-policy")
	cmd.Flags().StringVar(&baselineChangeValue, "baseline-change-value", "", "exact baseline value for the declared controlled change")
	cmd.Flags().StringVar(&currentChangeValue, "current-change-value", "", "exact current value for the declared controlled change")
	for _, name := range []string{"baseline-manifest", "baseline-report", "current-manifest", "current-report", "baseline-sha256"} {
		_ = cmd.MarkFlagRequired(name)
	}
	return cmd
}
