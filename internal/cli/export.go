package cli

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/exporter"
)

func newExport() *cobra.Command {
	root := &cobra.Command{Use: "export", Short: "Export report findings without sending traffic"}
	root.AddCommand(newExportSARIF(), newExportZAP())
	return root
}

func newExportSARIF() *cobra.Command {
	var reportPath, outputPath string
	cmd := &cobra.Command{Use: "sarif", Short: "Export findings as SARIF 2.1.0", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		report, err := exporter.ReadReport(reportPath)
		if err != nil {
			return err
		}
		if err := exporter.Write(outputPath, exporter.BuildSARIF(report, Version)); err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "format=sarif-2.1.0\nfindings=%d\noutput=%s\n", len(report.Findings), outputPath)
		return err
	}}
	cmd.Flags().StringVar(&reportPath, "report", "", "source report.v1 JSON")
	cmd.Flags().StringVar(&outputPath, "output", "", "SARIF output path")
	_ = cmd.MarkFlagRequired("report")
	_ = cmd.MarkFlagRequired("output")
	return cmd
}

func newExportZAP() *cobra.Command {
	var reportPath, outputPath string
	cmd := &cobra.Command{Use: "zap", Short: "Export findings as OWASP ZAP alerts JSON", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		report, err := exporter.ReadReport(reportPath)
		if err != nil {
			return err
		}
		if err := exporter.Write(outputPath, exporter.BuildZAP(report)); err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "format=owasp-zap-alerts\nfindings=%d\noutput=%s\n", len(report.Findings), outputPath)
		return err
	}}
	cmd.Flags().StringVar(&reportPath, "report", "", "source report.v1 JSON")
	cmd.Flags().StringVar(&outputPath, "output", "", "ZAP alerts output path")
	_ = cmd.MarkFlagRequired("report")
	_ = cmd.MarkFlagRequired("output")
	return cmd
}
