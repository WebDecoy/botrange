package cli

import (
	"errors"
	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/uiserver"
)

func newUI() *cobra.Command {
	var paths []string
	var readOnly bool
	cmd := &cobra.Command{Use: "ui", Short: "Review saved reports locally in the read-only Angular workbench", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if !readOnly {
			return errors.New("only read-only mode is supported")
		}
		return uiserver.Run(cmd.Context(), cmd.OutOrStdout(), paths)
	}}
	cmd.Flags().StringArrayVar(&paths, "report", nil, "local assessment.json or report.json to preload (repeatable)")
	cmd.Flags().BoolVar(&readOnly, "read-only", true, "only read and compare saved reports")
	return cmd
}
