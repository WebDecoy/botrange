package cli

import (
	"encoding/json"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/runstore"
)

func newRuns() *cobra.Command {
	root := &cobra.Command{Use: "runs", Short: "Inspect the local SQLite run index without sending traffic"}
	root.AddCommand(newRunsList())
	return root
}

func newRunsList() *cobra.Command {
	var outputDir string
	var limit int
	cmd := &cobra.Command{Use: "list", Short: "List completed runs from the local index", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		index, err := runstore.List(outputDir, limit)
		if err != nil {
			return err
		}
		encoder := json.NewEncoder(cmd.OutOrStdout())
		encoder.SetIndent("", "  ")
		return encoder.Encode(index)
	}}
	cmd.Flags().StringVar(&outputDir, "output-dir", ".botrange/runs", "local run output directory")
	cmd.Flags().IntVar(&limit, "limit", 50, "maximum runs, from 1 through 1000")
	return cmd
}
