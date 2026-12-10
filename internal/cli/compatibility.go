package cli

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/compatibility"
)

func newCompatibility() *cobra.Command {
	root := &cobra.Command{Use: "compatibility", Short: "Inspect the active schema, protocol, and scoring compatibility boundary"}
	root.AddCommand(newCompatibilityShow(), newCompatibilityCheck())
	return root
}

func newCompatibilityShow() *cobra.Command {
	var outputPath string
	cmd := &cobra.Command{Use: "show", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		encoded, err := json.MarshalIndent(compatibility.Current(), "", "  ")
		if err != nil {
			return err
		}
		encoded = append(encoded, '\n')
		if outputPath != "" {
			return os.WriteFile(outputPath, encoded, 0o640)
		}
		_, err = cmd.OutOrStdout().Write(encoded)
		return err
	}}
	cmd.Flags().StringVar(&outputPath, "output", "", "optional compatibility.v1 output file")
	return cmd
}

func newCompatibilityCheck() *cobra.Command {
	var contract, version, mode string
	cmd := &cobra.Command{Use: "check", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if err := compatibility.Check(contract, version, mode); err != nil {
			return err
		}
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "compatibility=supported contract=%s version=%s mode=%s\n", contract, version, mode)
		return err
	}}
	cmd.Flags().StringVar(&contract, "contract", "", "contract name")
	cmd.Flags().StringVar(&version, "version", "", "schema, protocol, or scoring version")
	cmd.Flags().StringVar(&mode, "mode", "read", "read or write")
	_ = cmd.MarkFlagRequired("contract")
	_ = cmd.MarkFlagRequired("version")
	return cmd
}
