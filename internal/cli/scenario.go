package cli

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/scenario"
)

func newScenario() *cobra.Command {
	root := &cobra.Command{Use: "scenario", Short: "Validate contributor scenario sources without sending traffic"}
	root.AddCommand(newScenarioValidate())
	return root
}

func newScenarioValidate() *cobra.Command {
	return &cobra.Command{
		Use:   "validate <scenario.yaml>",
		Short: "Apply the published schema and semantic safety checks",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			value, digest, err := scenario.LoadFile(args[0])
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "scenario_validation=passed schema=%s id=%s version=%d sha256=%s\n", value.Schema, value.ID, value.Version, digest)
			return err
		},
	}
}
