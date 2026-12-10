package cli

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/adapterconformance"
)

func newAdapter() *cobra.Command {
	root := &cobra.Command{Use: "adapter", Short: "Exercise versioned gRPC detector adapters"}
	root.AddCommand(newAdapterConformance())
	return root
}

func newAdapterConformance() *cobra.Command {
	var address string
	cmd := &cobra.Command{Use: "conformance", Short: "Run failure-semantics conformance against a loopback or Unix-socket adapter", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		result, err := adapterconformance.Run(cmd.Context(), address)
		if err != nil {
			return err
		}
		data, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(data))
		if !result.Passed {
			return errors.New("adapter failed conformance")
		}
		return nil
	}}
	cmd.Flags().StringVar(&address, "address", "", "loopback host:port or unix socket")
	_ = cmd.MarkFlagRequired("address")
	return cmd
}
