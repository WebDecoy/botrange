package cli

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/evidencebundle"
)

func newBundle() *cobra.Command {
	root := &cobra.Command{Use: "bundle", Short: "Create and verify portable saved-evidence bundles"}
	root.AddCommand(newBundleCreate(), newBundleVerify())
	return root
}

func newBundleCreate() *cobra.Command {
	var source, output, signingKey string
	cmd := &cobra.Command{Use: "create", Short: "Create a deterministic unsigned bundle from an assessment directory", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		var inventory evidencebundle.Inventory
		var err error
		if signingKey == "" {
			inventory, err = evidencebundle.Create(source, output)
		} else {
			inventory, err = evidencebundle.CreateSigned(source, output, signingKey)
		}
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "bundle=%s\nfiles=%d\nintegrity=verified\nauthentication=%s\nidentity=%s\n", output, len(inventory.Files), inventory.Authentication.State, inventory.Authentication.Identity)
		return err
	}}
	cmd.Flags().StringVar(&source, "source", "assessment", "assessment directory containing only the generated report and evidence")
	cmd.Flags().StringVar(&output, "output", "assessment.brbundle", "new bundle path")
	cmd.Flags().StringVar(&signingKey, "signing-key", "", "optional local Ed25519 private key for explicit inventory authentication")
	return cmd
}

func newBundleVerify() *cobra.Command {
	var bundle, trustedKey string
	cmd := &cobra.Command{Use: "verify", Short: "Verify bundle inventory integrity and authentication separately", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		result, err := evidencebundle.ReadTrusted(bundle, trustedKey)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "bundle=%s\nfiles=%d\ninventory_sha256=%s\nintegrity=verified\nauthentication=%s\nidentity=%s\n", bundle, len(result.Inventory.Files), result.InventorySHA256, result.Status, result.Inventory.Authentication.Identity)
		return err
	}}
	cmd.Flags().StringVar(&bundle, "bundle", "assessment.brbundle", "bundle to verify")
	cmd.Flags().StringVar(&trustedKey, "trusted-public-key", "", "independently obtained Ed25519 public key for signer authentication")
	return cmd
}
