package cli

import (
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"
	manifestio "github.com/webdecoy/botrange/internal/manifest"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/signing"
)

func newManifest() *cobra.Command {
	root := &cobra.Command{Use: "manifest", Short: "Create and verify signed run manifests"}
	root.AddCommand(newManifestKeygen(), newManifestSign(), newManifestVerify())
	return root
}

func newManifestKeygen() *cobra.Command {
	var privatePath, publicPath string
	cmd := &cobra.Command{Use: "keygen", Short: "Generate a local Ed25519 manifest signing key pair", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		keyID, err := signing.GenerateFiles(privatePath, publicPath)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "private_key=%s\npublic_key=%s\nkey_id=%s\n", privatePath, publicPath, keyID)
		return err
	}}
	cmd.Flags().StringVar(&privatePath, "private-key", "manifest-signing-private.pem", "PKCS#8 Ed25519 private key output")
	cmd.Flags().StringVar(&publicPath, "public-key", "manifest-signing-public.pem", "PKIX Ed25519 public key output")
	return cmd
}

func newManifestSign() *cobra.Command {
	var privatePath, outputPath string
	cmd := &cobra.Command{Use: "sign <manifest.json>", Short: "Sign the exact manifest bytes as compact Ed25519 JWS", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if _, err := manifestio.Read(args[0]); err != nil {
			return fmt.Errorf("refuse to sign invalid manifest: %w", err)
		}
		if outputPath == "" {
			outputPath = filepath.Join(filepath.Dir(args[0]), "manifest.jws")
		}
		keyID, err := signing.SignFile(args[0], privatePath, outputPath)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "signed_manifest=%s\nkey_id=%s\n", outputPath, keyID)
		return err
	}}
	cmd.Flags().StringVar(&privatePath, "private-key", "manifest-signing-private.pem", "PKCS#8 Ed25519 private key")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "compact JWS output (default: manifest.jws beside manifest)")
	return cmd
}

func newManifestVerify() *cobra.Command {
	var publicPath, jwsPath string
	cmd := &cobra.Command{Use: "verify <manifest.json>", Short: "Verify Ed25519 JWS and its exact manifest payload", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if _, err := manifestio.Read(args[0]); err != nil {
			return fmt.Errorf("invalid manifest: %w", err)
		}
		if jwsPath == "" {
			jwsPath = filepath.Join(filepath.Dir(args[0]), "manifest.jws")
		}
		keyID, err := signing.VerifyFile(args[0], jwsPath, publicPath)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "signature=valid\nmanifest=%s\nkey_id=%s\n", args[0], keyID)
		return err
	}}
	cmd.Flags().StringVar(&publicPath, "public-key", "manifest-signing-public.pem", "PKIX Ed25519 public key")
	cmd.Flags().StringVar(&jwsPath, "jws", "", "compact JWS input (default: manifest.jws beside manifest)")
	return cmd
}

func signManifestIfConfigured(cfg model.Config, manifestPath string) (string, error) {
	if cfg.Signing.PrivateKeyFile == "" {
		return "", nil
	}
	path := filepath.Join(filepath.Dir(manifestPath), "manifest.jws")
	_, err := signing.SignFile(manifestPath, cfg.Signing.PrivateKeyFile, path)
	return path, err
}
