package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/webbotauth"
)

func newAgentCheck() *cobra.Command {
	root := &cobra.Command{Use: "agent-check", Short: "Create and verify pinned Web Bot Auth request signatures"}
	root.AddCommand(newAgentKeygen(), newAgentSign(), newAgentVerify(), newAgentResolve())
	return root
}

func newAgentResolve() *cobra.Command {
	var outputPath string
	cmd := &cobra.Command{Use: "resolve <agent-check.json>", Short: "Resolve the HTTPS Signature-Agent JWKS and verify the signed fixture", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		data, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		var check webbotauth.Check
		if err := json.Unmarshal(data, &check); err != nil {
			return err
		}
		result := webbotauth.ResolveAndVerify(cmd.Context(), check, time.Now().UTC())
		encoded, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(outputPath, append(encoded, '\n'), 0o640); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "resolution=%s\noutcome=%s\nnetwork_requests=%d\n", outputPath, result.Verification.Outcome, result.Directory.NetworkRequests)
		if result.Verification.Outcome != "verified" {
			return errors.New("agent identity was not verified")
		}
		return nil
	}}
	cmd.Flags().StringVarP(&outputPath, "output", "o", "agent-directory-resolution.json", "resolution and verification artifact")
	return cmd
}

func newAgentKeygen() *cobra.Command {
	var privatePath, jwksPath string
	cmd := &cobra.Command{Use: "keygen", Short: "Generate a local Ed25519 agent key and JWKS", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		keyID, err := webbotauth.GenerateFiles(privatePath, jwksPath)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "draft=%s\nprivate_key=%s\njwks=%s\nkey_id=%s\n", webbotauth.Draft, privatePath, jwksPath, keyID)
		return err
	}}
	cmd.Flags().StringVar(&privatePath, "private-key", "agent-private.pem", "PKCS#8 Ed25519 private key output")
	cmd.Flags().StringVar(&jwksPath, "jwks", "agent-jwks.json", "local JWKS output")
	return cmd
}

func newAgentSign() *cobra.Command {
	var privatePath, agentURL, targetURL, method, outputPath string
	var lifetime time.Duration
	cmd := &cobra.Command{Use: "sign", Short: "Create a pinned Web Bot Auth signed-request fixture", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		check, err := webbotauth.Sign(targetURL, agentURL, method, time.Now().UTC(), lifetime, privatePath)
		if err != nil {
			return err
		}
		data, err := json.MarshalIndent(check, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(outputPath, append(data, '\n'), 0o640); err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "draft=%s\nsigned_request=%s\nnetwork_requests=0\n", webbotauth.Draft, outputPath)
		return err
	}}
	cmd.Flags().StringVar(&privatePath, "private-key", "agent-private.pem", "PKCS#8 Ed25519 private key")
	cmd.Flags().StringVar(&agentURL, "agent-url", "", "HTTPS Signature-Agent JWKS URL")
	cmd.Flags().StringVar(&targetURL, "target-url", "", "HTTPS request URL to bind without sending traffic")
	cmd.Flags().StringVar(&method, "method", "GET", "HTTP method to bind")
	cmd.Flags().DurationVar(&lifetime, "lifetime", 5*time.Minute, "signature validity, at most 24h")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "agent-check.json", "signed request fixture output")
	_ = cmd.MarkFlagRequired("agent-url")
	_ = cmd.MarkFlagRequired("target-url")
	return cmd
}

func newAgentVerify() *cobra.Command {
	var jwksPath string
	cmd := &cobra.Command{Use: "verify <agent-check.json>", Short: "Verify a signed-request fixture against a local JWKS", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		data, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		var check webbotauth.Check
		if err := json.Unmarshal(data, &check); err != nil {
			return err
		}
		jwks, err := os.ReadFile(jwksPath)
		if err != nil {
			return err
		}
		result := webbotauth.Verify(check, jwks, time.Now().UTC())
		encoded, _ := json.Marshal(result)
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(encoded))
		if result.Outcome != "verified" {
			return errors.New("agent identity was not verified")
		}
		return nil
	}}
	cmd.Flags().StringVar(&jwksPath, "jwks", "agent-jwks.json", "local JWKS input; this command performs no network discovery")
	return cmd
}
