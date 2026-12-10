package cli

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/leaderboard"
)

func newLeaderboard() *cobra.Command {
	root := &cobra.Command{Use: "leaderboard", Short: "Prepare or verify an aggregate-only leaderboard artifact without sending traffic"}
	root.AddCommand(newLeaderboardPrepare(), newLeaderboardVerify())
	return root
}

func newLeaderboardPrepare() *cobra.Command {
	var manifestPath, reportPath, jwsPath, publicKeyPath, outputPath string
	cmd := &cobra.Command{Use: "prepare", Short: "Bind aggregate scores to a signed manifest and evidence hashes", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		value, err := leaderboard.Prepare(manifestPath, reportPath, jwsPath, publicKeyPath, outputPath, time.Now())
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "schema=%s\nrun_id=%s\nevidence_hashes_verified=%d\npublication_ready=false\nhuman_gates=pending\noutput=%s\n", value.Schema, value.RunID, value.EvidenceHashesVerified, outputPath)
		return err
	}}
	addLeaderboardSourceFlags(cmd, &manifestPath, &reportPath, &jwsPath, &publicKeyPath)
	cmd.Flags().StringVar(&outputPath, "output", "", "new leaderboard-submission.v1 JSON path")
	_ = cmd.MarkFlagRequired("output")
	return cmd
}

func newLeaderboardVerify() *cobra.Command {
	var submissionPath, manifestPath, reportPath, jwsPath, publicKeyPath string
	cmd := &cobra.Command{Use: "verify", Short: "Technically verify a submission without granting publication approval", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		value, err := leaderboard.Verify(submissionPath, manifestPath, reportPath, jwsPath, publicKeyPath)
		if err != nil {
			return err
		}
		encoder := json.NewEncoder(cmd.OutOrStdout())
		encoder.SetIndent("", "  ")
		return encoder.Encode(value)
	}}
	cmd.Flags().StringVar(&submissionPath, "submission", "", "leaderboard-submission.v1 JSON")
	_ = cmd.MarkFlagRequired("submission")
	addLeaderboardSourceFlags(cmd, &manifestPath, &reportPath, &jwsPath, &publicKeyPath)
	return cmd
}

func addLeaderboardSourceFlags(cmd *cobra.Command, manifestPath, reportPath, jwsPath, publicKeyPath *string) {
	cmd.Flags().StringVar(manifestPath, "manifest", "", "source manifest.v1 JSON")
	cmd.Flags().StringVar(reportPath, "report", "", "source report.v1 JSON")
	cmd.Flags().StringVar(jwsPath, "jws", "", "compact manifest JWS")
	cmd.Flags().StringVar(publicKeyPath, "public-key", "", "Ed25519 public key PEM")
	for _, name := range []string{"manifest", "report", "jws", "public-key"} {
		_ = cmd.MarkFlagRequired(name)
	}
}
