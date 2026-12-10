package cli

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/authflow"
	"github.com/webdecoy/botrange/internal/config"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/ocirun"
	"github.com/webdecoy/botrange/internal/ownership"
	"github.com/webdecoy/botrange/internal/secretprovider"
)

func newAuth() *cobra.Command {
	root := &cobra.Command{Use: "auth", Short: "Validate and replay sanitized Chrome DevTools Recorder flows"}
	root.AddCommand(newAuthValidate(), newAuthReplay(), newAuthSecretsCheck())
	return root
}

func newAuthSecretsCheck() *cobra.Command {
	var configPath string
	cmd := &cobra.Command{Use: "secrets-check", Short: "Resolve configured authentication secrets without traffic or value output", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		cfg, err := config.Load(configPath)
		if err != nil {
			return err
		}
		if cfg.AuthenticatedFlow == nil {
			return fmt.Errorf("authenticated_flow is not configured")
		}
		values, err := secretprovider.Resolve(cmd.Context(), cfg.AuthenticatedFlow.SecretNames, cfg.AuthenticatedFlow.SecretSources)
		if err != nil {
			return err
		}
		secretprovider.Zero(values)
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "secrets=available\ncount=%d\nproviders=%s\nvalues_printed=false\ntraffic_sent=false\n", len(cfg.AuthenticatedFlow.SecretNames), secretprovider.RedactedDescription(cfg.AuthenticatedFlow.SecretNames, cfg.AuthenticatedFlow.SecretSources))
		return err
	}}
	cmd.Flags().StringVarP(&configPath, "config", "c", ".botrange/config.yaml", "run config")
	return cmd
}

func newAuthValidate() *cobra.Command {
	var origin string
	cmd := &cobra.Command{Use: "validate <recording.json>", Short: "Reject literal credentials and unsafe recorder steps", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		_, validation, err := authflow.Read(args[0], origin)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "recording=valid\nsteps=%d\nsecret_references=%d\ninteractive_mfa=%t\n", validation.StepCount, len(validation.SecretNames), validation.NeedsMFA)
		return err
	}}
	cmd.Flags().StringVar(&origin, "origin", "", "exact configured public origin")
	_ = cmd.MarkFlagRequired("origin")
	return cmd
}

func newAuthReplay() *cobra.Command {
	var configPath, successSelector, confirmation string
	var timeout int
	var ci, interactiveMFA bool
	cmd := &cobra.Command{Use: "replay <recording.json>", Short: "Establish and verify a session inside one isolated worker", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := config.Load(configPath)
		if err != nil {
			return err
		}
		_, validation, err := authflow.Read(args[0], cfg.Target.BaseURL)
		if err != nil {
			return err
		}
		if validation.NeedsMFA {
			if ci {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "state=skipped reason=interactive MFA requires a user completion channel and cannot run in CI")
				return err
			}
			if !interactiveMFA {
				return fmt.Errorf("recording requires MFA; pass --interactive-mfa to authorize a one-time terminal prompt; no traffic was sent")
			}
		}
		if err := requirePostureConfirmation(cmd.InOrStdin(), cmd.ErrOrStderr(), cfg.Posture, confirmation, "authentication replay"); err != nil {
			return err
		}
		now := time.Now().UTC()
		if cfg.Target.Mode == model.TargetExternal {
			if _, err := ownership.Verify(cmd.Context(), cfg.Target, cfg.Posture, now); err != nil {
				return fmt.Errorf("mandatory pre-auth ownership recheck: %w", err)
			}
		}
		outputDir := filepath.Join(filepath.Dir(cfg.OutputDir), "auth", now.Format("20060102T150405Z"))
		options := ocirun.RunOptions{}
		if validation.NeedsMFA {
			options.MFAProvider = interactiveMFAProvider(cmd.InOrStdin(), cmd.ErrOrStderr())
		}
		result, err := ocirun.ReplayAuth(cmd.Context(), cfg, configPath, args[0], outputDir, successSelector, timeout, options)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "state=authenticated\nresult=%s\nsteps=%d\nfinal_path=%s\ncookies_persisted=%t\ninteractive_mfa=%t\nmfa_completed=%t\n", filepath.Join(outputDir, "auth-result.json"), result.StepsExecuted, result.FinalPath, result.CookiesPersisted, result.InteractiveMFA, result.MFACompleted)
		return err
	}}
	cmd.Flags().StringVarP(&configPath, "config", "c", ".botrange/config.yaml", "run config")
	cmd.Flags().StringVar(&successSelector, "success-selector", "", "CSS selector proving authentication succeeded")
	cmd.Flags().IntVar(&timeout, "timeout-seconds", 60, "bounded total replay timeout, 1..300")
	cmd.Flags().BoolVar(&ci, "ci", false, "skip interactive MFA flows with an explicit reason")
	cmd.Flags().BoolVar(&interactiveMFA, "interactive-mfa", false, "authorize one-time MFA input through the terminal without persistence")
	cmd.Flags().StringVar(&confirmation, "confirm-escalate", "", "confirm standard or aggressive posture")
	_ = cmd.MarkFlagRequired("success-selector")
	return cmd
}
