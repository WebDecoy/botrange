package cli

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/config"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/ocirun"
)

func newConformance() *cobra.Command {
	root := &cobra.Command{Use: "conformance", Short: "Run local safety and contract conformance checks"}
	root.AddCommand(newConformanceContainment(), newConformanceCleanup())
	return root
}

func newConformanceCleanup() *cobra.Command {
	var configPath string
	cmd := &cobra.Command{
		Use:   "cleanup",
		Short: "Inject a scoped OCI cleanup failure and verify later cleanup continues",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(configPath)
			if err != nil {
				return err
			}
			if cfg.Target.Mode != model.TargetLocal {
				return errors.New("cleanup conformance is restricted to the purpose-built local reference configuration")
			}
			result, err := ocirun.ValidateCleanupContinuation(cmd.Context(), cfg.Isolation.OCICommand, cfg.Isolation.Image)
			if err != nil {
				return err
			}
			encoded, err := json.MarshalIndent(result, "", "  ")
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(append(encoded, '\n'))
			return err
		},
	}
	cmd.Flags().StringVarP(&configPath, "config", "c", ".botrange/config.yaml", "local run config")
	return cmd
}

func newConformanceContainment() *cobra.Command {
	var configPath string
	var probeTimeout time.Duration
	cmd := &cobra.Command{
		Use:   "containment",
		Short: "Verify direct TCP and UDP fixture paths are denied from an internal worker network",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(configPath)
			if err != nil {
				return err
			}
			if cfg.Target.Mode != model.TargetLocal {
				return errors.New("containment conformance is restricted to the purpose-built local reference target")
			}
			runtime, err := ocirun.ReadRuntime(ocirun.RuntimePath(filepath.Dir(configPath)))
			if err != nil {
				return err
			}
			result, err := ocirun.ValidateLocalContainment(cmd.Context(), runtime, probeTimeout)
			if err != nil {
				return err
			}
			encoded, err := json.MarshalIndent(result, "", "  ")
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(append(encoded, '\n'))
			return err
		},
	}
	cmd.Flags().StringVarP(&configPath, "config", "c", ".botrange/config.yaml", "local run config")
	cmd.Flags().DurationVar(&probeTimeout, "probe-timeout", 2*time.Second, "per-probe timeout")
	return cmd
}
