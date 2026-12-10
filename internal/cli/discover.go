package cli

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/config"
	"github.com/webdecoy/botrange/internal/discovery"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/ocirun"
	"github.com/webdecoy/botrange/internal/ownership"
)

func newDiscover() *cobra.Command {
	var configPath string
	var maxDepth, maxRoutes, maxChildren int
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:   "discover",
		Short: "Produce a bounded, non-scoring route map through the egress boundary",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(configPath)
			if err != nil {
				return err
			}
			if cfg.Posture != "observe" {
				return fmt.Errorf("discovery currently supports observe posture only, got %q", cfg.Posture)
			}
			now := time.Now().UTC()
			if cfg.Target.Mode == model.TargetExternal {
				if _, err := ownership.Verify(cmd.Context(), cfg.Target, cfg.Posture, now); err != nil {
					return fmt.Errorf("mandatory pre-discovery ownership recheck: %w", err)
				}
			}
			outputDir := filepath.Join(filepath.Dir(cfg.OutputDir), "discovery", now.Format("20060102T150405Z"))
			doc, err := ocirun.Discover(cmd.Context(), cfg, configPath, outputDir, discovery.Options{
				MaxDepth:    maxDepth,
				MaxRoutes:   maxRoutes,
				MaxChildren: maxChildren,
				Timeout:     timeout,
			})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "discovery=%s\nroutes=%d\nfailures=%d\nnon_scoring=%t\n", filepath.Join(outputDir, "discovery.json"), len(doc.Routes), len(doc.Failures), doc.NonScoring)
			return err
		},
	}
	cmd.Flags().StringVarP(&configPath, "config", "c", ".botrange/config.yaml", "run config")
	cmd.Flags().IntVar(&maxDepth, "max-depth", 2, "maximum same-origin link depth, 0..4")
	cmd.Flags().IntVar(&maxRoutes, "max-routes", 30, "maximum observed routes, 1..100")
	cmd.Flags().IntVar(&maxChildren, "max-children", 10, "maximum child links per state, 1..50")
	cmd.Flags().DurationVar(&timeout, "timeout", 45*time.Second, "total crawl timeout, at most 2m")
	return cmd
}
