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
	var entryPoint string
	var include, exclude, clickSelectors []string
	var routeMapPaths, openAPIPaths []string
	var suppliedOnly bool
	var confirmation string
	var graphQLWrites, graphQLInspect bool
	cmd := &cobra.Command{
		Use:   "discover",
		Short: "Produce a bounded, non-scoring route map through the egress boundary",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(configPath)
			if err != nil {
				return err
			}
			if len(clickSelectors) > 0 && cfg.Posture == "observe" {
				return fmt.Errorf("click selectors require standard or aggressive posture")
			}
			if len(clickSelectors) > 0 && confirmation != cfg.Posture {
				return fmt.Errorf("discovery clicks at posture %s require --confirm-escalate=%s", cfg.Posture, cfg.Posture)
			}
			if (graphQLWrites || graphQLInspect) && cfg.Posture == "observe" {
				return fmt.Errorf("GraphQL write discovery and introspection require standard or aggressive posture")
			}
			if (graphQLWrites || graphQLInspect) && confirmation != cfg.Posture {
				return fmt.Errorf("GraphQL write discovery or introspection at posture %s requires --confirm-escalate=%s", cfg.Posture, cfg.Posture)
			}
			suppliedRoutes := []discovery.Route{}
			for _, path := range routeMapPaths {
				routes, err := discovery.ReadRouteMap(path)
				if err != nil {
					return fmt.Errorf("read route map %q: %w", path, err)
				}
				suppliedRoutes = append(suppliedRoutes, routes...)
			}
			for _, path := range openAPIPaths {
				routes, err := discovery.ReadOpenAPI(path)
				if err != nil {
					return fmt.Errorf("read OpenAPI document %q: %w", path, err)
				}
				suppliedRoutes = append(suppliedRoutes, routes...)
			}
			if suppliedOnly && len(suppliedRoutes) == 0 {
				return fmt.Errorf("--supplied-only requires at least one --route-map or --openapi input")
			}
			now := time.Now().UTC()
			if cfg.Target.Mode == model.TargetExternal {
				if _, err := ownership.Verify(cmd.Context(), cfg.Target, cfg.Posture, now); err != nil {
					return fmt.Errorf("mandatory pre-discovery ownership recheck: %w", err)
				}
			}
			outputDir := filepath.Join(filepath.Dir(cfg.OutputDir), "discovery", now.Format("20060102T150405Z"))
			doc, err := ocirun.Discover(cmd.Context(), cfg, configPath, outputDir, discovery.Options{
				MaxDepth:       maxDepth,
				MaxRoutes:      maxRoutes,
				MaxChildren:    maxChildren,
				Timeout:        timeout,
				EntryPoint:     entryPoint,
				Include:        include,
				Exclude:        exclude,
				ClickSelectors: clickSelectors,
				Posture:        cfg.Posture,
				GraphQLWrites:  graphQLWrites,
				GraphQLInspect: graphQLInspect,
			}, suppliedRoutes, suppliedOnly)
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
	cmd.Flags().StringVar(&entryPoint, "entry-point", "/", "absolute-path crawl entry point")
	cmd.Flags().StringArrayVar(&include, "include", nil, "include route regex, repeatable")
	cmd.Flags().StringArrayVar(&exclude, "exclude", nil, "exclude route regex, repeatable")
	cmd.Flags().StringArrayVar(&clickSelectors, "click-selector", nil, "exact CSS action allowlist, repeatable; standard or aggressive posture only")
	cmd.Flags().StringVar(&confirmation, "confirm-escalate", "", "confirm configured posture when click actions are allowlisted")
	cmd.Flags().BoolVar(&graphQLWrites, "graphql-write-discovery", false, "allow naturally emitted GraphQL mutations or subscriptions at a confirmed higher posture")
	cmd.Flags().BoolVar(&graphQLInspect, "graphql-introspection", false, "allow naturally emitted GraphQL introspection at a confirmed higher posture")
	cmd.Flags().StringArrayVar(&routeMapPaths, "route-map", nil, "local discovery.v1 route-map input, repeatable")
	cmd.Flags().StringArrayVar(&openAPIPaths, "openapi", nil, "local OpenAPI 3 input, repeatable")
	cmd.Flags().BoolVar(&suppliedOnly, "supplied-only", false, "replace browser discovery with supplied inputs")
	return cmd
}
