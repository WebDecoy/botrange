package cli

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/ownerintegrations"
)

func newIntegrations() *cobra.Command {
	var configPath, eventsPath string
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "integrations",
		Short:   "Read configured bot defenses and attribute decisions from local enforcement logs",
		Example: "  botrange integrations --config examples/owner-integrations/config.json --events examples/owner-integrations/events.jsonl",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			r, err := ownerintegrations.Read(configPath, eventsPath)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if asJSON {
				return json.NewEncoder(out).Encode(r)
			}
			var text strings.Builder
			fmt.Fprintf(&text, "Configured integrations for %s (%d)\n", r.Site, len(r.Configured))
			for _, key := range slices.Sorted(maps.Keys(r.Configured)) {
				fmt.Fprintf(&text, "  %s  %s\n", key, r.Configured[key])
			}
			switch {
			case !r.LogSupplied:
				text.WriteString("No enforcement log supplied.\n")
			case len(r.Decisions) == 0:
				text.WriteString("No enforcement decisions recorded for this site in the supplied log.\n")
			default:
				text.WriteString("Enforcement decisions (request, action, provider)\n")
				for _, d := range r.Decisions {
					provider := d.Provider
					if provider == "" {
						provider = "unattributed"
					}
					fmt.Fprintf(&text, "  %s  %s  %s\n", d.RequestID, d.Action, provider)
				}
			}
			_, err = fmt.Fprint(out, text.String())
			return err
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "local owner-integrations.v1 deployment inventory")
	cmd.Flags().StringVar(&eventsPath, "events", "", "local JSON Lines export of enforcement decisions")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print a structured owner integration report")
	_ = cmd.MarkFlagRequired("config")
	return cmd
}
