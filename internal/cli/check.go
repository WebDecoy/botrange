package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/sitecheck"
)

// newCheck is the quick first look: a few automated requests at one page,
// with no config file, container runtime or account.
func newCheck() *cobra.Command {
	var requests, maxSubdomains int
	var pause time.Duration
	var subdomains, certificateLog, noBrowser, asJSON bool
	command := &cobra.Command{
		Use:   "check <site>",
		Short: "Send five kinds of automated visitor at a site and show which ones got through",
		Long: `check asks for one page of a site as five kinds of automated visitor and
reports how the site answered each: got through, challenged, or blocked.

It needs no config file, container runtime or account, and nothing installed
on the site. It reads only the responses, so it is a quick first look and
not an audit: it shows how the site answered a handful of requests.

Check only sites you own or are authorized to test. See ACCEPTABLE_USE.md.`,
		Example: `  botrange check example.com
  botrange check https://example.com/pricing --json
  botrange check example.com --subdomains`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target, err := sitecheck.NormalizeTarget(args[0])
			if err != nil {
				return err
			}
			if pause < 200*time.Millisecond || pause > 30*time.Second {
				return fmt.Errorf("--pause must be between 200ms and 30s")
			}
			if maxSubdomains < 1 || maxSubdomains > 50 {
				return fmt.Errorf("--max-subdomains must be between 1 and 50")
			}
			ctx := cmd.Context()
			notes := []string{}
			options := sitecheck.Options{Requests: requests, Pause: pause}
			if noBrowser {
				options.BrowserSkipped = "--no-browser was set"
			} else if chrome := sitecheck.FindChrome(); chrome == "" {
				options.BrowserSkipped = "no Chrome or Chromium was found on this machine"
			} else {
				probe, stop, err := sitecheck.NewBrowserProbe(ctx, chrome)
				if err != nil {
					options.BrowserSkipped = "Chrome could not be started"
				} else {
					defer stop()
					options.Browser = probe
				}
			}
			targets := []*url.URL{target}
			if subdomains || certificateLog {
				hosts, discoveryNotes := sitecheck.Subdomains(ctx, target.Hostname(), sitecheck.SubdomainOptions{Max: maxSubdomains, CertificateLog: certificateLog})
				notes = append(notes, discoveryNotes...)
				targets = targets[:0]
				for _, host := range hosts {
					targets = append(targets, &url.URL{Scheme: target.Scheme, Host: host, Path: "/"})
				}
				if len(targets) == 0 {
					return fmt.Errorf("%s does not resolve", target.Hostname())
				}
				// The page the person asked for stays first, path included.
				if targets[0].Hostname() == target.Hostname() {
					targets[0] = target
				}
			}
			if !asJSON {
				fmt.Fprintln(cmd.ErrOrStderr(), "Check only sites you own or are authorized to test.")
			}
			results := []sitecheck.Result{}
			for _, current := range targets {
				if !asJSON {
					fmt.Fprintf(cmd.ErrOrStderr(), "Checking %s ...\n", current.String())
				}
				result, err := sitecheck.Check(ctx, current.String(), options)
				if err != nil {
					return err
				}
				results = append(results, result)
				if !asJSON {
					printCheck(cmd.OutOrStdout(), result, requests)
				}
			}
			if asJSON {
				encoder := json.NewEncoder(cmd.OutOrStdout())
				encoder.SetIndent("", "  ")
				return encoder.Encode(map[string]any{"schema": "botrange.check.v1", "requests_per_probe": requests, "results": results, "notes": notes, "limitation": checkLimitation})
			}
			for _, note := range notes {
				fmt.Fprintln(cmd.OutOrStdout(), "Note: "+note)
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), checkLimitation)
			return err
		},
	}
	command.Flags().IntVar(&requests, "requests", 3, "requests per kind of visitor, 1..5")
	command.Flags().DurationVar(&pause, "pause", time.Second, "wait between requests, 200ms..30s")
	command.Flags().BoolVar(&subdomains, "subdomains", false, "also check common subdomains that resolve (DNS only)")
	command.Flags().BoolVar(&certificateLog, "certificate-log", false, "also find subdomains in public certificate records; sends the domain name to crt.sh")
	command.Flags().IntVar(&maxSubdomains, "max-subdomains", 10, "most hosts to check with --subdomains, 1..50")
	command.Flags().BoolVar(&noBrowser, "no-browser", false, "skip the automated-browser visitor")
	command.Flags().BoolVar(&asJSON, "json", false, "print the result as JSON")
	return command
}

const checkLimitation = "This shows how the site answered these requests. It is not an audit of its defenses."

func printCheck(out io.Writer, result sitecheck.Result, requests int) {
	title := result.Target
	if result.Edge != "" {
		title += "  (behind " + result.Edge + ")"
	}
	fmt.Fprintln(out, title)
	table := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "  VISITOR\tGOT THROUGH\tANSWER")
	ran, served := 0, 0
	for _, probe := range result.Probes {
		count := "-"
		if probe.Skipped == "" {
			count = fmt.Sprintf("%d/%d", probe.GotThrough(), len(probe.Attempts))
			ran++
			if probe.GotThrough() > 0 {
				served++
			}
		}
		fmt.Fprintf(table, "  %s\t%s\t%s\n", probe.Probe.Name, count, probe.Summary())
	}
	_ = table.Flush()
	verdict := map[string]string{
		"exposed":      "Exposed: every automated visitor got through.",
		"partial":      fmt.Sprintf("Partly protected: %d of %d kinds of automated visitor got through at least once.", served, ran),
		"protected":    "Protected: no automated visitor got through.",
		"inconclusive": "Inconclusive: no answer said anything about bot handling.",
	}[result.Exposure]
	fmt.Fprintln(out, strings.TrimSpace(verdict))
	fmt.Fprintln(out)
}
