package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/sitecheck"
)

// newCheck is the quick first look: a few automated requests at a page,
// with no config file, container runtime or account.
func newCheck() *cobra.Command {
	var requests, maxSubdomains, linkedPages int
	var pause time.Duration
	var subdomains, certificateLog, noBrowser, asJSON bool
	var output, failOn string
	command := &cobra.Command{
		Use:   "check <site>",
		Short: "Send five kinds of automated visitor at a site and show which ones got through",
		Long: `check asks for a page of a site as five kinds of automated visitor and
reports how the site answered each: got through, challenged, or blocked. It
then does the same for the sign-in, sign-up, checkout or search pages that
page links to, because those are the pages bots go after.

It needs no config file, container runtime or account, and nothing installed
on the site. It reads only the responses, so it is a quick first look and
not an audit: it shows how the site answered a handful of requests.

Check only sites you own or are authorized to test. See ACCEPTABLE_USE.md.`,
		Example: `  botrange check example.com
  botrange check https://example.com/pricing --json
  botrange check example.com --subdomains --output report.html
  botrange check example.com --fail-on exposed`,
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
			if linkedPages < 0 || linkedPages > 5 {
				return fmt.Errorf("--linked-pages must be between 0 and 5")
			}
			if failOn != "" && failOn != "exposed" && failOn != "partial" {
				return fmt.Errorf("--fail-on must be exposed or partial")
			}
			format, err := checkReportFormat(output)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			notes := []string{}
			// A bare domain that serves only on www, or the reverse, is the
			// same site to the person asking.
			if sitecheck.Reachable(ctx, target) != nil {
				other := *target
				if host, isWWW := strings.CutPrefix(target.Host, "www."); isWWW {
					other.Host = host
				} else {
					other.Host = "www." + target.Host
				}
				if sitecheck.Reachable(ctx, &other) == nil {
					notes = append(notes, fmt.Sprintf("%s did not answer, so %s was checked instead", target.Host, other.Host))
					target = &other
				}
			}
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
				hosts, discoveryNotes := sitecheck.Subdomains(ctx, target.Hostname(), sitecheck.SubdomainOptions{Max: maxSubdomains, CertificateLog: certificateLog, Scheme: target.Scheme})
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
			var progressLock sync.Mutex
			progress := func(format string, values ...any) {
				if !asJSON {
					progressLock.Lock()
					defer progressLock.Unlock()
					fmt.Fprintf(cmd.ErrOrStderr(), format+"\n", values...)
				}
			}
			progress("Check only sites you own or are authorized to test.")
			// Hosts are checked side by side; requests to any one host still
			// take turns. Results print in the order asked for.
			groups := make([][]sitecheck.Result, len(targets))
			failures := make([]error, len(targets))
			finished := make([]bool, len(targets))
			printed := 0
			var mu sync.Mutex
			var group sync.WaitGroup
			slots := make(chan struct{}, checkParallelHosts)
			for index, current := range targets {
				group.Add(1)
				go func() {
					defer group.Done()
					slots <- struct{}{}
					defer func() { <-slots }()
					progress("Checking %s ...", current.String())
					results := []sitecheck.Result{}
					result, err := sitecheck.Check(ctx, current.String(), options)
					if err == nil {
						results = append(results, result)
						// Linked pages are followed from the page asked for only.
						if index == 0 {
							for _, page := range result.LinkedPages(linkedPages) {
								progress("Checking %s (%s page) ...", page.URL, page.Kind)
								linked, linkedErr := sitecheck.Check(ctx, page.URL, options)
								if linkedErr != nil {
									err = linkedErr
									break
								}
								linked.Page = page.Kind
								results = append(results, linked)
							}
						}
					}
					mu.Lock()
					defer mu.Unlock()
					groups[index], failures[index], finished[index] = results, err, true
					for printed < len(targets) && finished[printed] {
						if !asJSON {
							for _, ready := range groups[printed] {
								printCheck(cmd.OutOrStdout(), ready)
							}
						}
						printed++
					}
				}()
			}
			group.Wait()
			if err := errors.Join(failures...); err != nil {
				return err
			}
			results := []sitecheck.Result{}
			for _, ready := range groups {
				results = append(results, ready...)
			}
			if first := groups[0][0]; linkedPages > 0 && len(groups[0]) == 1 && first.Exposure != sitecheck.Unreachable {
				if first.Served() {
					notes = append(notes, "no sign-in, sign-up, checkout or search page was linked from "+first.Target+"; pass one as the site to check it")
				} else {
					notes = append(notes, "no visitor was served "+first.Target+", so the pages it links to could not be read; pass one as the site to check it")
				}
			}
			report := checkReport{Schema: "botrange.check.v1", RequestsPerProbe: requests, Results: results, Summary: summarizeCheck(results), Notes: notes, Limitation: checkLimitation}
			if output != "" {
				if err := writeCheckReport(output, format, report); err != nil {
					return err
				}
				progress("Report written to %s", output)
			}
			if asJSON {
				encoder := json.NewEncoder(cmd.OutOrStdout())
				encoder.SetIndent("", "  ")
				if err := encoder.Encode(report); err != nil {
					return err
				}
			} else {
				if len(results) > 1 {
					fmt.Fprintln(cmd.OutOrStdout(), "Summary: "+report.Summary.Sentence())
				}
				for _, note := range notes {
					fmt.Fprintln(cmd.OutOrStdout(), "Note: "+note)
				}
				if _, err := fmt.Fprintln(cmd.OutOrStdout(), checkLimitation); err != nil {
					return err
				}
			}
			if failed := report.Summary.Exposed + map[bool]int{true: report.Summary.Partial}[failOn == "partial"]; failOn != "" && failed > 0 {
				return &ExitError{Code: checkFailExitCode, Err: fmt.Errorf("%d of %d pages checked let automated visitors through (--fail-on %s)", failed, len(results), failOn)}
			}
			return nil
		},
	}
	command.Flags().IntVar(&requests, "requests", 3, "requests per kind of visitor, 1..5")
	command.Flags().DurationVar(&pause, "pause", time.Second, "wait between requests to one host, 200ms..30s")
	command.Flags().IntVar(&linkedPages, "linked-pages", 2, "also check this many sign-in, sign-up, checkout or search pages the page links to, 0..5")
	command.Flags().BoolVar(&subdomains, "subdomains", false, "also check common subdomains that serve a site")
	command.Flags().BoolVar(&certificateLog, "certificate-log", false, "also find subdomains in public certificate records; sends the domain name to crt.sh")
	command.Flags().IntVar(&maxSubdomains, "max-subdomains", 10, "most hosts to check with --subdomains, 1..50")
	command.Flags().BoolVar(&noBrowser, "no-browser", false, "skip the automated-browser visitor")
	command.Flags().BoolVar(&asJSON, "json", false, "print the result as JSON")
	command.Flags().StringVar(&output, "output", "", "also write a report to this file; .html, .md or .json")
	command.Flags().StringVar(&failOn, "fail-on", "", "exit with status 2 when a page is exposed; partial also counts partly protected pages")
	return command
}

const (
	checkLimitation    = "This shows how the site answered these requests. It is not an audit of its defenses."
	checkParallelHosts = 4
	checkFailExitCode  = 2
)

// checkVerdict is the one sentence that says how a page fared.
func checkVerdict(result sitecheck.Result) string {
	ran, through, stopped, unclear := result.Tally()
	switch result.Exposure {
	case sitecheck.Exposed:
		return "Exposed: every automated visitor got through." + checkDefenseCaveat(result, through)
	case sitecheck.Protected:
		return "Protected: no automated visitor got through."
	case sitecheck.NoPage:
		return "Nothing to check here: every visitor was told this page does not exist. Point the check at a page that exists."
	case sitecheck.Unreachable:
		return "Did not answer: " + result.Reason + ". Nothing was sent."
	case sitecheck.Partial:
		parts := []string{fmt.Sprintf("%d of %d kinds of automated visitor got through", through, ran)}
		if stopped > 0 {
			parts = append(parts, fmt.Sprintf("%d stopped", stopped))
		}
		if unclear > 0 {
			parts = append(parts, fmt.Sprintf("%d with no clear answer", unclear))
		}
		label := "Partly protected: "
		if stopped == 0 {
			label = "Partly answered: "
		}
		return label + strings.Join(parts, ", ") + "." + checkDefenseCaveat(result, through)
	default:
		return "Inconclusive: no answer said anything about bot handling."
	}
}

// checkDefenseCaveat qualifies a verdict in which visitors were served a
// page on a site that runs a bot defense. Loading a page is all this check
// does, and a defense can allow that and still act on what comes next.
func checkDefenseCaveat(result sitecheck.Result, through int) string {
	if through == 0 || len(result.Defenses) == 0 {
		return ""
	}
	verb := " is"
	if len(result.Defenses) > 1 {
		verb = " are"
	}
	return " " + strings.Join(result.Defenses, " and ") + verb + " on the site and may still act on what a visitor does next, such as signing in. This check only loads pages."
}

func checkTitle(result sitecheck.Result) string {
	title := result.Target
	if result.Page != "" {
		title += "  (" + result.Page + " page)"
	}
	if result.Edge != "" {
		title += "  (behind " + result.Edge + ")"
	}
	return title
}

// checkDetails are the lines under the title: where redirects led and which
// bot defenses the responses showed.
func checkDetails(result sitecheck.Result) []string {
	details := []string{}
	if result.Answered != "" {
		details = append(details, "Redirected to "+result.Answered)
	}
	if len(result.Defenses) > 0 {
		details = append(details, "Bot defenses seen: "+strings.Join(result.Defenses, ", "))
	}
	return details
}

func checkCount(probe sitecheck.ProbeResult) string {
	if probe.Skipped != "" {
		return "-"
	}
	return fmt.Sprintf("%d/%d", probe.GotThrough(), len(probe.Attempts))
}

func printCheck(out io.Writer, result sitecheck.Result) {
	fmt.Fprintln(out, checkTitle(result))
	for _, detail := range checkDetails(result) {
		fmt.Fprintln(out, "  "+detail)
	}
	if len(result.Probes) > 0 {
		table := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(table, "  VISITOR\tGOT THROUGH\tANSWER")
		for _, probe := range result.Probes {
			fmt.Fprintf(table, "  %s\t%s\t%s\n", probe.Probe.Name, checkCount(probe), probe.Summary())
		}
		_ = table.Flush()
	}
	fmt.Fprintln(out, checkVerdict(result))
	fmt.Fprintln(out)
}
