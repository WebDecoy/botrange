package cli

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"runtime"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/uiserver"
)

func newUI() *cobra.Command {
	var paths []string
	var trustedKey string
	var historyRoot string
	var readOnly, open, health bool
	cmd := &cobra.Command{Use: "ui", Short: "Review saved reports or run live health and bot checks", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if !readOnly {
			return errors.New("only read-only mode is supported")
		}
		var launch func(string) error
		if open {
			launch = openBrowser
		}
		view := ""
		if health {
			view = uiserver.HealthView
		}
		return uiserver.Run(cmd.Context(), cmd.OutOrStdout(), paths, trustedKey, historyRoot, view, launch, runUIBotCheck)
	}}
	cmd.Flags().StringArrayVar(&paths, "report", nil, "local assessment.json, report.json, .brbundle or BotRange Action ZIP to preload (repeatable)")
	cmd.Flags().StringVar(&trustedKey, "trusted-public-key", "", "independently obtained public key used to authenticate signed bundles")
	cmd.Flags().StringVar(&historyRoot, "history-root", "", "opt-in local directory containing read-only saved assessment records")
	cmd.Flags().BoolVar(&open, "open", false, "open the private workbench link in your default browser")
	cmd.Flags().BoolVar(&readOnly, "read-only", true, "open saved reports read-only")
	cmd.Flags().BoolVar(&health, "health", false, "start on the Site health page for live HTTPS status feeds")
	for _, flag := range []string{"report", "history-root", "trusted-public-key"} {
		cmd.MarkFlagsMutuallyExclusive("health", flag)
	}
	return cmd
}

func openBrowser(link string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", link)
	case "linux":
		cmd = exec.Command("xdg-open", link)
	case "windows":
		cmd = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", link)
	default:
		return errors.New("no browser launcher available")
	}
	return cmd.Run()
}

// Keep the live dashboard on the default page-check path. The site is always
// positional, even if the input starts with a dash.
func runUIBotCheck(ctx context.Context, target string, out io.Writer) error {
	cmd := newCheck()
	cmd.SetArgs([]string{"--json", "--", target})
	cmd.SetOut(out)
	cmd.SetErr(io.Discard)
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	return cmd.ExecuteContext(ctx)
}
