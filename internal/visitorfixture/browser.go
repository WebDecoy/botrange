package visitorfixture

import (
	"context"
	"strings"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
	"github.com/webdecoy/botrange/internal/coverage"
)

// Use the stock automation settings and a fresh temporary browser profile.
// The synthetic QA declaration is sent only to the embedded page.
func visitQA(parent context.Context, target string, opts Options) (coverage.Observation, string) {
	o := coverage.Observation{ID: "qa", Purpose: "qa-browser", Identity: "declared", Outcome: "unknown"}
	if opts.NoBrowser {
		return o, "browser_disabled"
	}
	if opts.Chrome == "" {
		return o, "browser_not_found"
	}
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	options := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.ExecPath(opts.Chrome),
		chromedp.Flag("no-proxy-server", true), chromedp.Flag("disable-background-networking", true),
		chromedp.Flag("host-resolver-rules", "MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"))
	alloc, stop := chromedp.NewExecAllocator(ctx, options...)
	defer stop()
	browser, closeTab := chromedp.NewContext(alloc)
	defer closeTab()
	if _, err := chromedp.Call(browser, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{
		Headers: network.Headers{declaration: o.Purpose},
	}); err != nil {
		return o, "browser_start_failed"
	}
	main, err := chromedp.RunResponse(browser, chromedp.Navigate(target))
	if err != nil || main == nil || main.URL != target {
		return o, ""
	}
	var action string
	for key, value := range main.Headers {
		if strings.EqualFold(key, decision) {
			action, _ = value.(string)
		}
	}
	title, err := chromedp.Run(browser, chromedp.Title())
	observe(&o, int(main.Status), action, err == nil && title == "BotRange QA ready")
	return o, ""
}
