package sitecheck

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// FindChrome returns a Chrome or Chromium on this machine, or "" when there
// is none. BOTRANGE_CHROME overrides the search.
func FindChrome() string {
	if override := strings.TrimSpace(os.Getenv("BOTRANGE_CHROME")); override != "" {
		return override
	}
	candidates := []string{}
	switch runtime.GOOS {
	case "darwin":
		candidates = append(candidates,
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
		)
	case "windows":
		for _, root := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("LocalAppData")} {
			if root != "" {
				candidates = append(candidates, filepath.Join(root, "Google", "Chrome", "Application", "chrome.exe"))
			}
		}
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser"} {
		if path, err := exec.LookPath(name); err == nil {
			return filepath.Clean(path)
		}
	}
	return ""
}

// challengeSettle is how long a challenge page gets to finish on its own.
// Many defenses run a script and reload the real page for a real browser.
const challengeSettle = 5 * time.Second

// NewBrowserProbe starts one headless Chrome with the usual automation
// markers hidden and returns a probe that loads a page in it. The returned
// function stops the browser.
func NewBrowserProbe(ctx context.Context, chrome string) (BrowserProbe, func(), error) {
	if chrome == "" {
		return nil, nil, errors.New("no Chrome or Chromium was found")
	}
	profile, err := os.MkdirTemp("", "botrange-check-")
	if err != nil {
		return nil, nil, err
	}
	options := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(chrome),
		chromedp.UserDataDir(profile),
		chromedp.Flag("headless", "new"),
		chromedp.Flag("enable-automation", false),
		chromedp.Flag("disable-blink-features", "AutomationControlled"),
		chromedp.Flag("disable-background-networking", true),
		chromedp.Flag("disable-sync", true),
		chromedp.Flag("no-first-run", true),
		chromedp.Flag("window-size", "1366,900"),
		chromedp.UserAgent(chromeUserAgent),
	)
	allocator, cancelAllocator := chromedp.NewExecAllocator(ctx, options...)
	browser, cancelBrowser := chromedp.NewContext(allocator)
	stop := func() {
		cancelBrowser()
		cancelAllocator()
		_ = os.RemoveAll(profile)
	}
	hideAutomation := func(ctx context.Context) error {
		_, err := chromedp.Call(ctx, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{
			Source: `(()=>{try{Object.defineProperty(Navigator.prototype,"webdriver",{get:()=>undefined,configurable:true})}catch(_){}})()`,
		})
		return err
	}
	// The first call starts the browser. Its tab stays open and idle so the
	// browser outlives the tabs the loads open.
	if err := hideAutomation(browser); err != nil {
		stop()
		return nil, nil, fmt.Errorf("start Chrome: %w", err)
	}
	// Each load gets its own tab, so several pages can be checked at once.
	// Tabs share the browser's cookies, as tabs do.
	load := func(ctx context.Context, target string) (Response, error) {
		tab, closeTab := chromedp.NewContext(browser)
		defer closeTab()
		attempt, cancel := context.WithTimeout(tab, requestTimeout+challengeSettle)
		defer cancel()
		stopOnCancel := context.AfterFunc(ctx, cancel)
		defer stopOnCancel()
		if err := hideAutomation(attempt); err != nil {
			return Response{}, err
		}
		response, err := navigate(attempt, target, 1500*time.Millisecond)
		if err != nil {
			return Response{}, err
		}
		if outcome, _ := Classify(response); outcome == Challenged {
			// Give the challenge time to run, then ask again with whatever
			// it set. A real browser that passes ends up on the page.
			next, err := navigate(attempt, target, challengeSettle)
			if err != nil {
				next.browserAPI = []BrowserAPISnapshot{{Status: "unavailable"}}
			}
			next.browserAPI = append(response.browserAPI, next.browserAPI...)
			return next, err
		}
		return response, nil
	}
	return load, stop, nil
}

func navigate(ctx context.Context, target string, settle time.Duration) (Response, error) {
	// RunResponse reports the first navigation. A script challenge can load the
	// storefront during settle, so keep document responses by loader and use
	// the one belonging to the main frame that is actually on screen.
	var mu sync.Mutex
	responses := make(map[cdp.LoaderID]*network.Response)
	if err := chromedp.Listen(ctx, func(event any) {
		if received, ok := event.(*network.EventResponseReceived); ok && received.Type == network.ResourceTypeDocument && received.LoaderID != "" {
			mu.Lock()
			responses[received.LoaderID] = received.Response
			mu.Unlock()
		}
	}); err != nil {
		return Response{}, err
	}
	main, err := chromedp.RunResponse(ctx, chromedp.Navigate(target), chromedp.Sleep(settle))
	if err != nil {
		return Response{}, err
	}
	if main == nil {
		return Response{}, errors.New("the browser reported no response for the page")
	}
	frameTree, err := chromedp.Call(ctx, page.GetFrameTree, cdp.Empty{})
	if err != nil {
		return Response{}, err
	}
	if frameTree.FrameTree == nil || frameTree.FrameTree.Frame == nil {
		return Response{}, errors.New("the browser reported no main frame")
	}
	frame := frameTree.FrameTree.Frame
	mu.Lock()
	final := responses[frame.LoaderID]
	mu.Unlock()
	if final == nil {
		if frame.URL != main.URL {
			return Response{}, errors.New("the browser reported no response for the final page")
		}
		final = main
	}
	html, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.documentElement ? document.documentElement.outerHTML.slice(0, 262144) : ""`))
	if err != nil {
		html = ""
	}
	header := http.Header{}
	for name, value := range final.Headers {
		header.Set(name, fmt.Sprint(value))
	}
	return Response{browserAPI: []BrowserAPISnapshot{browserAPISnapshot(ctx)}, Status: int(final.Status), Header: header, Body: html, URL: final.URL}, nil
}
