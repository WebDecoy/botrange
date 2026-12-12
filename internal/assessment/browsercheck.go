package assessment

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/chromedp/chromedp"
)

type BrowserCheckResult struct {
	Schema             string          `json:"schema"`
	State              string          `json:"state"`
	Stage              string          `json:"stage"`
	Loaded             bool            `json:"loaded"`
	TargetResponseSeen bool            `json:"target_response_seen"`
	ProfileCleanup     string          `json:"profile_cleanup"`
	StartedAt          time.Time       `json:"started_at"`
	FinishedAt         time.Time       `json:"finished_at"`
	Failure            *ToolingFailure `json:"failure,omitempty"`
}

// RunLocalBrowserCheck performs only a bounded local synthetic load. The
// controlled failure uses a Chromium-blocked loopback port and never contacts a target.
func RunLocalBrowserCheck(parent context.Context, controlledFailure bool) (result BrowserCheckResult) {
	result = BrowserCheckResult{Schema: "browser-diagnostic.v1", State: "failed", Stage: "browser_startup", StartedAt: time.Now().UTC(), ProfileCleanup: "pending"}
	profile, err := os.MkdirTemp("", "botrange-browser-check-")
	if err != nil {
		result.Failure = failureFromCheck(err, result.Stage)
		result.FinishedAt = time.Now().UTC()
		return result
	}
	defer func() {
		if os.RemoveAll(profile) == nil {
			result.ProfileCleanup = "complete"
		} else {
			result.ProfileCleanup = "failed"
		}
	}()
	chrome := localChromePath()
	if chrome == "" {
		result.Failure = failureFromCheck(errors.New("Chromium executable not installed"), result.Stage)
		result.FinishedAt = time.Now().UTC()
		return result
	}
	timeout, cancelTimeout := context.WithTimeout(parent, 20*time.Second)
	defer cancelTimeout()
	options := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.ExecPath(chrome), chromedp.UserDataDir(profile), chromedp.Flag("headless", true), chromedp.Flag("disable-gpu", true), chromedp.Flag("disable-background-networking", true), chromedp.Flag("disable-component-update", true), chromedp.Flag("no-first-run", true), chromedp.Flag("no-default-browser-check", true))
	allocator, cancelAllocator := chromedp.NewExecAllocator(timeout, options...)
	defer cancelAllocator()
	ctx, cancelContext := chromedp.NewContext(allocator)
	defer cancelContext()
	if _, err = chromedp.Run(ctx, chromedp.Evaluate[int]("1")); err != nil {
		result.Failure = failureFromCheck(err, result.Stage)
		result.FinishedAt = time.Now().UTC()
		return result
	}
	result.Stage = "navigation"
	location := "data:text/html,%3Ctitle%3EBotRange%20local%20browser%20check%3C/title%3E%3Cmain%20id%3Dcheck%3Eloaded%3C/main%3E"
	if controlledFailure {
		location = "http://127.0.0.1:1/botrange-controlled-failure"
	}
	if _, err = chromedp.Run(ctx, chromedp.Navigate(location)); err == nil {
		var text string
		text, err = chromedp.Run(ctx, chromedp.Evaluate[string](`document.querySelector("#check")?.textContent || ""`))
		if err == nil && text != "loaded" {
			err = errors.New("local browser load did not expose the expected marker")
		}
	}
	result.FinishedAt = time.Now().UTC()
	if err != nil {
		result.Failure = failureFromCheck(err, result.Stage)
		result.Stage = result.Failure.Stage
		return result
	}
	if controlledFailure {
		result.Failure = failureFromCheck(errors.New("controlled browser failure unexpectedly loaded"), result.Stage)
		return result
	}
	result.State, result.Stage, result.Loaded = "completed", "page_loaded", true
	return result
}

func failureFromCheck(err error, stage string) *ToolingFailure {
	value := ClassifyBrowserFailure("local-browser-check", "local-browser-check", "attempt-1", err.Error(), false, nil)
	if stage == "browser_startup" {
		value.Stage, value.Category = stage, "startup_failure"
		value.LastSuccessfulStage = ""
	} else if strings.Contains(err.Error(), "net::ERR_UNSAFE_PORT") {
		value.Stage, value.Category = "navigation", "blocked_port"
		value.LastSuccessfulStage = "browser_startup"
	} else if value.Stage == "unknown" {
		value.Stage = stage
	}
	if stage == "navigation" && value.Category == "unknown" {
		value.Category = "navigation_failure"
	}
	return &value
}

func localChromePath() string {
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"} {
		if filepath.IsAbs(name) {
			if info, err := os.Stat(name); err == nil && !info.IsDir() {
				return name
			}
		} else if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	return ""
}

func WriteBrowserCheck(path string, result BrowserCheckResult) error {
	if _, err := os.Stat(path); err == nil {
		return errors.New("refusing to overwrite browser diagnostic")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return writeNew(path, append(data, '\n'), 0o640)
}
