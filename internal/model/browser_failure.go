package model

import "strings"

// ClassifyBrowserFailure records the observed symptom without guessing a root cause.
func ClassifyBrowserFailure(message string, runID, attemptID string, responseSeen bool) BrowserFailure {
	lower := strings.ToLower(message)
	stage, category, last := "unknown", "unknown", ""
	switch {
	case strings.Contains(lower, "executable"), strings.Contains(lower, "xvfb"), strings.Contains(lower, "startup"), strings.Contains(lower, "failed to start"):
		stage, category = "browser_startup", "startup_failure"
	case strings.Contains(lower, "tunnel"):
		stage, category, last = "tunnel", "tunnel_failure", "browser_startup"
	case strings.Contains(lower, "proxy"):
		stage, category, last = "proxy_connection", "proxy_connection_failure", "browser_startup"
	case strings.Contains(lower, "tls"), strings.Contains(lower, "certificate"):
		stage, category, last = "tls", "tls_failure", "browser_startup"
	case strings.Contains(lower, "scope"):
		stage, category, last = "scope", "scope_stop", ""
	case strings.Contains(lower, "budget"):
		stage, category, last = "budget", "budget_stop", ""
	case strings.Contains(lower, "timeout"), strings.Contains(lower, "deadline"):
		stage, category, last = "timeout", "timeout", ""
	case strings.Contains(lower, "navigate"), strings.Contains(lower, "navigation"), strings.Contains(lower, "response unavailable"):
		stage, category, last = "navigation", "navigation_failure", "browser_startup"
	}
	return BrowserFailure{Stage: stage, Category: category, RunID: runID, AttemptID: attemptID, TargetResponseSeen: responseSeen, LastSuccessfulStage: last, Cause: "unproven"}
}
