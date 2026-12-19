package sitecheck

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"regexp"

	"github.com/chromedp/chromedp"
)

// BrowserAPISnapshot contains the counters declared by the top-level document
// at the end of one navigation. Later pages cannot attest to an earlier page.
type BrowserAPISnapshot struct {
	Status string              `json:"status"`
	Rows   []BrowserAPICounter `json:"rows,omitempty"`
}

type BrowserAPICounter struct {
	Script    string  `json:"script"`
	API       string  `json:"api"`
	Operation string  `json:"operation"`
	Count     *uint32 `json:"count"` // Required, including when it is zero.
}

const browserAPIMaxBytes = 16 << 10

var scriptLabel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$`)
var apiName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)

func browserAPISnapshot(ctx context.Context) BrowserAPISnapshot {
	// Read an inert declaration. No script is fetched or evaluated from it.
	expr := fmt.Sprintf(`(() => {
		const markers = document.querySelectorAll('script[type="application/json"][data-botrange-api="v1"]');
		if (!markers.length) return null;
		if (markers.length !== 1) return "";
		return markers[0].textContent.slice(0, %d);
	})()`, browserAPIMaxBytes+1)
	raw, err := chromedp.Run(ctx, chromedp.Evaluate[*string](expr))
	if err != nil {
		return BrowserAPISnapshot{Status: "unavailable"}
	}
	return parseBrowserAPISnapshot(raw)
}

func parseBrowserAPISnapshot(raw *string) BrowserAPISnapshot {
	if raw == nil {
		return BrowserAPISnapshot{Status: "unmonitored"}
	}
	invalid := BrowserAPISnapshot{Status: "invalid"}
	if len(*raw) > browserAPIMaxBytes {
		return invalid
	}
	var rows []BrowserAPICounter
	if err := json.Unmarshal([]byte(*raw), &rows, json.RejectUnknownMembers(true)); err != nil || rows == nil || len(rows) > 64 {
		return invalid
	}
	if len(rows) == 0 {
		return BrowserAPISnapshot{Status: "unmonitored"}
	}
	seen := make(map[[3]string]bool, len(rows))
	for _, row := range rows {
		key := [3]string{row.Script, row.API, row.Operation}
		if !scriptLabel.MatchString(row.Script) || len(row.API) > 128 || !apiName.MatchString(row.API) || (row.Operation != "call" && row.Operation != "read" && row.Operation != "write") || row.Count == nil || seen[key] {
			return invalid
		}
		seen[key] = true
	}
	return BrowserAPISnapshot{Status: "reported", Rows: rows}
}
