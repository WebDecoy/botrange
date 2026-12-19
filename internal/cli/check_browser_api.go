package cli

import (
	"strconv"

	"github.com/webdecoy/botrange/internal/sitecheck"
)

const browserAPIHeading = "Browser API interactions (script-reported)"
const browserAPINote = "Counts cover only the listed operations. Unlisted APIs are unmonitored."

type browserAPIRow struct {
	Attempt, Load, Script, API, Operation, Count string
}

// Keep zero, missing instrumentation and collection errors distinct in every export.
func browserAPIRows(result sitecheck.Result) []browserAPIRow {
	var rows []browserAPIRow
	for _, p := range result.Probes {
		if p.Probe.ID != sitecheck.ProbeBrowser.ID {
			continue
		}
		if p.Skipped != "" {
			return []browserAPIRow{{Count: "browser skipped"}}
		}
		for i, a := range p.Attempts {
			attempt := strconv.Itoa(i + 1)
			if len(a.BrowserAPI) == 0 {
				rows = append(rows, browserAPIRow{Attempt: attempt, Count: "unavailable"})
				continue
			}
			for j, s := range a.BrowserAPI {
				load := strconv.Itoa(j + 1)
				if len(s.Rows) == 0 {
					rows = append(rows, browserAPIRow{Attempt: attempt, Load: load, Count: s.Status})
					continue
				}
				for _, r := range s.Rows {
					rows = append(rows, browserAPIRow{Attempt: attempt, Load: load, Script: r.Script, API: r.API, Operation: r.Operation, Count: strconv.FormatUint(uint64(*r.Count), 10)})
				}
			}
		}
	}
	return rows
}
