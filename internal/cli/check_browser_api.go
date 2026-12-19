package cli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/webdecoy/botrange/internal/sitecheck"
)

const browserAPIHeading = "Browser API usage"
const browserAPINote = "Counts come from the scripts that reported them. Other API usage is unknown."

type browserAPIRow struct {
	Attempt, Load, Script, API, Operation, Count string
}

type browserAPISection struct {
	Summary string
	Rows    []browserAPIRow
}

func counted(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func browserAPIReport(result sitecheck.Result) *browserAPISection {
	for _, probe := range result.Probes {
		if probe.Probe.ID == sitecheck.ProbeBrowser.ID {
			return summarizeBrowserAPI(probe)
		}
	}
	return nil
}

func summarizeBrowserAPI(p sitecheck.ProbeResult) *browserAPISection {
	section := &browserAPISection{}
	if p.Skipped != "" || len(p.Attempts) == 0 {
		section.Summary = "The browser did not run, so no API usage was observed."
		return section
	}
	var missing, invalid, unavailable, noSnapshot, challenged, retried int
	for i, attempt := range p.Attempts {
		if attempt.Outcome == sitecheck.Challenged {
			challenged++
		}
		if len(attempt.BrowserAPI) == 2 {
			retried++
		}
		if len(attempt.BrowserAPI) == 0 {
			noSnapshot++
		}
		for j, snapshot := range attempt.BrowserAPI {
			switch snapshot.Status {
			case "unmonitored":
				missing++
			case "invalid":
				invalid++
			case "reported":
				for _, row := range snapshot.Rows {
					section.Rows = append(section.Rows, browserAPIRow{
						Attempt: strconv.Itoa(i + 1), Load: strconv.Itoa(j + 1),
						Script: row.Script, API: row.API, Operation: row.Operation, Count: strconv.FormatUint(uint64(*row.Count), 10),
					})
				}
			default:
				unavailable++
			}
		}
	}

	var sentences []string
	if len(section.Rows) == 0 && challenged == len(p.Attempts) {
		outcome := fmt.Sprintf("All %d automated-browser attempts ended in a challenge", challenged)
		if challenged == 1 {
			outcome = "The automated-browser attempt ended in a challenge"
		}
		if retried == challenged {
			outcome += " after a retry"
		}
		sentences = append(sentences, outcome+".")
	}
	if missing > 0 {
		sentences = append(sentences, "Scripts supplied no API counters on "+counted(missing, "page load")+".")
	}
	if invalid > 0 {
		sentences = append(sentences, "Scripts supplied invalid API counters on "+counted(invalid, "page load")+".")
	}
	if unavailable > 0 {
		sentences = append(sentences, "BotRange could not read API counters on "+counted(unavailable, "page load")+".")
	}
	if noSnapshot > 0 {
		sentences = append(sentences, "No API snapshot was recorded for "+counted(noSnapshot, "attempt")+".")
	}
	if len(section.Rows) == 0 {
		sentences = append(sentences, "BotRange could not determine which APIs the scripts used.")
	} else {
		sentences = append(sentences, browserAPINote)
	}
	section.Summary = strings.Join(sentences, " ")
	return section
}
