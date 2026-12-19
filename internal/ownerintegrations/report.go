// Package ownerintegrations attributes recorded enforcement actions using local
// deployment configuration supplied by the operator.
package ownerintegrations

import (
	"bufio"
	"bytes"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"regexp"

	"github.com/webdecoy/botrange/internal/model"
)

var providers = map[string]string{
	"arkose-labs":           "Arkose Labs",
	"cloudflare-turnstile":  "Cloudflare Turnstile",
	"vercel-botid":          "Vercel BotID",
	"fastly-bot-management": "Fastly Bot Management",
	"f5-bot-defense":        "F5 Distributed Cloud Bot Defense",
}

// IDs are opaque join keys. Keeping them single-line also makes text output safe.
var id = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}$`)

type config struct {
	Schema       string            `json:"schema"`
	Site         string            `json:"site"`
	Integrations map[string]string `json:"integrations"`
}

type event struct {
	Site          string `json:"site"`
	RequestID     string `json:"request_id"`
	IntegrationID string `json:"integration_id"`
	Action        string `json:"action"`
}

type Decision struct {
	RequestID     string `json:"request_id"`
	IntegrationID string `json:"integration_id,omitempty"`
	Action        string `json:"action"`
	Provider      string `json:"provider,omitempty"`
}

type Report struct {
	Schema      string            `json:"schema"`
	Site        string            `json:"site"`
	Configured  map[string]string `json:"configured"`
	LogSupplied bool              `json:"log_supplied"`
	Decisions   []Decision        `json:"decisions"`
}

// openExport accepts local regular files, including symlinks to regular files.
func openExport(path string) (*os.File, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q must be a local regular file", path)
	}
	return os.Open(path)
}

func Read(configPath, eventsPath string) (Report, error) {
	var cfg config
	file, err := openExport(configPath)
	if err != nil {
		return Report{}, err
	}
	defer file.Close()
	const configLimit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(file, configLimit+1))
	if err != nil {
		return Report{}, err
	}
	if len(data) > configLimit {
		return Report{}, fmt.Errorf("owner configuration exceeds 1 MiB")
	}
	if err := json.Unmarshal(data, &cfg, json.RejectUnknownMembers(true)); err != nil {
		return Report{}, fmt.Errorf("owner configuration: %w", err)
	}
	if cfg.Schema != "owner-integrations.v1" || !id.MatchString(cfg.Site) || cfg.Integrations == nil {
		return Report{}, fmt.Errorf("expected owner-integrations.v1 with a site ID and integrations map")
	}
	report := Report{Schema: "owner-integration-report.v1", Site: cfg.Site, Configured: map[string]string{}, LogSupplied: eventsPath != "", Decisions: []Decision{}}
	for key, provider := range cfg.Integrations {
		if !id.MatchString(key) || providers[provider] == "" {
			return Report{}, fmt.Errorf("invalid integration ID or unsupported provider in configuration: %q = %q", key, provider)
		}
		report.Configured[key] = providers[provider]
	}
	if eventsPath == "" {
		return report, nil
	}
	events, err := openExport(eventsPath)
	if err != nil {
		return Report{}, err
	}
	defer events.Close()
	const logLimit = 16 << 20
	limited := &io.LimitedReader{R: events, N: logLimit + 1}
	scanner := bufio.NewScanner(limited)
	for line := 1; scanner.Scan(); line++ {
		if len(bytes.TrimSpace(scanner.Bytes())) == 0 {
			continue
		}
		var e event
		if err := json.Unmarshal(scanner.Bytes(), &e, json.RejectUnknownMembers(true)); err != nil {
			return Report{}, fmt.Errorf("enforcement log line %d: %w", line, err)
		}
		if !id.MatchString(e.Site) || !id.MatchString(e.RequestID) || (e.IntegrationID != "" && !id.MatchString(e.IntegrationID)) || !model.ValidDetectorAction(e.Action) {
			return Report{}, fmt.Errorf("enforcement log line %d: invalid site, request_id, integration_id or action", line)
		}
		if e.Site == cfg.Site {
			report.Decisions = append(report.Decisions, Decision{RequestID: e.RequestID, Action: e.Action, IntegrationID: e.IntegrationID, Provider: report.Configured[e.IntegrationID]})
		}
	}
	if limited.N == 0 {
		return Report{}, fmt.Errorf("enforcement log exceeds 16 MiB")
	}
	if err := scanner.Err(); err != nil {
		return Report{}, fmt.Errorf("reading enforcement log: %w", err)
	}
	return report, nil
}
