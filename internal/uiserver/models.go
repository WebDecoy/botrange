package uiserver

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Only these catalog requests leave the viewer. No browser-supplied host,
// session headers, report data, redirects or environment proxies.
var catalogClient = &http.Client{
	Transport:     &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Timeout:       2 * time.Second,
}

type catalog struct {
	Provider string       `json:"provider"`
	Status   string       `json:"status"`
	Models   []localModel `json:"models"`
}

type localModel struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Bytes int64  `json:"bytes"`
}

func localCatalogs(ctx context.Context) []catalog {
	return []catalog{
		readCatalog(ctx, catalogClient, "LM Studio", "http://127.0.0.1:1234/api/v1/models"),
		readCatalog(ctx, catalogClient, "Ollama", "http://127.0.0.1:11434/api/tags"),
	}
}

func readCatalog(ctx context.Context, client *http.Client, provider, endpoint string) catalog {
	c := catalog{Provider: provider, Status: "unavailable", Models: []localModel{}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return c
	}
	resp, err := client.Do(req)
	if err != nil {
		return c
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		c.Status = "restricted"
		return c
	}
	if resp.StatusCode != http.StatusOK {
		return c
	}
	const maxBytes = 2 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	var payload struct {
		Models []struct {
			Key       string `json:"key"`
			Type      string `json:"type"`
			SizeBytes int64  `json:"size_bytes"`
			Name      string `json:"name"`
			Size      int64  `json:"size"`
		} `json:"models"`
	}
	if err != nil || len(data) > maxBytes || json.Unmarshal(data, &payload) != nil || payload.Models == nil || len(payload.Models) > 2048 {
		return c
	}
	seen := make(map[string]bool)
	for _, row := range payload.Models {
		m := localModel{ID: row.Name, Bytes: row.Size, Kind: "Model"}
		if provider == "LM Studio" {
			m.ID, m.Bytes = row.Key, row.SizeBytes
			switch row.Type {
			case "llm":
				m.Kind = "Language model"
			case "embedding":
				m.Kind = "Embedding model"
			case "decision":
				m.Kind = "Decision model"
			}
		}
		if m.ID == "" || len(m.ID) > 256 || strings.IndexFunc(m.ID, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 || strings.TrimSpace(m.ID) != m.ID || seen[m.ID] {
			continue
		}
		seen[m.ID] = true
		c.Models = append(c.Models, m)
	}
	if len(payload.Models) > 0 && len(c.Models) == 0 {
		return c
	}
	slices.SortFunc(c.Models, func(a, b localModel) int { return strings.Compare(a.ID, b.ID) })
	c.Status = "ready"
	return c
}
