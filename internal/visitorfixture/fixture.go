// Package visitorfixture measures declared automation against a private,
// disposable HTTP fixture. No caller supplies a hostname, URL or page.
package visitorfixture

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/webdecoy/botrange/internal/coverage"
)

//go:embed policy.json
var policy []byte

// Policy returns the same document used by Run for standalone offline replay.
func Policy() string { return string(policy) }

type Options struct {
	BlockMonitor bool
	NoBrowser    bool
	Chrome       string
}

const (
	declaration = "X-BotRange-Synthetic-Visitor"
	decision    = "X-BotRange-Fixture-Decision"
	previewPage = `<meta property="og:title" content="BotRange preview">`
	qaPage      = `<!doctype html><title>Loading</title><script>document.title = "BotRange QA ready"</script>`
)

type fixture struct {
	blockMonitor bool
	consumed     atomic.Bool
}

func (f *fixture) handler(prefix string) http.Handler {
	mux := http.NewServeMux()
	// Only a declared visit to the intended route can receive a fixture
	// decision. A status from an unrelated request proves no intervention.
	visit := func(path, purpose, body string) {
		mux.HandleFunc("GET "+prefix+path, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.Header.Get(declaration) != purpose {
				http.Error(w, "missing declaration", http.StatusBadRequest)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'")
			if purpose == "monitor" && f.blockMonitor {
				w.Header().Set(decision, "block")
				http.Error(w, "blocked", http.StatusForbidden)
				return
			}
			w.Header().Set(decision, "allow")
			if purpose != "monitor" {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
			}
			_, _ = io.WriteString(w, body)
		})
	}
	visit("/health", "monitor", "ok")
	visit("/preview", "link-preview", previewPage)
	visit("/qa", "qa-browser", qaPage)
	// The preview must leave a fresh one-use link usable for its recipient.
	mux.HandleFunc("POST "+prefix+"/confirm", func(w http.ResponseWriter, r *http.Request) {
		if !f.consumed.CompareAndSwap(false, true) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

// Run executes one fixed suite. The observations are returned for offline
// reproduction using the same policy and coverage evaluator.
func Run(ctx context.Context, opts Options) (coverage.Report, []byte, error) {
	server := &fixture{blockMonitor: opts.BlockMonitor}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return coverage.Report{}, nil, fmt.Errorf("start local visitors fixture: %w", err)
	}
	prefix := "/" + rand.Text()
	base := "http://" + listener.Addr().String() + prefix
	srv := &http.Server{Handler: server.handler(prefix), ReadHeaderTimeout: 3 * time.Second}
	go srv.Serve(listener)
	defer srv.Close()

	transport := &http.Transport{DisableKeepAlives: true}
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	monitor, _ := visitHTTP(ctx, client, base+"/health", "uptime", "monitor", "ok")
	preview, previewed := visitHTTP(ctx, client, base+"/preview", "preview", "link-preview", previewPage)
	if previewed {
		consumed := server.consumed.Load()
		preview.Invitation.Consumed = &consumed
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/confirm", nil)
		if err != nil {
			return coverage.Report{}, nil, err
		}
		if resp, err := client.Do(req); err == nil {
			resp.Body.Close()
			// Only the fixture's two explicit confirmation outcomes are evidence.
			// A failed transport or server error leaves confirmation unmeasured.
			if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusConflict {
				confirmed := resp.StatusCode == http.StatusNoContent && server.consumed.Load()
				preview.Invitation.UserConfirmed = &confirmed
			}
		}
	}
	e := coverage.Evidence{Schema: "coverage-observations.v1", Suite: "visitors-v1", Source: "synthetic",
		Observations: []coverage.Observation{monitor, preview}}
	qa, reason := visitQA(ctx, base+"/qa", opts)
	if err := ctx.Err(); err != nil {
		return coverage.Report{}, nil, err
	}
	if reason != "" {
		e.Unavailable = map[string]string{"qa": reason}
	} else {
		e.Observations = append(e.Observations, qa)
	}
	data, err := json.Marshal(e)
	if err != nil {
		return coverage.Report{}, nil, err
	}
	report, err := coverage.EvaluateJSON(policy, data)
	return report, data, err
}

func observe(o *coverage.Observation, code int, action string, ready bool) {
	o.HTTPStatus = code
	switch action {
	case "allow", "block":
		o.DetectorAction = action
	}
	if code == http.StatusOK && ready {
		o.Outcome = "served"
	} else if code == http.StatusForbidden && action == "block" {
		o.Outcome = "blocked"
	}
}

func visitHTTP(ctx context.Context, client *http.Client, url, id, purpose, marker string) (coverage.Observation, bool) {
	o := coverage.Observation{ID: id, Purpose: purpose, Identity: "declared", Outcome: "unknown"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return o, false
	}
	req.Header.Set(declaration, purpose)
	req.Header.Set("User-Agent", "BotRange-Synthetic-"+purpose+"/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return o, false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	observe(&o, resp.StatusCode, resp.Header.Get(decision), err == nil && string(body) == marker)
	if purpose == "link-preview" {
		issued := len(resp.Header.Values("Set-Cookie")) > 0
		o.Invitation.SessionCreated = &issued
	}
	return o, true
}
