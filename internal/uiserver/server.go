// Package uiserver serves a read-only, single-session loopback report viewer.
package uiserver

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/webdecoy/botrange/internal/coverage"
	"github.com/webdecoy/botrange/internal/evidencebundle"
	"github.com/webdecoy/botrange/internal/investigation"
	"github.com/webdecoy/botrange/internal/model"
)

//go:embed static
var assets embed.FS

type viewer struct {
	runBotCheck func(context.Context, string, io.Writer) error
	checking    atomic.Bool
	// visits is the AI visitor's current series of runs on one site. Only the
	// request that holds checking reads or changes it.
	visits                        *visitSeries
	files                         fs.FS
	host, code, key, csrf, cookie string
	used                          atomic.Bool
	start                         time.Time
	checks                        validators
	library                       []libraryItem
	coverageHistory               *coverage.History
	trustedPublicKey, view        string
}

// HealthView starts the workbench on the Site health page.
const HealthView = "health"

func Run(ctx context.Context, out io.Writer, paths []string, trustedPublicKey, historyRoot, view string, launch func(string) error, check func(context.Context, string, io.Writer) error) error {
	return run(ctx, out, paths, trustedPublicKey, historyRoot, view, nil, launch, check)
}

// RunCoverage opens the aggregate snapshot view without loading sample
// reports or exposing a path-based API.
func RunCoverage(ctx context.Context, out io.Writer, h coverage.History) error {
	return run(ctx, out, nil, "", "", "", &h, nil, nil)
}

func run(ctx context.Context, out io.Writer, paths []string, trustedPublicKey, historyRoot, view string, summary *coverage.History, launch func(string) error, check func(context.Context, string, io.Writer) error) error {
	files, err := workbenchFiles()
	if err != nil {
		return err
	}
	dir, _ := fs.Sub(files, "schemas")
	checks, err := compileSchemas(dir)
	if err != nil {
		return err
	}
	var reports []libraryItem
	if len(paths) > 0 {
		reports, err = checks.load(paths, trustedPublicKey)
	}
	if err != nil {
		return err
	}
	history, err := checks.loadHistory(historyRoot, trustedPublicKey)
	if err != nil {
		return err
	}
	library := make([]libraryItem, 0, len(history)+len(reports))
	if historyRoot != "" {
		library = append(library, history...)
	}
	library = append(library, reports...)
	return serve(ctx, out, &viewer{
		files: files, trustedPublicKey: trustedPublicKey, checks: checks, library: library,
		runBotCheck: check, coverageHistory: summary, view: view,
	}, launch)
}

func workbenchFiles() (fs.FS, error) {
	files, _ := fs.Sub(assets, "static/build/browser")
	if _, err := fs.Stat(files, "index.html"); err != nil {
		return nil, errors.New("workbench assets missing. Run make ui in the source checkout, then use bin/botrange ui")
	}
	return files, nil
}

func serve(ctx context.Context, out io.Writer, v *viewer, launch func(string) error) error {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	v.host, v.start = ln.Addr().String(), time.Now()
	v.code, v.key, v.csrf, v.cookie = rand.Text(), rand.Text(), rand.Text(), "br_"+rand.Text()
	server := &http.Server{Handler: v, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16384}
	link := "http://" + v.host + "/#" + v.code
	if v.view != "" {
		link += "/" + v.view
	}
	fmt.Fprintf(out, "Open this one-time link locally within five minutes. Keep it private.\n%s\n", link)
	if launch != nil {
		// A desktop opener may wait for the browser to exit. Serve the link immediately.
		go func() {
			if launch(link) != nil {
				fmt.Fprintln(out, "Could not open the browser. Use the link above.")
			}
		}()
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Hour)
	defer cancel()
	go func() { <-ctx.Done(); server.Close() }()
	if err := server.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func equal(a, b string) bool { return b != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (v *viewer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	connect := "'self'"
	if r.URL.Path == "/health-feed.js" {
		connect = "https:"
	}
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; worker-src 'self'; connect-src "+connect+"; base-uri 'self'; frame-ancestors 'none'; form-action 'none'")
	deny := func() { http.Error(w, "Local session required", 403) }
	origin := r.Header.Get("Origin")
	if r.Host != v.host || (origin != "" && origin != "http://"+v.host) || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		deny()
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/")
	if !strings.HasPrefix(name, "api/") {
		if name == "" {
			name = "index.html"
		}
		if r.Method != "GET" || !fs.ValidPath(name) || strings.HasPrefix(name, "samples/") || strings.HasPrefix(name, "schemas/") {
			http.NotFound(w, r)
			return
		}
		data, err := fs.ReadFile(v.files, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		h.Set("Content-Type", mime.TypeByExtension(path.Ext(name)))
		w.Write(data)
		return
	}
	mediaType := "application/json"
	if name == "api/bundle" {
		mediaType = "application/octet-stream"
	}
	if r.Method != "POST" || origin != "http://"+v.host || r.Header.Get("Content-Type") != mediaType {
		deny()
		return
	}
	h.Set("Content-Type", "application/json")
	if name == "api/open" {
		if time.Since(v.start) > 5*time.Minute || !equal(r.Header.Get("X-Bootstrap"), v.code) || !v.used.CompareAndSwap(false, true) {
			deny()
			return
		}
		http.SetCookie(w, &http.Cookie{Name: v.cookie, Value: v.key, Path: "/api/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: 8 * 3600})
		w.WriteHeader(204)
		return
	}
	c, err := r.Cookie(v.cookie)
	if err != nil || !v.used.Load() || !equal(c.Value, v.key) {
		deny()
		return
	}
	if name == "api/library" {
		payload := map[string]any{"csrf": v.csrf, "library": v.library}
		if v.coverageHistory != nil {
			payload["coverageHistory"] = v.coverageHistory
		}
		json.NewEncoder(w).Encode(payload)
		return
	}
	if v.coverageHistory != nil || !equal(r.Header.Get("X-CSRF"), v.csrf) {
		deny()
		return
	}
	switch name {
	case "api/bot-check":
		v.botCheck(w, r)
		return
	case "api/ai-visitor":
		v.aiVisitor(w, r, model.DefaultLMStudioEndpoint)
		return
	case "api/models":
		if r.ContentLength != 0 {
			http.Error(w, "Model listing takes no input", http.StatusBadRequest)
			return
		}
		json.NewEncoder(w).Encode(localCatalogs(r.Context()))
		return
	case "api/bundle":
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, evidencebundle.MaxArchiveBytes))
		if err != nil {
			break
		}
		bundle, err := evidencebundle.ReadBytes(b, v.trustedPublicKey)
		if err != nil || v.checks.check(bundle.Assessment) != nil {
			break
		}
		json.NewEncoder(w).Encode(verifiedBundle(bundle))
		return
	case "api/investigation":
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReport))
		var artifact investigation.Artifact
		if err == nil && v.checks.validateDocument(b, investigation.ArtifactSchema) == nil &&
			json.Unmarshal(b, &artifact) == nil && investigation.ValidateArtifact(artifact) == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	case "api/check":
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReport))
		if err == nil && v.checks.check(b) == nil {
			w.WriteHeader(204)
			return
		}
	case "api/compare":
		var s selection
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 3*maxReport))
		d.DisallowUnknownFields()
		if d.Decode(&s) == nil && d.Decode(new(any)) == io.EOF {
			if comparison, err := v.checks.compare(s); err == nil {
				json.NewEncoder(w).Encode(comparison)
				return
			}
		}
	default:
		http.NotFound(w, r)
		return
	}
	http.Error(w, "Invalid report or comparison", 422)
}
