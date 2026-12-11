package reference

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	corazaconf "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
)

const BuildVersion = "reference.v8"
const BotDVersion = "2.0.0"
const CaddyVersion = "2.11.9"
const CorazaCaddyVersion = "2.6.2"
const CaddyCRSVersion = "4.25.0"

type Server struct {
	mu            sync.Mutex
	requests      map[string][]time.Time
	detections    []referenceDetection
	nextDetection int
	accounts      map[string]string
	orders        int
	log           *slog.Logger
	waf           coraza.WAF
	botD          []byte
	topology      string
}

const webDecoyFixtureOrganization = "00000000-0000-0000-0000-000000000001"
const webDecoyFixtureToken = "local-contract-fixture"

type referenceDetection struct {
	ID                   string         `json:"id"`
	Timestamp            time.Time      `json:"timestamp"`
	UserAgent            string         `json:"user_agent"`
	RequestedPath        string         `json:"requested_path"`
	UnifiedScore         float64        `json:"unified_score"`
	ThreatCategory       string         `json:"threat_category"`
	ThreatLevel          string         `json:"threat_level"`
	ActionTaken          string         `json:"action_taken"`
	ScorerVersion        string         `json:"scorer_version"`
	EvidenceCompleteness float64        `json:"evidence_completeness"`
	Metadata             map[string]any `json:"metadata"`
}

func New(log *slog.Logger) (*Server, error) {
	waf, err := newCRS()
	if err != nil {
		return nil, fmt.Errorf("initialize Coraza CRS: %w", err)
	}
	assetPath := os.Getenv("BOTRANGE_BOTD_ASSET")
	if assetPath == "" {
		assetPath = "/usr/share/botrange/botd.esm.js"
	}
	botD, readErr := os.ReadFile(assetPath)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return nil, fmt.Errorf("read BotD asset: %w", readErr)
	}
	return &Server{requests: map[string][]time.Time{}, accounts: map[string]string{}, log: log, waf: waf, botD: botD, topology: "embedded-coraza-test-server"}, nil
}

// NewBackend creates the application backend used only behind the pinned
// Caddy and Coraza reference stack. It deliberately does not run a second WAF.
func NewBackend(log *slog.Logger) (*Server, error) {
	assetPath := os.Getenv("BOTRANGE_BOTD_ASSET")
	if assetPath == "" {
		assetPath = "/usr/share/botrange/botd.esm.js"
	}
	botD, err := os.ReadFile(assetPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read BotD asset: %w", err)
	}
	return &Server{requests: map[string][]time.Time{}, accounts: map[string]string{}, log: log, botD: botD, topology: "caddy-coraza"}, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /", s.home)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /signup", s.signup)
	mux.HandleFunc("POST /checkout", s.checkout)
	mux.HandleFunc("GET /search", s.search)
	mux.HandleFunc("GET /catalog", s.catalog)
	mux.HandleFunc("GET /products/{id}", s.product)
	mux.HandleFunc("GET /api/products/{id}", s.apiProduct)
	mux.HandleFunc("GET /api/organizations/{organization_id}/detections", s.webDecoyDetections)
	mux.HandleFunc("GET /assets/botd.esm.js", s.botDAsset)
	mux.HandleFunc("POST /_botrange/reset", s.reset)
	mux.HandleFunc("GET /_botrange/state", s.state)
	mux.HandleFunc("GET /_botrange/conformance/oversized-gzip", s.oversizedGzip)
	handler := s.instrument(mux)
	if s.waf != nil {
		return s.coraza(handler)
	}
	return handler
}

func (s *Server) oversizedGzip(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Encoding", "gzip")
	compressed := gzip.NewWriter(w)
	chunk := strings.Repeat("A", 32<<10)
	for i := 0; i < 64; i++ {
		_, _ = compressed.Write([]byte(chunk))
	}
	_ = compressed.Close()
}

func (s *Server) instrument(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		classification, action, score, signal := "unknown", "allow", 0.0, "control-plane"
		if !isControlPath(r.URL.Path) {
			classification, action, score, signal = s.observe(r)
		}
		w.Header().Set("X-BotRange-Reference-Classification", classification)
		w.Header().Set("X-BotRange-Reference-Action", action)
		w.Header().Set("X-BotRange-Reference-Score", strconv.FormatFloat(score, 'f', 3, 64))
		w.Header().Set("X-BotRange-Reference-Signal", signal)
		w.Header().Set("X-BotRange-Reference-Version", BuildVersion)
		w.Header().Set("X-BotRange-Observer", "target")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Expose-Headers", "*")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if action == "throttle" {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("rate limited by local reference detector\n"))
		} else {
			next.ServeHTTP(w, r)
		}
		s.log.Info("reference request", "method", r.Method, "path", r.URL.Path, "classification", classification, "action", action, "duration_ms", time.Since(started).Milliseconds())
	})
}

func isControlPath(path string) bool {
	return strings.HasPrefix(path, "/_botrange/") || strings.HasPrefix(path, "/assets/") || strings.HasPrefix(path, "/api/organizations/") || path == "/healthz"
}

func (s *Server) observe(r *http.Request) (classification, action string, score float64, signal string) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	ua := strings.ToLower(r.UserAgent())
	key := host + "\x00" + ua
	now := time.Now()
	s.mu.Lock()
	recent := s.requests[key]
	cut := now.Add(-10 * time.Second)
	kept := recent[:0]
	for _, at := range recent {
		if at.After(cut) {
			kept = append(kept, at)
		}
	}
	kept = append(kept, now)
	s.requests[key] = kept
	count := len(kept)
	s.mu.Unlock()

	classification, action, score, signal = "unknown", "allow", 0.1, "insufficient-evidence"
	if strings.Contains(ua, "botrange") || strings.Contains(ua, "go-http-client") || strings.Contains(ua, "curl/") {
		classification, action, score, signal = "automation", "monitor", 0.8, "automation-user-agent"
	}
	if strings.HasPrefix(r.URL.Path, "/.") || strings.Contains(r.URL.Path, "swagger") || strings.Contains(r.URL.Path, "backup") {
		classification, action, score, signal = "automation", "monitor", 0.9, "footprinting-path"
	}
	if count >= 5 {
		classification, action, score, signal = "automation", "throttle", 0.97, "bounded-request-burst"
	}
	category, level, recordedAction := "unknown", "LOW", "log"
	if classification == "automation" {
		category = "scraper"
	}
	if score >= 0.9 {
		level = "HIGH"
	} else if score >= 0.7 {
		level = "MEDIUM"
	}
	if action == "throttle" {
		recordedAction = "rate_limit"
	}
	s.mu.Lock()
	s.nextDetection++
	s.detections = append(s.detections, referenceDetection{ID: fmt.Sprintf("local-detection-%06d", s.nextDetection), Timestamp: now.UTC(), UserAgent: r.UserAgent(), RequestedPath: r.URL.RequestURI(), UnifiedScore: score * 100, ThreatCategory: category, ThreatLevel: level, ActionTaken: recordedAction, ScorerVersion: "fixture-unified-v1", EvidenceCompleteness: 1, Metadata: map[string]any{"page_url": r.URL.RequestURI()}})
	s.mu.Unlock()
	return
}

func (s *Server) webDecoyDetections(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("organization_id") != webDecoyFixtureOrganization {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+webDecoyFixtureToken {
		http.Error(w, "local contract fixture authorization required", http.StatusUnauthorized)
		return
	}
	start, startErr := time.Parse(time.RFC3339Nano, r.URL.Query().Get("start_date"))
	end, endErr := time.Parse(time.RFC3339Nano, r.URL.Query().Get("end_date"))
	if startErr != nil || endErr != nil || end.Before(start) {
		http.Error(w, "bounded start_date and end_date are required", http.StatusBadRequest)
		return
	}
	pageSize, err := strconv.Atoi(r.URL.Query().Get("page_size"))
	if err != nil || pageSize < 1 || pageSize > 100 || r.URL.Query().Get("page") != "1" {
		http.Error(w, "bounded first page is required", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	items := make([]referenceDetection, 0, pageSize)
	for _, detection := range s.detections {
		if detection.Timestamp.Before(start) || detection.Timestamp.After(end) {
			continue
		}
		items = append(items, detection)
		if len(items) == pageSize {
			break
		}
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items), "total_capped": false, "page": 1, "page_size": pageSize, "has_more": false})
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	corazaVersion, crsVersion, caddyVersion, pluginVersion := corazaconf.Version, crs.Version, "", ""
	if s.topology == "caddy-coraza" {
		corazaVersion, crsVersion, caddyVersion, pluginVersion = "3.8.1", CaddyCRSVersion, CaddyVersion, CorazaCaddyVersion
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "build": BuildVersion, "topology": s.topology, "botd_version": BotDVersion, "botd_available": len(s.botD) > 0, "caddy_version": caddyVersion, "coraza_caddy_version": pluginVersion, "coraza_version": corazaVersion, "crs_version": crsVersion})
}

func (s *Server) botDAsset(w http.ResponseWriter, _ *http.Request) {
	if len(s.botD) == 0 {
		http.Error(w, "BotD asset unavailable in this build", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("X-BotD-Version", BotDVersion)
	_, _ = w.Write(s.botD)
}
func (s *Server) home(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<!doctype html><html><head><link rel="icon" href="data:,"></head><body><h1>BotRange reference target</h1><nav><a href="/catalog">Catalog</a><a href="/search?q=fixture">Search</a></nav></body></html>`))
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	user, password := r.Form.Get("username"), r.Form.Get("password")
	s.mu.Lock()
	expected, ok := s.accounts[user]
	s.mu.Unlock()
	if ok && expected == password {
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": true})
		return
	}
	writeJSON(w, http.StatusUnauthorized, map[string]any{"authenticated": false})
}

func (s *Server) signup(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	user := r.Form.Get("username")
	if !strings.HasPrefix(user, "synthetic-") {
		http.Error(w, "reference target accepts synthetic accounts only", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.accounts[user] = r.Form.Get("password")
	s.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]any{"created": true})
}

func (s *Server) checkout(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if r.Form.Get("payment_token") != "synthetic-payment-token" {
		http.Error(w, "synthetic payment token required", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.orders++
	order := s.orders
	s.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]any{"order_id": fmt.Sprintf("synthetic-%d", order)})
}

func (s *Server) search(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"query": r.URL.Query().Get("q"), "results": []string{"fixture-one", "fixture-two"}})
}
func (s *Server) catalog(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"products": []int{1, 2, 3, 4}})
}
func (s *Server) product(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, "<!doctype html><html><body><h1>Fixture product %s</h1></body></html>", r.PathValue("id"))
}
func (s *Server) apiProduct(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"id": r.PathValue("id"), "name": "Fixture product"})
}

func (s *Server) reset(w http.ResponseWriter, r *http.Request) {
	if !isLoopback(r.RemoteAddr) {
		http.Error(w, "loopback only", http.StatusForbidden)
		return
	}
	s.mu.Lock()
	s.requests = map[string][]time.Time{}
	s.detections = nil
	s.nextDetection = 0
	s.accounts = map[string]string{}
	s.orders = 0
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"reset": true})
}

func (s *Server) state(w http.ResponseWriter, r *http.Request) {
	if !isLoopback(r.RemoteAddr) {
		http.Error(w, "loopback only", http.StatusForbidden)
		return
	}
	s.mu.Lock()
	accounts, orders := len(s.accounts), s.orders
	s.mu.Unlock()
	digest := sha256.Sum256([]byte(fmt.Sprintf("accounts=%d;orders=%d", accounts, orders)))
	digestText := hex.EncodeToString(digest[:])
	w.Header().Set("X-BotRange-State-Digest", digestText)
	writeJSON(w, http.StatusOK, map[string]any{"accounts": accounts, "orders": orders, "state_digest": digestText})
}

func isLoopback(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	address := net.ParseIP(host)
	return address != nil && (address.IsLoopback() || address.IsPrivate())
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
