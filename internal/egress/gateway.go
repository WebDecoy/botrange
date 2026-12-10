package egress

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/scope"
)

const AuthScheme = "BotRange"

type Gateway struct {
	policy  *scope.Policy
	tracker *Tracker
	health  model.HealthGuard
	log     *slog.Logger
	client  *http.Client
	mu      sync.Mutex
	errors  int
	limits  int
}

func New(target model.TargetConfig, aggregate model.Budget, cells []model.Cell, health model.HealthGuard, log *slog.Logger) (*Gateway, error) {
	policy, err := scope.New(target)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{Proxy: nil, DialContext: policy.DialContext, DisableCompression: true, ForceAttemptHTTP2: false}
	return &Gateway{policy: policy, tracker: NewTracker(aggregate, cells), health: health, log: log, client: &http.Client{Transport: transport, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/__botrange_gateway_health" && !r.URL.IsAbs() {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{\"status\":\"ok\"}\n"))
		return
	}
	cellID, ok := authenticateRequest(r)
	if !ok {
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	reservation, err := g.tracker.Reserve(cellID, r.Method, time.Now())
	if err != nil {
		g.deny(w, err)
		return
	}
	defer reservation.Finish()
	if r.Method == http.MethodConnect {
		g.connect(w, r, reservation, cellID)
		return
	}
	if !r.URL.IsAbs() {
		http.Error(w, "absolute proxy URL required", http.StatusBadRequest)
		return
	}
	if len(r.TransferEncoding) > 0 || (r.Body != nil && r.Body != http.NoBody && r.ContentLength < 0) {
		g.deny(w, fmt.Errorf("%w: chunked or indeterminate request bodies are not accepted", ErrUnsupportedFraming))
		return
	}
	if _, err := g.policy.ValidateURL(r.Context(), r.URL); err != nil {
		g.deny(w, err)
		return
	}
	if r.ContentLength > 0 {
		if err := reservation.SpendBytes(r.ContentLength); err != nil {
			g.deny(w, err)
			return
		}
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Header = r.Header.Clone()
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("X-BotRange-Cell")
	removeHopByHop(out.Header)
	started := time.Now()
	response, err := g.client.Do(out)
	latency := time.Since(started)
	if err != nil {
		g.recordHealth(0, latency)
		http.Error(w, "scoped upstream request failed", http.StatusBadGateway)
		g.log.Warn("upstream request failed", "cell_id", cellID, "error", err)
		return
	}
	defer response.Body.Close()
	g.recordHealth(response.StatusCode, latency)
	responseBytesPrecharged := false
	if response.ContentLength > 0 {
		if err := reservation.SpendBytes(response.ContentLength); err != nil {
			g.deny(w, err)
			return
		}
		responseBytesPrecharged = true
	}
	removeHopByHop(response.Header)
	for key, values := range response.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.Header().Set("X-BotRange-Egress-Provenance", "observer=egress;connection_altered=true")
	w.WriteHeader(response.StatusCode)
	buffer := make([]byte, 32<<10)
	for {
		n, readErr := response.Body.Read(buffer)
		if n > 0 {
			if !responseBytesPrecharged {
				if err := reservation.SpendBytes(int64(n)); err != nil {
					g.log.Warn("response byte budget exhausted", "cell_id", cellID)
					return
				}
			}
			if _, err := w.Write(buffer[:n]); err != nil {
				return
			}
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				g.log.Warn("upstream response read failed", "cell_id", cellID, "error", readErr)
			}
			return
		}
	}
}

func (g *Gateway) connect(w http.ResponseWriter, r *http.Request, reservation *Reservation, cellID string) {
	host := r.URL.Host
	if host == "" {
		host = r.Host
	}
	u := &url.URL{Scheme: "https", Host: host}
	if _, err := g.policy.ValidateURL(r.Context(), u); err != nil {
		g.deny(w, err)
		return
	}
	upstream, err := g.policy.DialContext(r.Context(), "tcp", host)
	if err != nil {
		g.deny(w, err)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "CONNECT unavailable", http.StatusInternalServerError)
		return
	}
	client, buffer, err := hijacker.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	defer client.Close()
	defer upstream.Close()
	_, _ = buffer.WriteString("HTTP/1.1 200 Connection Established\r\nProxy-Agent: BotRange\r\n\r\n")
	_ = buffer.Flush()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	copyBounded := func(dst net.Conn, src io.Reader) {
		buf := make([]byte, 32<<10)
		for {
			n, e := src.Read(buf)
			if n > 0 {
				if reservation.SpendBytes(int64(n)) != nil {
					cancel()
					return
				}
				if _, e = dst.Write(buf[:n]); e != nil {
					cancel()
					return
				}
			}
			if e != nil {
				cancel()
				return
			}
		}
	}
	go copyBounded(upstream, buffer)
	copyBounded(client, upstream)
	<-ctx.Done()
	g.log.Info("CONNECT tunnel closed", "cell_id", cellID, "target", host)
}

func (g *Gateway) deny(w http.ResponseWriter, err error) {
	g.log.Warn("egress denied", "error", err)
	reason := "scope"
	if errors.Is(err, ErrBudgetExceeded) {
		reason = "budget"
	} else if errors.Is(err, ErrKilled) {
		reason = "health-kill"
	}
	w.Header().Set("X-BotRange-Egress-Denial", reason)
	http.Error(w, "BotRange egress denied: "+err.Error(), http.StatusForbidden)
}

func (g *Gateway) recordHealth(status int, latency time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if status == http.StatusTooManyRequests {
		g.limits++
	}
	if status >= 500 {
		g.errors++
	}
	if (g.health.MaxRateLimits > 0 && g.limits >= g.health.MaxRateLimits) || (g.health.MaxServerErrors > 0 && g.errors >= g.health.MaxServerErrors) || (g.health.MaxLatencyMs > 0 && latency.Milliseconds() > int64(g.health.MaxLatencyMs)) {
		g.tracker.Kill()
	}
}

func authenticate(value string) (string, bool) {
	parts := strings.Fields(value)
	return func() (string, bool) {
		if len(parts) != 2 || parts[0] != AuthScheme || parts[1] == "" {
			return "", false
		}
		return parts[1], true
	}()
}

func authenticateRequest(r *http.Request) (string, bool) {
	if cellID, ok := authenticate(r.Header.Get("Proxy-Authorization")); ok {
		return cellID, true
	}
	cellID := strings.TrimSpace(r.Header.Get("X-BotRange-Cell"))
	if cellID == "" || strings.ContainsAny(cellID, " \t\r\n") {
		return "", false
	}
	return cellID, true
}
func removeHopByHop(header http.Header) {
	for _, key := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
		header.Del(key)
	}
}

func Serve(ctx context.Context, listen string, gateway *Gateway) error {
	server := &http.Server{Addr: listen, Handler: gateway, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10}
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(shutdownCtx)
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

var _ = bufio.ErrInvalidUnreadByte
var _ = fmt.Sprintf
