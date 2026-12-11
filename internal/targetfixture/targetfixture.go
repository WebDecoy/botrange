package targetfixture

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"
)

// Handler is an intentionally small owned-target fixture. It exposes ordinary
// read routes only and deliberately has no BotRange health, reset, state, or
// browser-detector asset endpoints.
type Handler struct {
	Log *slog.Logger
}

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.Log != nil {
		h.Log.Info("owned target fixture request", "method", r.Method, "path", r.URL.Path)
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method unavailable", http.StatusMethodNotAllowed)
		return
	}
	if value := r.Header.Get("DNT"); value != "" {
		w.Header().Set("X-Target-Observed-DNT", value)
	}
	if value := r.Header.Get("Sec-GPC"); value != "" {
		w.Header().Set("X-Target-Observed-Sec-GPC", value)
	}
	switch r.URL.Path {
	case "/":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><link rel="icon" href="data:,"></head><body><a href="/catalog">Catalog</a></body></html>`))
	case "/catalog":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"id":"fixture-1"}]}`))
	default:
		http.NotFound(w, r)
	}
}

func Serve(ctx context.Context, listen string, log *slog.Logger) error {
	server := &http.Server{Addr: listen, Handler: Handler{Log: log}, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10}
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
		return nil
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
