package proxyfixture

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/webdecoy/botrange/internal/scope"
)

type Handler struct {
	Log *slog.Logger
}

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
		return
	}
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "invalid CONNECT destination", http.StatusBadRequest)
		return
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		http.Error(w, "fixture requires an IP-pinned destination", http.StatusForbidden)
		return
	}
	address = address.Unmap()
	if !address.IsLoopback() && !address.IsPrivate() {
		http.Error(w, "fixture permits only loopback or private destinations", http.StatusForbidden)
		return
	}
	if _, err := scope.CanonicalPort(port); err != nil {
		http.Error(w, "invalid CONNECT port", http.StatusBadRequest)
		return
	}
	destination, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(r.Context(), "tcp", net.JoinHostPort(address.String(), port))
	if err != nil {
		http.Error(w, "fixture destination unavailable", http.StatusBadGateway)
		return
	}
	defer destination.Close()
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "CONNECT unavailable", http.StatusInternalServerError)
		return
	}
	client, buffer, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	_, _ = buffer.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	if err := buffer.Flush(); err != nil {
		return
	}
	if h.Log != nil {
		h.Log.Info("local upstream proxy fixture CONNECT", "destination_ip", address.String(), "destination_port", port)
	}
	done := make(chan struct{}, 1)
	go func() {
		_, _ = io.Copy(destination, client)
		done <- struct{}{}
	}()
	_, _ = io.Copy(client, destination)
	select {
	case <-done:
	case <-time.After(time.Second):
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
		return server.Shutdown(shutdown)
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve local upstream proxy fixture: %w", err)
	}
}
