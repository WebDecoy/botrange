package worker

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

func TestBrowserFetchArguments(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		t.Skip("Chrome not installed")
	}
	const data = "line one\nO'Reilly \"quoted\" & café"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<title>test</title>")
			return
		}
		b, err := io.ReadAll(r.Body)
		if err != nil || string(b) != data || r.Method != "POST" || r.Header.Get("X-Label") != "a \"quote\"" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	opts := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.ExecPath(chrome))
	alloc, stop := chromedp.NewExecAllocator(context.Background(), opts...)
	defer stop()
	ctx, cancel := chromedp.NewContext(alloc)
	defer cancel()
	ctx, timeout := context.WithTimeout(ctx, 30*time.Second)
	defer timeout()
	if _, err := chromedp.Run(ctx, chromedp.Navigate(srv.URL)); err != nil {
		t.Fatal(err)
	}
	result, err := browserFetch(ctx, srv.URL+"/echo", http.MethodPost, map[string]string{"X-Label": "a \"quote\""}, data)
	if err != nil || result.Status != 200 || result.Bytes != 2 || result.Error != "" {
		t.Fatalf("unexpected result %+v, err %v", result, err)
	}
}
