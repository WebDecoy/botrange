package worker

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

// Exercise the static function on CI without needing a browser sandbox.
// Inputs travel as separate arguments, including quotes and Unicode.
func TestBrowserFetchArguments(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	const payload = "line one\nO'Reilly \"quoted\" & café"
	script := `
 const assert = require("node:assert/strict");
 const request = ` + browserFetchFunction + `;
 const input = process.argv[1];
 globalThis.fetch = async (url, options) => {
   assert.equal(url, "/echo");
   assert.equal(options.method, "POST");
   assert.equal(options.body, input);
   assert.equal(options.headers["X-Label"], input);
   return new Response("ok");
 };
 (async () => {
   const send = limit => request("/echo", "POST", {"X-Label": input}, input, limit);
   const normal = await send(1048576);
   assert.equal(normal.error, "");
   assert.equal(normal.bytes, 2);
   assert.equal(normal.status, 200);
   assert.match((await send(1)).error, /exceeded/);
 })().catch(err => { console.error(err); process.exitCode = 1; });`
	if output, err := exec.CommandContext(ctx, node, "-e", script, payload).CombinedOutput(); err != nil {
		t.Fatalf("browser fetch check: %v: %s", err, output)
	}
}

// This integration check needs a host with a working Chrome sandbox.
func TestBrowserFetchChrome(t *testing.T) {
	chrome := os.Getenv("BOTRANGE_TEST_CHROME")
	if chrome == "" {
		t.Skip("set BOTRANGE_TEST_CHROME to a local Chrome executable")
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
