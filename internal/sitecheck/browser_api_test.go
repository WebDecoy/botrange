package sitecheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

func TestBrowserAPISnapshotValidation(t *testing.T) {
	row := `{"script":"widget","api":"Document.title","operation":"read","count":0}`
	for _, tc := range []struct{ name, raw, want string }{
		{"zero", "[" + row + "]", "reported"},
		{"empty list", "[]", "unmonitored"},
		{"empty marker", "", "invalid"},
		{"missing count", strings.Replace("["+row+"]", `,"count":0`, "", 1), "invalid"},
		{"negative", strings.Replace("["+row+"]", ":0", ":-1", 1), "invalid"},
		{"arbitrary value", "[" + strings.Replace(row, `"count":0`, `"count":0,"value":"private"`, 1) + "]", "invalid"},
		{"duplicate row", "[" + row + "," + row + "]", "invalid"},
		{"duplicate field", "[" + strings.Replace(row, `"count":0`, `"count":0,"count":1`, 1) + "]", "invalid"},
		{"invalid label", strings.Replace("["+row+"]", "widget", "<script>", 1), "invalid"},
		{"oversized", strings.Repeat(" ", browserAPIMaxBytes+1), "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := parseBrowserAPISnapshot(&tc.raw)
			if s.Status != tc.want || (s.Status == "reported" && (len(s.Rows) != 1 || *s.Rows[0].Count != 0)) || (s.Status != "reported" && len(s.Rows) != 0) {
				t.Fatalf("got %+v", s)
			}
		})
	}
	if s := parseBrowserAPISnapshot(nil); s.Status != "unmonitored" {
		t.Fatal(s)
	}
}

func TestBrowserAPICountersInRenderedDocument(t *testing.T) {
	chrome := FindChrome()
	if chrome == "" {
		t.Skip("Chrome unavailable")
	}
	page, err := os.ReadFile(filepath.Join("..", "..", "examples", "check", "browser-api.html"))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			_, _ = w.Write(page)
		} else {
			_, _ = w.Write([]byte("<p>Plain page</p>"))
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	alloc, stop := chromedp.NewExecAllocator(ctx, chromedp.ExecPath(chrome), chromedp.Flag("headless", "new"), chromedp.Flag("disable-background-networking", true))
	defer stop()
	tab, closeTab := chromedp.NewContext(alloc)
	defer closeTab()
	first, err := navigate(tab, server.URL, 0)
	if err != nil {
		t.Fatal(err)
	}
	s := first.browserAPI[0]
	if s.Status != "reported" || len(s.Rows) != 2 || *s.Rows[0].Count != 1 || *s.Rows[1].Count != 0 {
		t.Fatalf("initial snapshot: %+v", s)
	}
	if _, err := chromedp.Run(tab, chromedp.Evaluate[bool](`(document.querySelector("button").click(), true)`)); err != nil {
		t.Fatal(err)
	}
	s = browserAPISnapshot(tab)
	if len(s.Rows) != 2 || *s.Rows[0].Count != 2 || *s.Rows[1].Count != 1 {
		t.Fatalf("updated snapshot: %+v", s)
	}
	second, err := navigate(tab, server.URL+"/plain", 0)
	if err != nil || second.browserAPI[0].Status != "unmonitored" {
		t.Fatalf("plain document: %+v %v", second, err)
	}
}
