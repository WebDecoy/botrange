package uiserver

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/evidencebundle"
)

func TestReports(t *testing.T) {
	v, err := compileSchemas(os.DirFS("../../schemas"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := v.load([]string{
		"../../ui/public/samples/commerce.json", "../../ui/public/samples/commerce-prior.json",
		"../../ui/public/samples/scheduling-prior.json", "../../ui/public/samples/matrix.json",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	s := selection{Baseline: files[1].Report, Current: files[0].Report, SHA: fmt.Sprintf("%x", sha256.Sum256([]byte(files[1].Report)))}
	c, err := v.compare(s)
	if err != nil || !c.Comparable || c.New != 1 {
		t.Fatalf("comparison: %+v %v", c, err)
	}
	s.Current = files[2].Report
	if c, err := v.compare(s); err != nil || c.Comparable {
		t.Fatalf("incompatible reports %+v %v", c, err)
	}
	s.SHA = "tampered"
	if _, err := v.compare(s); err == nil {
		t.Fatal("tampered digest")
	}
	for _, bad := range []string{"{}", strings.Replace(files[0].Report, "assessment.v1", "assessment.v2", 1), strings.Replace(files[3].Report, `"planned":7`, `"planned":9`, 1)} {
		if bad != files[3].Report && v.check([]byte(bad)) == nil {
			t.Fatal("invalid report accepted")
		}
	}
}

func TestBundleStatusMetadataAndInertArchivedHTML(t *testing.T) {
	v, err := compileSchemas(os.DirFS("../../schemas"))
	if err != nil {
		t.Fatal(err)
	}
	source := t.TempDir()
	report, err := os.ReadFile("../../ui/public/samples/commerce.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "assessment.json"), report, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "index.html"), []byte(`<script>throw new Error("must remain inert")</script>`), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "assessment.brbundle")
	if _, err := evidencebundle.Create(source, bundle); err != nil {
		t.Fatal(err)
	}
	items, err := v.load([]string{bundle}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].BundleIntegrity != "verified" || items[0].BundleAuthentication != "unsigned" {
		t.Fatalf("bundle status: %+v", items)
	}
	if strings.Contains(items[0].Report, "script") || items[0].Report != string(report) {
		t.Fatal("archived HTML was exposed to the reader")
	}
}
func TestLoopbackSession(t *testing.T) {
	v := &viewer{host: "127.0.0.1:4567", start: time.Now(), cookie: "br_test", code: "once", key: "session", csrf: "check", files: os.DirFS("../../ui/public")}
	var cookie *http.Cookie
	request := func(route, host, origin, csrf string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", "http://"+host+"/"+route, strings.NewReader("{}"))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Bootstrap", "once")
		r.Header.Set("X-CSRF", csrf)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		v.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s: got %d want %d", route, w.Code, want)
		}
		if cs := w.Result().Cookies(); len(cs) > 0 {
			cookie = cs[0]
			if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
				t.Fatal("weak cookie")
			}
		}
	}
	local := "http://" + v.host
	request("api/library", v.host, local, "", 403)
	request("api/open", "foreign", local, "", 403)
	request("api/open", v.host, "https://other.test", "", 403)
	request("api/open", v.host, local, "", 204)
	request("api/open", v.host, local, "", 403)
	request("api/library", v.host, local, "", 200)
	request("api/models", v.host, local, "", 403)
	request("api/models", v.host, local, v.csrf, 400) // no user-supplied input
	request("api/check", v.host, local, "", 403)
	request("api/check", v.host, local, v.csrf, 422)
	request("api/models", v.host, local, "", 403)
	request("api/models", v.host, local, v.csrf, 400) // model listing takes no input
	request("api/bot-check", v.host, local, "", 403)
	request("api/bot-check", v.host, local, v.csrf, 400) // missing URL
	request("api/start", v.host, local, v.csrf, 404)
	request("api/read", v.host, local, v.csrf, 404)
	v.used.Store(false)
	v.start = time.Now().Add(-6 * time.Minute)
	request("api/open", v.host, local, "", 403)
}

func TestFeedWorkerHasSeparateConnectionPolicy(t *testing.T) {
	v := &viewer{host: "127.0.0.1:12345", files: os.DirFS("../../ui/public")}
	for path, want := range map[string]string{"/": "connect-src 'self';", "/health-feed.js": "connect-src https:;"} {
		r := httptest.NewRequest("GET", "http://"+v.host+path, nil)
		w := httptest.NewRecorder()
		v.ServeHTTP(w, r)
		if !strings.Contains(w.Header().Get("Content-Security-Policy"), want) {
			t.Errorf("wrong connection policy for %s", path)
		}
	}
}
