package uiserver

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestReports(t *testing.T) {
	v, err := compileSchemas(os.DirFS("../../schemas"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := v.load(os.DirFS("../../ui/public"), nil)
	if err != nil {
		t.Fatal(err)
	}
	s := selection{Baseline: files[1], Current: files[0], SHA: fmt.Sprintf("%x", sha256.Sum256([]byte(files[1])))}
	c, err := v.compare(s)
	if err != nil || !c.Comparable || c.New != 1 {
		t.Fatalf("comparison: %+v %v", c, err)
	}
	s.Current = files[2]
	if c, err := v.compare(s); err != nil || c.Comparable {
		t.Fatalf("incompatible reports %+v %v", c, err)
	}
	s.SHA = "tampered"
	if _, err := v.compare(s); err == nil {
		t.Fatal("tampered digest")
	}
	for _, bad := range []string{"{}", strings.Replace(files[0], "assessment.v1", "assessment.v2", 1), strings.Replace(files[3], `"planned":7`, `"planned":9`, 1)} {
		if bad != files[3] && v.check([]byte(bad)) == nil {
			t.Fatal("invalid report accepted")
		}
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
			if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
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
	request("api/check", v.host, local, "", 403)
	request("api/check", v.host, local, v.csrf, 422)
	request("api/start", v.host, local, v.csrf, 404)
	request("api/read", v.host, local, v.csrf, 404)
	v.used.Store(false)
	v.start = time.Now().Add(-6 * time.Minute)
	request("api/open", v.host, local, "", 403)
}
