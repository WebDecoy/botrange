package targetfixture

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandlerExposesOnlyOrdinaryReadRoutes(t *testing.T) {
	handler := Handler{}
	tests := []struct {
		method string
		path   string
		status int
	}{
		{method: http.MethodGet, path: "/", status: http.StatusOK},
		{method: http.MethodGet, path: "/catalog", status: http.StatusOK},
		{method: http.MethodGet, path: "/_botrange/state", status: http.StatusNotFound},
		{method: http.MethodGet, path: "/_botrange/reset", status: http.StatusNotFound},
		{method: http.MethodGet, path: "/assets/botd.esm.js", status: http.StatusNotFound},
		{method: http.MethodPost, path: "/catalog", status: http.StatusMethodNotAllowed},
	}
	for _, test := range tests {
		t.Run(test.method+" "+test.path, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.path, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status=%d want=%d", response.Code, test.status)
			}
			if test.path == "/" && !strings.Contains(response.Body.String(), `href="data:,"`) {
				t.Fatalf("root page must suppress incidental browser favicon traffic: %s", response.Body.String())
			}
		})
	}
}
