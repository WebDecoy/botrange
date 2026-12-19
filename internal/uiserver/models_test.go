package uiserver

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestReadLocalCatalog(t *testing.T) {
	for _, tc := range []struct {
		provider, body, status string
		want                   []localModel
	}{
		{"LM Studio", `{"models":[{"key":"z","type":"embedding"},{"key":"a","type":"llm","size_bytes":1024,"path":"/private"},{"key":"a"},{"key":"bad\nname"}]}`, "ready", []localModel{{"a", "Language model", 1024}, {"z", "Embedding model", 0}}},
		{"Ollama", `{"models":[{"name":"demo:latest","size":2048}]}`, "ready", []localModel{{"demo:latest", "Model", 2048}}},
		{"Ollama", `{"models":[]}`, "ready", []localModel{}},
		{"Ollama", `{"models":[{}]}`, "unavailable", []localModel{}},
		{"Ollama", `{}`, "unavailable", []localModel{}},
		{"LM Studio", `{"models":[]}{}`, "unavailable", []localModel{}},
		{"LM Studio", `{"models":[]}` + strings.Repeat(" ", 2<<20), "unavailable", []localModel{}},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.ContentLength != 0 || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-CSRF") != "" {
					t.Error("unexpected request data")
				}
				fmt.Fprint(w, tc.body)
			}))
			defer server.Close()
			c := readCatalog(t.Context(), catalogClient, tc.provider, server.URL)
			if c.Status != tc.status || c.Provider != tc.provider || !reflect.DeepEqual(c.Models, tc.want) {
				t.Fatalf("unexpected catalog %+v", c)
			}
		})
	}
}

func TestCatalogRequiresDirectLocalResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/other", http.StatusFound)
		case "/restricted":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			t.Error("followed a redirect")
		}
	}))
	defer server.Close()
	for path, want := range map[string]string{"/redirect": "unavailable", "/restricted": "restricted"} {
		result := readCatalog(t.Context(), catalogClient, "LM Studio", server.URL+path)
		if result.Status != want || len(result.Models) > 0 {
			t.Fatalf("unexpected response %+v", result)
		}
	}
}
