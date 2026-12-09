package appserver

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestReaderAssetCacheHeaders(t *testing.T) {
	a := newTestApp(t)
	router, err := apis.NewRouter(a.app)
	if err != nil {
		t.Fatal(err)
	}
	fsys := fstest.MapFS{
		"index.html":            &fstest.MapFile{Data: []byte("<!doctype html>")},
		"assets/app-abc123.css": &fstest.MapFile{Data: []byte("body{color:black}")},
		"assets/dir-123.css":    &fstest.MapFile{Mode: fs.ModeDir},
	}
	registerReaderFS(&core.ServeEvent{App: a.app, Router: router}, fsys, false)
	handler, err := router.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		path      string
		wantCode  int
		wantCache string
	}{
		{
			name:      "index is no-store",
			path:      "/",
			wantCode:  http.StatusOK,
			wantCache: "no-store",
		},
		{
			name:      "existing asset is immutable",
			path:      "/assets/app-abc123.css",
			wantCode:  http.StatusOK,
			wantCache: "public, max-age=31536000, immutable",
		},
		{
			name:      "missing css asset is 404 no-store",
			path:      "/assets/doesnotexist-12345.css",
			wantCode:  http.StatusNotFound,
			wantCache: "no-store",
		},
		{
			name:      "missing js asset is 404 no-store",
			path:      "/assets/doesnotexist-12345.js",
			wantCode:  http.StatusNotFound,
			wantCache: "no-store",
		},
		{
			name:      "directory asset is 404 no-store",
			path:      "/assets/dir-123.css",
			wantCode:  http.StatusNotFound,
			wantCache: "no-store",
		},
		{
			name:      "invalid asset extension is 404 no-store",
			path:      "/assets/bad.html",
			wantCode:  http.StatusNotFound,
			wantCache: "no-store",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8096"+tc.path, nil)
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("GET %s: got status %d, want %d (body: %s)", tc.path, rec.Code, tc.wantCode, rec.Body.String())
			}
			gotCache := rec.Header().Get("Cache-Control")
			if gotCache != tc.wantCache {
				t.Fatalf("GET %s: Cache-Control = %q, want %q", tc.path, gotCache, tc.wantCache)
			}
			if tc.wantCode != http.StatusOK && (strings.Contains(gotCache, "public") || strings.Contains(gotCache, "immutable")) {
				t.Fatalf("GET %s: error response must never be cacheable, got %q", tc.path, gotCache)
			}
		})
	}
}

func TestPublicRouteErrorsAreNoStore(t *testing.T) {
	a := newTestApp(t)
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	domain := "reader.example.com"
	hosted := newPublicHandler(testRT, a.app, domain, next, publicHandlerOptions{hosted: true}, nil)
	plain := publicHTTPHandler(domain, func(h http.Handler) http.Handler { return h })

	cases := []struct {
		name     string
		handler  http.Handler
		method   string
		target   string
		host     string
		origin   string
		wantCode int
	}{
		{
			name:     "unexpected host",
			handler:  hosted,
			method:   http.MethodGet,
			target:   "https://evil.example/",
			host:     "evil.example",
			wantCode: http.StatusForbidden,
		},
		{
			name:     "unexpected origin",
			handler:  hosted,
			method:   http.MethodGet,
			target:   "https://" + domain + "/",
			host:     domain,
			origin:   "https://evil.example",
			wantCode: http.StatusForbidden,
		},
		{
			name:     "escaped separator path",
			handler:  hosted,
			method:   http.MethodGet,
			target:   "https://" + domain + "/assets/a%2fb.css",
			host:     domain,
			wantCode: http.StatusNotFound,
		},
		{
			name:     "hosted disabled password auth route",
			handler:  hosted,
			method:   http.MethodPost,
			target:   "https://" + domain + "/api/collections/users/auth-with-password",
			host:     domain,
			wantCode: http.StatusNotFound,
		},
		{
			name:     "route outside allowlist",
			handler:  hosted,
			method:   http.MethodGet,
			target:   "https://" + domain + "/not-on-allowlist",
			host:     domain,
			wantCode: http.StatusNotFound,
		},
		{
			name:     "plain http post rejected",
			handler:  plain,
			method:   http.MethodPost,
			target:   "http://" + domain + "/",
			host:     domain,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "plain http unexpected host",
			handler:  plain,
			method:   http.MethodGet,
			target:   "http://evil.example/",
			host:     "evil.example",
			wantCode: http.StatusForbidden,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, tc.target, nil)
			req.Host = tc.host
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			tc.handler.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("%s: got status %d, want %d", tc.name, rec.Code, tc.wantCode)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("%s: Cache-Control = %q, want no-store", tc.name, got)
			}
		})
	}
}
