package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEntranceGateFor(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("path=" + r.URL.Path))
	})
	h := entranceGateFor("/secret", ok)

	cases := []struct {
		path   string
		status int
		body   string
	}{
		{"/", 404, ""},
		{"/login", 404, ""},
		{"/secret", 200, "path=/"},
		{"/secret/", 200, "path=/"},
		{"/secret/login", 200, "path=/login"},
		{"/api/health", 200, "path=/api/health"},
		{"/oast/tok123", 200, "path=/oast/tok123"},
		{"/_next/static/chunk.js", 200, "path=/_next/static/chunk.js"},
		{"/app.js", 200, "path=/app.js"},
		{"/favicon.ico", 200, "path=/favicon.ico"},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodGet, c.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != c.status {
			t.Errorf("%s: status %d want %d", c.path, rec.Code, c.status)
			continue
		}
		if c.body != "" && rec.Body.String() != c.body {
			t.Errorf("%s: body %q want %q", c.path, rec.Body.String(), c.body)
		}
		if c.status == 404 && rec.Header().Get("Server") != "" {
			t.Errorf("%s: 404 must not leak a Server header", c.path)
		}
	}
	// Disabled prefix passes everything through.
	h2 := entranceGateFor("", ok)
	rec := httptest.NewRecorder()
	h2.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	if rec.Code != 200 {
		t.Fatalf("disabled gate must pass through, got %d", rec.Code)
	}
}
