package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// FuzzHTTPSurface: no method, path and body may panic the real handler or draw a 5xx from it.
func FuzzHTTPSurface(f *testing.F) {
	f.Add("PUT", "/ab/cdef", "hello")
	f.Add("GET", "/ab/cdef", "")
	f.Add("HEAD", "/", "")
	f.Add("DELETE", "/a/../b", "x")
	f.Add("PUT", "/%2e%2e/%2e%2e/etc/passwd", "x")
	f.Add("GET", "/status", "")
	f.Add("GET", "/metrics", "")
	f.Add("POST", "/ab/cdef?x=y", "body")
	f.Fuzz(func(t *testing.T, method, path, body string) {
		const breaks = " \r\n\x00"
		if !strings.HasPrefix(path, "/") || strings.ContainsAny(path+method, breaks) || method == "" {
			t.Skip()
		}
		h := newTestHandler(t, Credentials{})
		req, err := http.NewRequest(method, "http://example.invalid"+path, bytes.NewReader([]byte(body)))
		if err != nil {
			t.Skip()
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code >= 500 {
			t.Fatalf("%s %q -> %d %q", method, path, rr.Code, rr.Body.String())
		}
	})
}
