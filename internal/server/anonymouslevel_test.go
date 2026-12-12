package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fosterstack/cache/internal/blobstore"
	"github.com/fosterstack/cache/internal/cache"
	"github.com/fosterstack/cache/internal/metadata"
	"github.com/fosterstack/cache/internal/metrics"
	"github.com/prometheus/client_golang/prometheus"
)

var (
	levelRW = Credentials{Username: "rw", Password: "rwpass"}
	levelRO = Credentials{Username: "ro", Password: "ropass"}
)

// newLevelHandler returns a handler for cfg's login and level over a store
// that already holds "stored" = "old". The key is put through a separate
// open server, so the test does not depend on the level under test.
func newLevelHandler(t *testing.T, auth, ro Credentials, level string) http.Handler {
	t.Helper()
	blobs, err := blobstore.New(t.TempDir())
	if err != nil {
		t.Fatalf("blobstore.New: %v", err)
	}
	meta, err := metadata.Open(filepath.Join(t.TempDir(), "meta.db"))
	if err != nil {
		t.Fatalf("metadata.Open: %v", err)
	}
	c := cache.New(blobs, meta)
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	build := func(cfg Config) http.Handler {
		reg := prometheus.NewRegistry()
		cfg.Cache, cfg.Metrics, cfg.Registry, cfg.MaxBodyBytes = c, metrics.New(reg), reg, 1<<20
		return New(cfg)
	}
	seed := httptest.NewRecorder()
	build(Config{AnonymousLevel: LevelReadWrite}).ServeHTTP(seed, mustReq(t, http.MethodPut, "/stored", "old"))
	if seed.Code != http.StatusCreated {
		t.Fatalf("seed PUT = %d, want 201", seed.Code)
	}
	return build(Config{Auth: auth, ROAuth: ro, AnonymousLevel: level})
}

func levelSend(t *testing.T, h http.Handler, method, path, body string, login *Credentials) *httptest.ResponseRecorder {
	t.Helper()
	req := mustReq(t, method, path, body)
	if login != nil {
		req.SetBasicAuth(login.Username, login.Password)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

var levelCallers = map[string]*Credentials{
	"nologin": nil,
	"wrong":   {Username: "rw", Password: "bad"},
	"rw":      &levelRW,
	"ro":      &levelRO,
}

// Codes per method, in the order of levelMethods: S is served (200, or 201 for
// PUT), the others are the status. The read-only pair is judged by its pair
// at every level.
var levelMethods = []string{"GET", "HEAD", "PUT", "DELETE", "POST", "OPTIONS"}

var requestTable = []struct {
	level, caller string
	want          string
}{
	// REQ-AUTH-006-AC1
	{LevelNone, "nologin", "401 401 401 401 401 401"},
	{LevelNone, "wrong", "401 401 401 401 401 401"},
	{LevelNone, "rw", "S S S 405 405 405"},
	{LevelNone, "ro", "S S 403 403 403 403"},
	{"", "nologin", "401 401 401 401 401 401"},
	// REQ-AUTH-006-AC2
	{LevelRead, "nologin", "S S 401 401 401 401"},
	{LevelRead, "wrong", "401 401 401 401 401 401"},
	{LevelRead, "rw", "S S S 405 405 405"},
	{LevelRead, "ro", "S S 403 403 403 403"},
	// REQ-AUTH-006-AC3
	{LevelReadWrite, "nologin", "S S S 405 405 405"},
	{LevelReadWrite, "wrong", "401 401 401 401 401 401"},
	{LevelReadWrite, "rw", "S S S 405 405 405"},
	{LevelReadWrite, "ro", "S S 403 403 403 403"},
}

func TestAnonymousLevelRequests(t *testing.T) {
	for _, row := range requestTable {
		for i, method := range levelMethods {
			code := strings.Fields(row.want)[i]
			t.Run(row.level+"/"+row.caller+"/"+method, func(t *testing.T) {
				h := newLevelHandler(t, levelRW, levelRO, row.level)
				rec := levelSend(t, h, method, "/stored", "new", levelCallers[row.caller])
				served := code == "S"
				if served {
					code = "200"
					if method == "PUT" {
						code = "201"
					}
				}
				if got := rec.Code; got != levelAtoi(t, code) {
					t.Fatalf("status = %d, want %s", got, code)
				}
				if got := rec.Header().Get("WWW-Authenticate") != ""; got != (code == "401") {
					t.Errorf("WWW-Authenticate present = %v, want %v", got, code == "401")
				}
				if got := rec.Header().Get("Allow") != ""; code == "405" && !got {
					t.Error("405 without an Allow header")
				}
				wantBody := "old"
				if served && method == "PUT" {
					wantBody = "new"
				}
				if got := levelSend(t, h, "GET", "/stored", "", &levelRW).Body.String(); got != wantBody {
					t.Errorf("stored value afterwards = %q, want %q", got, wantBody)
				}
			})
		}
	}
}

func levelAtoi(t *testing.T, s string) int {
	t.Helper()
	n := 0
	for _, r := range s {
		n = n*10 + int(r-'0')
	}
	return n
}

// REQ-AUTH-006-AC4
func TestAnonymousLevelStatusSurfaces(t *testing.T) {
	for _, level := range []string{LevelNone, LevelRead, LevelReadWrite} {
		for _, path := range []string{"/statusz", "/"} {
			for _, caller := range []string{"nologin", "rw"} {
				want := http.StatusOK
				if caller == "nologin" && level != LevelReadWrite {
					want = http.StatusUnauthorized
				}
				t.Run(level+path+"/"+caller, func(t *testing.T) {
					h := newLevelHandler(t, levelRW, Credentials{}, level)
					if got := levelSend(t, h, "GET", path, "", levelCallers[caller]).Code; got != want {
						t.Fatalf("status = %d, want %d", got, want)
					}
				})
			}
		}
	}
}

// REQ-AUTH-003-AC1
func TestAnonymousLevelProbesStayOpen(t *testing.T) {
	for _, level := range []string{LevelNone, LevelRead, LevelReadWrite} {
		for _, path := range []string{"/healthz", "/metrics"} {
			t.Run(level+path, func(t *testing.T) {
				h := newLevelHandler(t, levelRW, levelRO, level)
				if got := levelSend(t, h, "GET", path, "", nil).Code; got != http.StatusOK {
					t.Fatalf("status = %d, want 200", got)
				}
			})
		}
	}
}

// REQ-AUTH-006-AC5 and REQ-AUTH-004-AC1
func TestAnonymousLevelWithNoLoginIgnoresHeader(t *testing.T) {
	stray := &Credentials{Username: "anyone", Password: "anything"}
	for _, level := range []string{LevelRead, LevelReadWrite} {
		for name, login := range map[string]*Credentials{"without": nil, "with": stray} {
			for _, method := range []string{"GET", "HEAD", "PUT"} {
				t.Run(level+"/"+name+"/"+method, func(t *testing.T) {
					h := newLevelHandler(t, Credentials{}, Credentials{}, level)
					want := http.StatusOK
					if method == "PUT" {
						want = http.StatusCreated
						if level == LevelRead {
							want = http.StatusUnauthorized
						}
					}
					if got := levelSend(t, h, method, "/stored", "new", login).Code; got != want {
						t.Fatalf("status = %d, want %d", got, want)
					}
					wantBody := "old"
					if method == "PUT" && level == LevelReadWrite {
						wantBody = "new"
					}
					if got := levelSend(t, h, "GET", "/stored", "", nil).Body.String(); got != wantBody {
						t.Errorf("stored value afterwards = %q, want %q", got, wantBody)
					}
				})
			}
		}
	}
}
