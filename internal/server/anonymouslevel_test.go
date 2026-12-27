package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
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

// Codes per method, in the order of levelMethods; 200 and 201 are served. The
// read-only pair is judged by its pair at every level.
var levelMethods = []string{"GET", "HEAD", "PUT", "DELETE", "POST", "OPTIONS"}

var requestTable = []struct {
	level, caller string
	want          [6]int
}{
	// REQ-AUTH-006-AC1
	{LevelNone, "nologin", [6]int{401, 401, 401, 401, 401, 401}},
	{LevelNone, "wrong", [6]int{401, 401, 401, 401, 401, 401}},
	{LevelNone, "rw", [6]int{200, 200, 201, 405, 405, 405}},
	{LevelNone, "ro", [6]int{200, 200, 403, 403, 403, 403}},
	{"", "nologin", [6]int{401, 401, 401, 401, 401, 401}},
	// REQ-AUTH-006-AC2
	{LevelRead, "nologin", [6]int{200, 200, 401, 401, 401, 401}},
	{LevelRead, "wrong", [6]int{401, 401, 401, 401, 401, 401}},
	{LevelRead, "rw", [6]int{200, 200, 201, 405, 405, 405}},
	{LevelRead, "ro", [6]int{200, 200, 403, 403, 403, 403}},
	// REQ-AUTH-006-AC3
	{LevelReadWrite, "nologin", [6]int{200, 200, 201, 405, 405, 405}},
	{LevelReadWrite, "wrong", [6]int{401, 401, 401, 401, 401, 401}},
	{LevelReadWrite, "rw", [6]int{200, 200, 201, 405, 405, 405}},
	{LevelReadWrite, "ro", [6]int{200, 200, 403, 403, 403, 403}},
}

func TestAnonymousLevelRequests(t *testing.T) {
	for _, row := range requestTable {
		for i, method := range levelMethods {
			code := row.want[i]
			t.Run(row.level+"/"+row.caller+"/"+method, func(t *testing.T) {
				h := newLevelHandler(t, levelRW, levelRO, row.level)
				rec := levelSend(t, h, method, "/stored", "new", levelCallers[row.caller])
				served := code == http.StatusOK || code == http.StatusCreated
				if got := rec.Code; got != code {
					t.Fatalf("status = %d, want %d", got, code)
				}
				if got := rec.Header().Get("WWW-Authenticate") != ""; got != (code == http.StatusUnauthorized) {
					t.Errorf("WWW-Authenticate present = %v, want %v", got, code == http.StatusUnauthorized)
				}
				if got := rec.Header().Get("Allow") != ""; code == http.StatusMethodNotAllowed && !got {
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
