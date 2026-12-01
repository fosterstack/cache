package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/fosterstack/cache/internal/blobstore"
	"github.com/fosterstack/cache/internal/cache"
	"github.com/fosterstack/cache/internal/metadata"
	"github.com/fosterstack/cache/internal/metrics"
)

// anonHandler builds a handler at the given anonymous level with the given
// credential pairs (zero values mean the pair is not configured).
func anonHandler(t *testing.T, level string, rw, ro Credentials) http.Handler {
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
	reg := prometheus.NewRegistry()
	return New(Config{Cache: c, Metrics: metrics.New(reg), Registry: reg, Auth: rw, ROAuth: ro,
		MaxBodyBytes: 1 << 20, Anonymous: level})
}

var (
	anonRW = Credentials{Username: "ci", Password: "writer-pw"}
	anonRO = Credentials{Username: "dev", Password: "reader-pw"}
)

// anonDo sends one request with optional Basic credentials (nil = none).
func anonDo(t *testing.T, method, url, body string, c *Credentials) *http.Response {
	t.Helper()
	req := mustReq(t, method, url, body)
	if c != nil {
		req.SetBasicAuth(c.Username, c.Password)
	}
	return doReq(t, req)
}

func wantStatus(t *testing.T, what string, resp *http.Response, want int) {
	t.Helper()
	if resp.StatusCode != want {
		t.Errorf("%s: status = %d, want %d", what, resp.StatusCode, want)
	}
}

func want401(t *testing.T, what string, resp *http.Response) {
	t.Helper()
	wantStatus(t, what, resp, http.StatusUnauthorized)
	if resp.Header.Get("WWW-Authenticate") == "" {
		t.Errorf("%s: 401 without WWW-Authenticate", what)
	}
}

// passesGate asserts the auth layer let the request through: neither 401
// nor 403 (DELETE itself answers 405 on this server).
func passesGate(t *testing.T, what string, resp *http.Response) {
	t.Helper()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		t.Errorf("%s: status = %d, want it past the auth gate", what, resp.StatusCode)
	}
}

func want403(t *testing.T, what string, resp *http.Response) {
	t.Helper()
	wantStatus(t, what, resp, http.StatusForbidden)
	if resp.Header.Get("WWW-Authenticate") != "" {
		t.Errorf("%s: 403 carries WWW-Authenticate", what)
	}
}

// REQ-AUTH-006-AC2: at level none every surface needs the read-write login.
func TestAnonymousNoneRequiresLoginEverywhere(t *testing.T) {
	srv := httptest.NewServer(anonHandler(t, "none", anonRW, Credentials{}))
	defer srv.Close()
	wrong := &Credentials{Username: "ci", Password: "nope"}
	rw := &anonRW

	if r := anonDo(t, http.MethodPut, srv.URL+"/seed", "v", rw); r.StatusCode != http.StatusCreated {
		t.Fatalf("seed PUT with login = %d, want 201", r.StatusCode)
	}
	for name, cr := range map[string]*Credentials{"no credentials": nil, "wrong credentials": wrong} {
		for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodPut} {
			want401(t, m+" /seed with "+name, anonDo(t, m, srv.URL+"/seed", "x", cr))
		}
		for _, p := range []string{"/statusz", "/"} {
			want401(t, "GET "+p+" with "+name, anonDo(t, http.MethodGet, srv.URL+p, "", cr))
		}
		want401(t, "PUT /new with "+name, anonDo(t, http.MethodPut, srv.URL+"/new", "x", cr))
		want401(t, "DELETE /seed with "+name, anonDo(t, http.MethodDelete, srv.URL+"/seed", "", cr))
	}
	// Nothing was stored or removed by the refused requests.
	wantStatus(t, "GET /new with login", anonDo(t, http.MethodGet, srv.URL+"/new", "", rw), http.StatusNotFound)
	wantStatus(t, "GET /seed with login", anonDo(t, http.MethodGet, srv.URL+"/seed", "", rw), http.StatusOK)
	// The login works everywhere.
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		wantStatus(t, m+" /seed with login", anonDo(t, m, srv.URL+"/seed", "", rw), http.StatusOK)
	}
	for _, p := range []string{"/statusz", "/"} {
		wantStatus(t, "GET "+p+" with login", anonDo(t, http.MethodGet, srv.URL+p, "", rw), http.StatusOK)
	}
	// Probes and scrapers stay open.
	for _, p := range []string{"/healthz", "/metrics"} {
		wantStatus(t, "GET "+p+" without credentials", anonDo(t, http.MethodGet, srv.URL+p, "", nil), http.StatusOK)
	}
}

// REQ-AUTH-006-AC2: an empty level is the default, none.
func TestAnonymousEmptyLevelIsNone(t *testing.T) {
	srv := httptest.NewServer(anonHandler(t, "", anonRW, Credentials{}))
	defer srv.Close()
	want401(t, "GET /k at the default level", anonDo(t, http.MethodGet, srv.URL+"/k", "", nil))
}

// REQ-AUTH-006-AC3: at level read, GET and HEAD are open on every surface;
// writes need the read-write login.
func TestAnonymousReadServesReadsAndGuardsWrites(t *testing.T) {
	for _, withRO := range []bool{false, true} {
		ro := Credentials{}
		name := "rw-only"
		if withRO {
			ro, name = anonRO, "with-ro"
		}
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(anonHandler(t, "read", anonRW, ro))
			defer srv.Close()
			rw := &anonRW
			wrong := &Credentials{Username: "ci", Password: "nope"}

			if r := anonDo(t, http.MethodPut, srv.URL+"/seed", "v", rw); r.StatusCode != http.StatusCreated {
				t.Fatalf("seed PUT with login = %d, want 201", r.StatusCode)
			}
			for cname, cr := range map[string]*Credentials{"no credentials": nil, "wrong credentials": wrong} {
				for _, m := range []string{http.MethodGet, http.MethodHead} {
					wantStatus(t, m+" /seed with "+cname, anonDo(t, m, srv.URL+"/seed", "", cr), http.StatusOK)
				}
				for _, p := range []string{"/statusz", "/"} {
					wantStatus(t, "GET "+p+" with "+cname, anonDo(t, http.MethodGet, srv.URL+p, "", cr), http.StatusOK)
				}
				want401(t, "PUT /new with "+cname, anonDo(t, http.MethodPut, srv.URL+"/new", "x", cr))
				want401(t, "PUT /seed with "+cname, anonDo(t, http.MethodPut, srv.URL+"/seed", "x", cr))
				want401(t, "DELETE /seed with "+cname, anonDo(t, http.MethodDelete, srv.URL+"/seed", "", cr))
			}
			wantStatus(t, "GET /new after refused PUTs", anonDo(t, http.MethodGet, srv.URL+"/new", "", nil), http.StatusNotFound)
			wantStatus(t, "GET /seed after refused PUT and DELETE", anonDo(t, http.MethodGet, srv.URL+"/seed", "", nil), http.StatusOK)
			if r := anonDo(t, http.MethodGet, srv.URL+"/seed", "", nil); r.StatusCode == http.StatusOK {
				if b := readAll(t, r.Body); b != "v" {
					t.Errorf("body of /seed = %q, want the seeded %q", b, "v")
				}
			}

			if withRO {
				roc := &anonRO
				for _, m := range []string{http.MethodGet, http.MethodHead} {
					wantStatus(t, m+" /seed with read-only login", anonDo(t, m, srv.URL+"/seed", "", roc), http.StatusOK)
				}
				want403(t, "PUT with read-only login", anonDo(t, http.MethodPut, srv.URL+"/new", "x", roc))
				want403(t, "DELETE with read-only login", anonDo(t, http.MethodDelete, srv.URL+"/seed", "", roc))
				wantStatus(t, "GET /seed after refused RO DELETE", anonDo(t, http.MethodGet, srv.URL+"/seed", "", nil), http.StatusOK)
				wantStatus(t, "GET /new after refused RO PUT", anonDo(t, http.MethodGet, srv.URL+"/new", "", nil), http.StatusNotFound)
			}

			// The read-write login writes and deletes.
			wantStatus(t, "PUT /new with login", anonDo(t, http.MethodPut, srv.URL+"/new", "x", rw), http.StatusCreated)
			wantStatus(t, "GET /new anonymously after the write", anonDo(t, http.MethodGet, srv.URL+"/new", "", nil), http.StatusOK)
			// The cache has no DELETE verb (405): the login passes the gate.
			passesGate(t, "DELETE with login", anonDo(t, http.MethodDelete, srv.URL+"/new", "", rw))
			for _, p := range []string{"/healthz", "/metrics"} {
				wantStatus(t, "GET "+p, anonDo(t, http.MethodGet, srv.URL+p, "", nil), http.StatusOK)
			}
		})
	}
}

// REQ-AUTH-006-AC4: at level readwrite everything is served without
// credentials. Only the no-pair form is pinned here: with a pair set, the
// command (cmd/fscache) decides what reaches the server, and the end-to-end
// case lives in cmd/fscache TestAnonymousReadwriteThroughServe.
func TestAnonymousReadwriteServesEverything(t *testing.T) {
	for name, rw := range map[string]Credentials{"no-pair": {}} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(anonHandler(t, "readwrite", rw, Credentials{}))
			defer srv.Close()
			wantStatus(t, "PUT without credentials", anonDo(t, http.MethodPut, srv.URL+"/k", "v", nil), http.StatusCreated)
			for _, m := range []string{http.MethodGet, http.MethodHead} {
				wantStatus(t, m+" without credentials", anonDo(t, m, srv.URL+"/k", "", nil), http.StatusOK)
			}
			for _, p := range []string{"/statusz", "/", "/healthz", "/metrics"} {
				wantStatus(t, "GET "+p, anonDo(t, http.MethodGet, srv.URL+p, "", nil), http.StatusOK)
			}
			passesGate(t, "DELETE without credentials", anonDo(t, http.MethodDelete, srv.URL+"/k", "", nil))
		})
	}
}

// REQ-AUTH-006-AC5: /statusz reports the level; an unset level reads as none.
func TestAnonymousStatuszReportsLevel(t *testing.T) {
	for level, want := range map[string]string{"none": "none", "": "none", "read": "read", "readwrite": "readwrite"} {
		t.Run("level="+level, func(t *testing.T) {
			srv := httptest.NewServer(anonHandler(t, level, anonRW, Credentials{}))
			defer srv.Close()
			st := decodeStatus(t, srv.URL, &anonRW)
			if st.Anonymous != want && !(level == "" && st.Anonymous == "") {
				t.Errorf("Anonymous = %q, want %q", st.Anonymous, want)
			}
		})
	}
}
