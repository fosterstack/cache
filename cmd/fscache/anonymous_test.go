package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startErr returns the error a start with the current environment fails
// with: loadConfig's, or else serve's. A start that wrongly succeeds is shut
// down at once and returns nil.
func startErr(t *testing.T) error {
	t.Helper()
	if _, err := loadConfig(); err != nil {
		return err
	}
	freshRegistry(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	return serve(ctx, quietLogger(), func() { cancel() })
}

// serveWith starts serve at the environment env (on top of a cleared one,
// on a private data dir and a free port), runs fn against the bound address
// from the ready hook, then shuts down. It returns the JSON log lines.
func serveWith(t *testing.T, env map[string]string, fn func(base string)) []map[string]any {
	t.Helper()
	clearEnv(t)
	freshRegistry(t)
	t.Setenv("FSCACHE_DATA_DIR", t.TempDir())
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	for k, v := range env {
		t.Setenv(k, v)
	}
	var logs syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		errc <- serve(ctx, slog.New(slog.NewJSONHandler(&logs, nil)), func() {
			defer cancel()
			if fn != nil {
				fn("http://" + boundAddr(t, &logs))
			}
		})
	}()
	select {
	case err := <-errc:
		if err != nil {
			t.Fatalf("serve returned %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not shut down")
	}
	var recs []map[string]any
	for _, line := range strings.Split(logs.String(), "\n") {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) == nil {
			recs = append(recs, rec)
		}
	}
	return recs
}

func httpDo(t *testing.T, method, url, body, user, pass string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp
}

func expectStatus(t *testing.T, what string, resp *http.Response, want int) {
	t.Helper()
	if resp.StatusCode != want {
		t.Errorf("%s: status = %d, want %d", what, resp.StatusCode, want)
	}
}

// REQ-AUTH-006-AC1: closed by default, a bad level, and level read without
// the pair each refuse to start with the fixes named, before the data
// directory is touched.
func TestAnonymousStartupRefusals(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want []string
	}{
		{"unset-no-pair", nil,
			[]string{"FSCACHE_USERNAME", "FSCACHE_PASSWORD", "read", "readwrite"}},
		{"empty-no-pair", map[string]string{"FSCACHE_ANONYMOUS": ""},
			[]string{"FSCACHE_USERNAME", "FSCACHE_PASSWORD", "read", "readwrite"}},
		{"none-no-pair", map[string]string{"FSCACHE_ANONYMOUS": "none"},
			[]string{"FSCACHE_USERNAME", "FSCACHE_PASSWORD", "read", "readwrite"}},
		{"read-no-pair", map[string]string{"FSCACHE_ANONYMOUS": "read"},
			[]string{"FSCACHE_USERNAME", "FSCACHE_PASSWORD"}},
		{"bad-value", map[string]string{"FSCACHE_ANONYMOUS": "everyone", "FSCACHE_USERNAME": "u", "FSCACHE_PASSWORD": "p"},
			[]string{"FSCACHE_ANONYMOUS", "everyone"}},
		{"bad-value-case", map[string]string{"FSCACHE_ANONYMOUS": "ReadWrite", "FSCACHE_USERNAME": "u", "FSCACHE_PASSWORD": "p"},
			[]string{"FSCACHE_ANONYMOUS", "ReadWrite"}},
		{"bad-value-no-pair", map[string]string{"FSCACHE_ANONYMOUS": "yes"},
			[]string{"FSCACHE_ANONYMOUS", "yes"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearEnv(t)
			dir := filepath.Join(t.TempDir(), "never-created")
			t.Setenv("FSCACHE_DATA_DIR", dir)
			t.Setenv("FSCACHE_ADDR", freePort(t))
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			err := startErr(t)
			if err == nil {
				t.Fatal("start accepted the configuration, want a refusal")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not mention %q", err, w)
				}
			}
			if _, statErr := os.Stat(dir); !os.IsNotExist(statErr) {
				t.Errorf("data dir was touched before the refusal (stat err = %v)", statErr)
			}
		})
	}
}

// REQ-AUTH-006-AC1: each valid level starts with a login; readwrite starts
// with none.
func TestAnonymousValidConfigurationsStart(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"default-with-pair": {"FSCACHE_USERNAME": "u", "FSCACHE_PASSWORD": "p"},
		"none-with-pair":    {"FSCACHE_ANONYMOUS": "none", "FSCACHE_USERNAME": "u", "FSCACHE_PASSWORD": "p"},
		"read-with-pair":    {"FSCACHE_ANONYMOUS": "read", "FSCACHE_USERNAME": "u", "FSCACHE_PASSWORD": "p"},
		"readwrite-no-pair": {"FSCACHE_ANONYMOUS": "readwrite"},
		"readwrite-pair":    {"FSCACHE_ANONYMOUS": "readwrite", "FSCACHE_USERNAME": "u", "FSCACHE_PASSWORD": "p"},
	} {
		t.Run(name, func(t *testing.T) {
			serveWith(t, env, nil)
		})
	}
}

// REQ-AUTH-006-AC1: the existing both-or-neither and read-only-pair rules
// still hold at level readwrite.
func TestAnonymousReadwriteKeepsPairRules(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"half-pair":     {"FSCACHE_USERNAME": "u"},
		"ro-without-rw": {"FSCACHE_RO_USERNAME": "r", "FSCACHE_RO_PASSWORD": "p"},
	} {
		t.Run(name, func(t *testing.T) {
			clearEnv(t)
			t.Setenv("FSCACHE_ANONYMOUS", "readwrite")
			for k, v := range env {
				t.Setenv(k, v)
			}
			if _, err := loadConfig(); err == nil {
				t.Fatal("loadConfig accepted an invalid pair at level readwrite")
			}
		})
	}
}

// REQ-AUTH-006-AC2: end to end through serve at level none.
func TestAnonymousNoneThroughServe(t *testing.T) {
	serveWith(t, map[string]string{"FSCACHE_USERNAME": "ci", "FSCACHE_PASSWORD": "pw"}, func(base string) {
		resp := httpDo(t, http.MethodPut, base+"/k", "v", "", "")
		expectStatus(t, "PUT without credentials", resp, http.StatusUnauthorized)
		if resp.Header.Get("WWW-Authenticate") == "" {
			t.Error("401 without WWW-Authenticate")
		}
		for _, p := range []string{"/k", "/statusz", "/"} {
			expectStatus(t, "GET "+p+" without credentials", httpDo(t, http.MethodGet, base+p, "", "", ""), http.StatusUnauthorized)
			expectStatus(t, "GET "+p+" wrong password", httpDo(t, http.MethodGet, base+p, "", "ci", "bad"), http.StatusUnauthorized)
		}
		expectStatus(t, "HEAD without credentials", httpDo(t, http.MethodHead, base+"/k", "", "", ""), http.StatusUnauthorized)
		expectStatus(t, "PUT with login", httpDo(t, http.MethodPut, base+"/k", "v", "ci", "pw"), http.StatusCreated)
		expectStatus(t, "GET with login", httpDo(t, http.MethodGet, base+"/k", "", "ci", "pw"), http.StatusOK)
		for _, p := range []string{"/healthz", "/metrics"} {
			expectStatus(t, "GET "+p+" without credentials", httpDo(t, http.MethodGet, base+p, "", "", ""), http.StatusOK)
		}
	})
}

// REQ-AUTH-006-AC3: end to end through serve at level read, with the
// read-only pair too.
func TestAnonymousReadThroughServe(t *testing.T) {
	env := map[string]string{
		"FSCACHE_ANONYMOUS": "read", "FSCACHE_USERNAME": "ci", "FSCACHE_PASSWORD": "pw",
		"FSCACHE_RO_USERNAME": "dev", "FSCACHE_RO_PASSWORD": "rpw",
	}
	serveWith(t, env, func(base string) {
		expectStatus(t, "PUT with login", httpDo(t, http.MethodPut, base+"/k", "v", "ci", "pw"), http.StatusCreated)
		for _, p := range []string{"/k", "/statusz", "/"} {
			expectStatus(t, "GET "+p+" without credentials", httpDo(t, http.MethodGet, base+p, "", "", ""), http.StatusOK)
			expectStatus(t, "GET "+p+" wrong password", httpDo(t, http.MethodGet, base+p, "", "ci", "bad"), http.StatusOK)
		}
		expectStatus(t, "HEAD without credentials", httpDo(t, http.MethodHead, base+"/k", "", "", ""), http.StatusOK)
		resp := httpDo(t, http.MethodPut, base+"/new", "x", "", "")
		expectStatus(t, "PUT without credentials", resp, http.StatusUnauthorized)
		if resp.Header.Get("WWW-Authenticate") == "" {
			t.Error("401 without WWW-Authenticate")
		}
		expectStatus(t, "PUT wrong credentials", httpDo(t, http.MethodPut, base+"/new", "x", "ci", "bad"), http.StatusUnauthorized)
		expectStatus(t, "DELETE without credentials", httpDo(t, http.MethodDelete, base+"/k", "", "", ""), http.StatusUnauthorized)
		resp = httpDo(t, http.MethodPut, base+"/new", "x", "dev", "rpw")
		expectStatus(t, "PUT with read-only login", resp, http.StatusForbidden)
		if resp.Header.Get("WWW-Authenticate") != "" {
			t.Error("403 carries WWW-Authenticate")
		}
		expectStatus(t, "GET /new after refused writes", httpDo(t, http.MethodGet, base+"/new", "", "", ""), http.StatusNotFound)
	})
}

// REQ-AUTH-006-AC4: end to end through serve at level readwrite, with and
// without a pair.
func TestAnonymousReadwriteThroughServe(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"no-pair":   {"FSCACHE_ANONYMOUS": "readwrite"},
		"with-pair": {"FSCACHE_ANONYMOUS": "readwrite", "FSCACHE_USERNAME": "ci", "FSCACHE_PASSWORD": "pw"},
	} {
		t.Run(name, func(t *testing.T) {
			serveWith(t, env, func(base string) {
				expectStatus(t, "PUT without credentials", httpDo(t, http.MethodPut, base+"/k", "v", "", ""), http.StatusCreated)
				expectStatus(t, "GET without credentials", httpDo(t, http.MethodGet, base+"/k", "", "", ""), http.StatusOK)
				expectStatus(t, "HEAD without credentials", httpDo(t, http.MethodHead, base+"/k", "", "", ""), http.StatusOK)
				for _, p := range []string{"/statusz", "/", "/healthz", "/metrics"} {
					expectStatus(t, "GET "+p, httpDo(t, http.MethodGet, base+p, "", "", ""), http.StatusOK)
				}
				if r := httpDo(t, http.MethodDelete, base+"/k", "", "", ""); r.StatusCode == http.StatusUnauthorized || r.StatusCode == http.StatusForbidden {
					t.Errorf("DELETE without credentials: status = %d, want it past the auth gate", r.StatusCode)
				}
			})
		})
	}
}

// anonWarnings counts WARN records that name the open mode.
func anonWarnings(recs []map[string]any) int {
	n := 0
	for _, r := range recs {
		msg, _ := r["msg"].(string)
		lvl, _ := r["level"].(string)
		low := strings.ToLower(msg)
		if lvl == "WARN" && strings.Contains(low, "anonymous") &&
			(strings.Contains(low, "readwrite") || strings.Contains(low, "open")) {
			n++
		}
	}
	return n
}

// REQ-AUTH-006-AC4: one warning at every start at readwrite, none at the
// other levels; two starts give one warning each.
func TestAnonymousReadwriteWarnsOncePerStart(t *testing.T) {
	for i := 0; i < 2; i++ {
		recs := serveWith(t, map[string]string{"FSCACHE_ANONYMOUS": "readwrite"}, nil)
		if n := anonWarnings(recs); n != 1 {
			t.Errorf("start %d at readwrite: %d anonymous warnings, want 1", i+1, n)
		}
	}
	pair := map[string]string{"FSCACHE_USERNAME": "u", "FSCACHE_PASSWORD": "p"}
	for _, level := range []string{"", "none", "read"} {
		env := map[string]string{"FSCACHE_ANONYMOUS": level}
		for k, v := range pair {
			env[k] = v
		}
		if n := anonWarnings(serveWith(t, env, nil)); n != 0 {
			t.Errorf("level %q: %d anonymous warnings, want none", level, n)
		}
	}
}

// REQ-AUTH-006-AC5: the startup line carries anonymous=<level>, and
// /statusz reports the same level.
func TestAnonymousLevelInStartupLineAndStatusz(t *testing.T) {
	pair := func(level string) map[string]string {
		env := map[string]string{"FSCACHE_USERNAME": "ci", "FSCACHE_PASSWORD": "pw"}
		if level != "" {
			env["FSCACHE_ANONYMOUS"] = level
		}
		return env
	}
	for _, tc := range []struct{ set, want string }{
		{"", "none"}, {"none", "none"}, {"read", "read"}, {"readwrite", "readwrite"},
	} {
		t.Run("level="+tc.set, func(t *testing.T) {
			var gotStatus string
			recs := serveWith(t, pair(tc.set), func(base string) {
				req, _ := http.NewRequest(http.MethodGet, base+"/statusz", nil)
				req.SetBasicAuth("ci", "pw")
				req.Header.Set("Accept", "application/json")
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Errorf("GET /statusz: %v", err)
					return
				}
				defer func() { _ = resp.Body.Close() }()
				var st struct {
					Anonymous string `json:"anonymous"`
				}
				if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
					t.Errorf("decode /statusz: %v", err)
				}
				gotStatus = st.Anonymous
			})
			var found bool
			for _, r := range recs {
				if r["msg"] == "fscache: starting" {
					found = true
					if r["anonymous"] != tc.want {
						t.Errorf("startup line anonymous = %v, want %q", r["anonymous"], tc.want)
					}
				}
			}
			if !found {
				t.Error("no startup line")
			}
			if gotStatus != tc.want {
				t.Errorf("/statusz anonymous = %q, want %q", gotStatus, tc.want)
			}
		})
	}
}
