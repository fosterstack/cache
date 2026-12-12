package server

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/fosterstack/cache/internal/metrics"
	"github.com/prometheus/client_golang/prometheus"
)

// REQ-TLS-002: FSCACHE_TLS_POST_QUANTUM_ONLY, tested on the real TLS config.

const postQuantumText = "post-quantum key exchange only"

var hybridGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

var classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256}

func startPostQuantumServer(t *testing.T, cert tls.Certificate, postQuantumOnly bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewHTTPServer(ln.Addr().String(), http.NewServeMux(), TLSConfig(cert, postQuantumOnly))
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() {
		_ = srv.Close()
		if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("ServeTLS: %v", err)
		}
	})
	return ln.Addr().String()
}

func clientTrusting(cert tls.Certificate, groups ...tls.CurveID) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	return &tls.Config{RootCAs: pool, CurvePreferences: groups}
}

func handshake(t *testing.T, addr string, cfg *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer func() { _ = conn.Close() }()
	return conn.ConnectionState(), nil
}

func mustConnect(t *testing.T, addr string, cfg *tls.Config) tls.ConnectionState {
	t.Helper()
	state, err := handshake(t, addr, cfg)
	if err != nil {
		t.Fatalf("handshake failed: %v", err)
	}
	return state
}

func mustFailWithServerAlert(t *testing.T, addr string, cfg *tls.Config) {
	t.Helper()
	_, err := handshake(t, addr, cfg)
	if err == nil {
		t.Fatal("handshake completed, want it to fail")
	}
	if !strings.Contains(err.Error(), "remote error: tls:") {
		t.Fatalf("error %q is not a TLS alert from the server", err)
	}
}

func isHybrid(group tls.CurveID) bool {
	for _, g := range hybridGroups {
		if g == group {
			return true
		}
	}
	return false
}

func tls12Client(cert tls.Certificate) *tls.Config {
	cfg := clientTrusting(cert)
	cfg.MaxVersion = tls.VersionTLS12
	return cfg
}

// proves: REQ-TLS-002-AC1 — with the setting off, a default client gets a hybrid group, a classical-only client and a TLS 1.2 client still connect
func TestPostQuantumOffChangesNothingForAnyClient(t *testing.T) {
	cert := newTestCert(t, "pq-off", false)
	addr := startPostQuantumServer(t, cert, false)

	if got := mustConnect(t, addr, clientTrusting(cert)).CurveID; !isHybrid(got) {
		t.Errorf("default client: CurveID = %v, want a hybrid group", got)
	}
	if got := mustConnect(t, addr, clientTrusting(cert, classicalGroups...)).CurveID; isHybrid(got) {
		t.Errorf("classical-only client: CurveID = %v, want a non-hybrid group", got)
	}
	state := mustConnect(t, addr, tls12Client(cert))
	if state.Version != tls.VersionTLS12 || isHybrid(state.CurveID) {
		t.Errorf("TLS 1.2 client: version %s, CurveID %v, want TLS 1.2 and a non-hybrid group", tls.VersionName(state.Version), state.CurveID)
	}
}

// proves: REQ-TLS-002-AC2 — with the setting on, a default client gets TLS 1.3 and X25519MLKEM768; classical-only and TLS 1.2 clients fail with a server alert
func TestPostQuantumOnAcceptsDefaultClientAndRefusesOthers(t *testing.T) {
	cert := newTestCert(t, "pq-on", false)
	addr := startPostQuantumServer(t, cert, true)

	state := mustConnect(t, addr, clientTrusting(cert))
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
		t.Errorf("default client: version %s, CurveID %v, want TLS 1.3 and X25519MLKEM768", tls.VersionName(state.Version), state.CurveID)
	}
	mustFailWithServerAlert(t, addr, clientTrusting(cert, classicalGroups...))
	mustFailWithServerAlert(t, addr, tls12Client(cert))
}

// proves: REQ-TLS-002-AC2 — with the setting on, a client offering only SecP256r1MLKEM768 or only SecP384r1MLKEM1024 connects with that group, and one offering only MLKEM1024 fails
func TestPostQuantumOnEachHybridGroupAloneAndPureMLKEMRefused(t *testing.T) {
	cert := newTestCert(t, "pq-groups", false)
	addr := startPostQuantumServer(t, cert, true)

	for _, group := range []tls.CurveID{tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024} {
		state := mustConnect(t, addr, clientTrusting(cert, group))
		if state.Version != tls.VersionTLS13 || state.CurveID != group {
			t.Errorf("client offering only %v: version %s, CurveID %v", group, tls.VersionName(state.Version), state.CurveID)
		}
	}
	mustFailWithServerAlert(t, addr, clientTrusting(cert, tls.MLKEM1024))
}

func requestOverConnection(t *testing.T, addr string, cfg *tls.Config) tls.ConnectionState {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		t.Fatalf("handshake failed: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(conn); err != nil {
		t.Fatal(err)
	}
	return conn.ConnectionState()
}

// proves: REQ-TLS-002-AC3 — with the setting on, a session ticket resumes at TLS 1.3 with a hybrid group, and a classical-only client holding the same ticket fails
func TestPostQuantumOnResumptionKeepsTheRules(t *testing.T) {
	cert := newTestCert(t, "pq-resume", false)
	addr := startPostQuantumServer(t, cert, true)
	cache := tls.NewLRUClientSessionCache(4)

	withCache := clientTrusting(cert)
	withCache.ClientSessionCache = cache
	if first := requestOverConnection(t, addr, withCache); first.DidResume {
		t.Fatal("the first handshake resumed a session")
	}
	second := requestOverConnection(t, addr, withCache)
	if !second.DidResume || second.Version != tls.VersionTLS13 || !isHybrid(second.CurveID) {
		t.Errorf("second handshake: resumed %v, version %s, CurveID %v, want resumed TLS 1.3 with a hybrid group",
			second.DidResume, tls.VersionName(second.Version), second.CurveID)
	}

	classical := clientTrusting(cert, classicalGroups...)
	classical.ClientSessionCache = cache
	mustFailWithServerAlert(t, addr, classical)
}

// proves: REQ-TLS-002-AC2 — the three hybrid group constants exist in the Go that builds the server
func TestHybridGroupConstantsExistInThisGo(t *testing.T) {
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(strings.TrimSpace(string(out)) + "/src/crypto/tls/common.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"} {
		if !strings.Contains(string(src), name) {
			t.Errorf("crypto/tls does not define %s", name)
		}
	}
}

func statusServerURL(t *testing.T, postQuantumOnly bool) string {
	t.Helper()
	reg := prometheus.NewRegistry()
	srv := httptest.NewServer(New(Config{Cache: newTestCache(t), Metrics: metrics.New(reg), Registry: reg, PostQuantumOnly: postQuantumOnly, AnonymousLevel: LevelReadWrite}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// proves: REQ-TLS-002-AC5 — /statusz JSON carries tls_key_exchange: "post-quantum key exchange only" when on and "default" when off
func TestStatusJSONSaysTLSKeyExchange(t *testing.T) {
	for _, tc := range []struct {
		on   bool
		want string
	}{{false, "default"}, {true, postQuantumText}} {
		resp, err := http.Get(statusServerURL(t, tc.on) + "/statusz")
		if err != nil {
			t.Fatal(err)
		}
		body := readAll(t, resp.Body)
		_ = resp.Body.Close()
		if want := `"tls_key_exchange": "` + tc.want + `"`; !strings.Contains(body, want) {
			t.Errorf("setting on=%v: status %q lacks %s", tc.on, body, want)
		}
	}
}

// proves: REQ-TLS-002-AC5 — the status page has a "TLS key exchange" row with the same text
func TestStatusPageHasTLSKeyExchangeRow(t *testing.T) {
	for _, tc := range []struct {
		on   bool
		want string
	}{{false, "default"}, {true, postQuantumText}} {
		req, _ := http.NewRequest(http.MethodGet, statusServerURL(t, tc.on)+"/statusz", nil)
		req.Header.Set("Accept", "text/html")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		page := readAll(t, resp.Body)
		_ = resp.Body.Close()
		row := strings.Index(page, "TLS key exchange")
		if row < 0 || !strings.Contains(page[row:], tc.want) {
			t.Errorf("setting on=%v: page has no row \"TLS key exchange\" followed by %q", tc.on, tc.want)
		}
	}
}
