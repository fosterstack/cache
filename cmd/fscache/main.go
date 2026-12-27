// Command fscache is the FosterStack Cache server: a self-hosted,
// drop-in remote build cache speaking Gradle's HttpBuildCache protocol and
// the Apache Maven Build Cache Extension's remote HTTP mode.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fosterstack/cache/internal/blobstore"
	"github.com/fosterstack/cache/internal/buildinfo"
	"github.com/fosterstack/cache/internal/cache"
	"github.com/fosterstack/cache/internal/metadata"
	"github.com/fosterstack/cache/internal/metrics"
	"github.com/fosterstack/cache/internal/server"
	"github.com/fosterstack/cache/internal/storesample"
	"github.com/prometheus/client_golang/prometheus"
)

type config struct {
	addr                 string
	dataDir              string
	maxBytes             int64
	username             string
	password             string
	roUsername           string
	roPassword           string
	maxBodyBytes         int64
	maxConcurrentUploads int64
	tlsCert              string
	tlsKey               string
	tlsPostQuantumOnly   bool
	anonymousLevel       string
}

func loadConfig() (config, error) {
	maxBytes, err := envSize("FSCACHE_MAX_BYTES", 0, "byte count")
	if err != nil {
		return config{}, err
	}
	maxBodyBytes, err := envSize("FSCACHE_MAX_BODY_BYTES", 1<<30, "byte count") // 1 GiB default cap per blob
	if err != nil {
		return config{}, err
	}
	maxUploads, err := envSize("FSCACHE_MAX_CONCURRENT_UPLOADS", 32, "upload count")
	if err != nil {
		return config{}, err
	}
	cfg := config{
		addr:                 envOr("FSCACHE_ADDR", ":8080"),
		dataDir:              envOr("FSCACHE_DATA_DIR", "./data"),
		maxBytes:             maxBytes,
		username:             os.Getenv("FSCACHE_USERNAME"),
		password:             os.Getenv("FSCACHE_PASSWORD"),
		roUsername:           os.Getenv("FSCACHE_RO_USERNAME"),
		roPassword:           os.Getenv("FSCACHE_RO_PASSWORD"),
		maxBodyBytes:         maxBodyBytes,
		maxConcurrentUploads: maxUploads,
		tlsCert:              os.Getenv("FSCACHE_TLS_CERT"),
		tlsKey:               os.Getenv("FSCACHE_TLS_KEY"),
		anonymousLevel:       envOr("FSCACHE_ANONYMOUS_LEVEL", server.LevelNone),
	}
	if !slices.Contains([]string{server.LevelNone, server.LevelRead, server.LevelReadWrite}, cfg.anonymousLevel) {
		return cfg, fmt.Errorf("FSCACHE_ANONYMOUS_LEVEL=%q is not a level: set none, read or readwrite", cfg.anonymousLevel)
	}
	if (cfg.username == "") != (cfg.password == "") {
		return cfg, errors.New("FSCACHE_USERNAME and FSCACHE_PASSWORD must both be set or both be empty")
	}
	if (cfg.roUsername == "") != (cfg.roPassword == "") {
		return cfg, errors.New("FSCACHE_RO_USERNAME and FSCACHE_RO_PASSWORD must both be set or both be empty")
	}
	if strings.Contains(cfg.username, ":") {
		return cfg, errUsernameColon("FSCACHE_USERNAME")
	}
	if strings.Contains(cfg.roUsername, ":") {
		return cfg, errUsernameColon("FSCACHE_RO_USERNAME")
	}
	if cfg.roUsername != "" {
		if cfg.username == "" {
			return cfg, errors.New("FSCACHE_RO_USERNAME and FSCACHE_RO_PASSWORD require " +
				"FSCACHE_USERNAME and FSCACHE_PASSWORD: " +
				"a read-only pair with no read-write pair would leave nothing able to write")
		}
		if cfg.roUsername == cfg.username {
			return cfg, errors.New("FSCACHE_RO_USERNAME must differ from FSCACHE_USERNAME: " +
				"identical usernames make the credential tier ambiguous")
		}
	}
	if cfg.anonymousLevel == server.LevelNone && cfg.username == "" {
		return cfg, errors.New("no login is set: set FSCACHE_USERNAME and FSCACHE_PASSWORD, " +
			"or set FSCACHE_ANONYMOUS_LEVEL to read (downloads open) or readwrite (everything open)")
	}
	if cfg.tlsCert != "" && cfg.tlsKey == "" {
		return cfg, fmt.Errorf("FSCACHE_TLS_CERT=%q is set without FSCACHE_TLS_KEY: "+
			"set both (HTTPS) or neither (plain HTTP)", cfg.tlsCert)
	}
	if cfg.tlsKey != "" && cfg.tlsCert == "" {
		return cfg, fmt.Errorf("FSCACHE_TLS_KEY=%q is set without FSCACHE_TLS_CERT: "+
			"set both (HTTPS) or neither (plain HTTP)", cfg.tlsKey)
	}
	switch os.Getenv("FSCACHE_TLS_POST_QUANTUM_ONLY") {
	case "":
	case "1":
		if cfg.tlsCert == "" {
			return cfg, errors.New("FSCACHE_TLS_POST_QUANTUM_ONLY=1 needs HTTPS: " +
				"set FSCACHE_TLS_CERT and FSCACHE_TLS_KEY for post-quantum key exchange only, or leave it empty")
		}
		cfg.tlsPostQuantumOnly = true
	default:
		return cfg, fmt.Errorf("FSCACHE_TLS_POST_QUANTUM_ONLY=%q is not valid: "+
			"set it to 1 for post-quantum key exchange only, or leave it empty", os.Getenv("FSCACHE_TLS_POST_QUANTUM_ONLY"))
	}
	return cfg, nil
}

func errUsernameColon(name string) error {
	return fmt.Errorf("%s holds a colon: Basic authentication ends the username at the first colon, "+
		"so this login could never succeed", name)
}

// A seam, so a test can stand in a parser that panics (REQ-TLS-001-AC4).
var x509KeyPair = tls.X509KeyPair

// loadKeyPair reads both files once, so a new certificate needs a restart (REQ-TLS-001).
// Parser errors and panic values are not passed on: they could carry key bytes.
func loadKeyPair(certPath, keyPath string) (cert tls.Certificate, err error) {
	certPEM, err := readTLSFile("FSCACHE_TLS_CERT", certPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM, err := readTLSFile("FSCACHE_TLS_KEY", keyPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer func() {
		if recover() != nil {
			cert, err = tls.Certificate{}, errUnusablePair(certPath, keyPath)
		}
	}()
	cert, err = x509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, errUnusablePair(certPath, keyPath)
	}
	return cert, nil
}

func errUnusablePair(certPath, keyPath string) error {
	return fmt.Errorf("FSCACHE_TLS_CERT=%q and FSCACHE_TLS_KEY=%q "+
		"are not a usable certificate and private key pair", certPath, keyPath)
}

// 1 MiB leaves room for a long chain.
const maxTLSFileBytes = 1 << 20

// A seam, so a test can hand back a handle that cannot be read.
var openTLSFile = openTLSFileNoWait

// Errors never carry file content. A symlink to a regular file is followed:
// that is how a Kubernetes Secret volume presents its files.
func readTLSFile(name, path string) ([]byte, error) {
	notRegular := fmt.Errorf("%s=%q is not a regular file", name, path)
	f, err := openTLSFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s=%q cannot be read: %w", name, path, err)
	}
	defer func() { _ = f.Close() }()
	if fst, err := f.Stat(); err != nil || !fst.Mode().IsRegular() {
		return nil, notRegular
	}
	b, err := io.ReadAll(io.LimitReader(f, maxTLSFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s=%q cannot be read: %w", name, path, err)
	}
	if len(b) > maxTLSFileBytes {
		return nil, fmt.Errorf("%s=%q is larger than %d bytes, the most the server reads", name, path, maxTLSFileBytes)
	}
	return b, nil
}

// A test holds knownEnv to the names the code reads and to the README table (REQ-CFG-005).
var knownEnv = []string{
	"FSCACHE_ANONYMOUS_LEVEL",
	"FSCACHE_ADDR",
	"FSCACHE_DATA_DIR",
	"FSCACHE_MAX_BYTES",
	"FSCACHE_MAX_BODY_BYTES",
	"FSCACHE_MAX_CONCURRENT_UPLOADS",
	"FSCACHE_USERNAME",
	"FSCACHE_PASSWORD",
	"FSCACHE_RO_USERNAME",
	"FSCACHE_RO_PASSWORD",
	"FSCACHE_TLS_CERT",
	"FSCACHE_TLS_KEY",
	"FSCACHE_TLS_POST_QUANTUM_ONLY",
}

// warnUnknownEnv never logs a value, which can be a secret, and never fails startup.
func warnUnknownEnv(log *slog.Logger, environ []string) {
	seen := map[string]bool{}
	var unknown []string
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(name, "FSCACHE_") || slices.Contains(knownEnv, name) || seen[name] {
			continue
		}
		seen[name] = true
		unknown = append(unknown, name)
	}
	slices.Sort(unknown)
	for _, name := range unknown {
		if hint := nearestKnown(name); hint != "" {
			log.Warn("fscache: unknown environment variable ignored", "name", name, "did_you_mean", hint)
			continue
		}
		log.Warn("fscache: unknown environment variable ignored", "name", name)
	}
}

// Ties go to the name earlier in knownEnv.
func nearestKnown(name string) string {
	best, bestD := "", 3
	for _, k := range knownEnv {
		if d := levenshtein(name, k); d < bestD {
			best, bestD = k, d
		}
	}
	return best
}

func levenshtein(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

// The marker sits beside the stores it speaks for, so it travels with the volume.
func uncleanMarkerPath(dataDir string) string {
	return filepath.Join(dataDir, ".unclean-shutdown")
}

func markerPresent(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

func writeMarker(path string) error {
	return os.WriteFile(path, []byte("removed on clean shutdown; presence at startup triggers reconciliation\n"), 0o600)
}

func clearMarker(path string) error {
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// envSize fails closed (REQ-CFG-003): a silent default would unbound a bounded cache
// on a units typo. Not Sscanf, which reads "12abc" as 12.
func envSize(key string, def int64, noun string) (int64, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s=%q is not a valid %s (whole non-negative decimal number): %w", key, v, noun, err)
	}
	if n < 0 {
		return 0, fmt.Errorf("%s=%q is negative: the %s cannot be negative", key, v, noun)
	}
	return n, nil
}

// A seam, so a test can run main without ending the test process.
var osExit = os.Exit

var (
	cacheClose     = (*cache.Cache).Close
	cacheReconcile = (*cache.Cache).Reconcile
	httpShutdown   = (*http.Server).Shutdown
	httpServe      = (*http.Server).Serve
	httpServeTLS   = func(s *http.Server, ln net.Listener) error { return s.ServeTLS(ln, "", "") }
	clearMarkerFn  = clearMarker
	serverNew      = server.New
)

func main() { osExit(runMain()) }

// Split from main so a test can read the exit code.
func runMain() int {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("fscache: fatal", "error", err)
		return 1
	}
	return 0
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serve(ctx, log, nil)
}

func reconcileAfterCrash(c *cache.Cache, log *slog.Logger) error {
	log.Warn("fscache: unclean shutdown detected, reconciling stores before serving")
	began := time.Now()
	stats, err := cacheReconcile(c, context.Background())
	if err != nil {
		return fmt.Errorf("startup reconciliation: %w", err)
	}
	log.Info("fscache: reconciled",
		"duration", time.Since(began).Round(time.Millisecond).String(),
		"adopted_blobs", stats.AdoptedBlobs,
		"dropped_records", stats.DroppedRecords,
		"removed_temp_files", stats.RemovedTempFiles)
	return nil
}

// The address logged is the one bound, so ":0" shows the real port. fips140 lets an
// assessor see the -fips build at runtime.
func logStarting(log *slog.Logger, ln net.Listener, cfg config, tlsOn bool) {
	bi := buildinfo.Read()
	log.Info("fscache: starting",
		"version", bi.Version,
		"addr", ln.Addr().String(),
		"data_dir", cfg.dataDir,
		"max_bytes", cfg.maxBytes,
		"auth", enabledOrDisabled(cfg.username != ""),
		"anonymous", cfg.anonymousLevel,
		"tls", enabledOrDisabled(tlsOn),
		"fips140", bi.FIPSNote(),
		"tls_key_exchange", server.TLSKeyExchange(cfg.tlsPostQuantumOnly),
	)
}

func enabledOrDisabled(on bool) string {
	if on {
		return "enabled"
	}
	return "disabled"
}

// ready, when non-nil, lets a test drive a shutdown without racing on a signal.
func serve(ctx context.Context, log *slog.Logger, ready func()) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	// Before the bind and before the data directory (REQ-TLS-001, REQ-CFG-004).
	var tlsCfg *tls.Config
	if cfg.tlsCert != "" {
		cert, err := loadKeyPair(cfg.tlsCert, cfg.tlsKey)
		if err != nil {
			return err
		}
		tlsCfg = server.TLSConfig(cert, cfg.tlsPostQuantumOnly)
	}
	warnUnknownEnv(log, os.Environ())

	// Bound before the data directory is touched (REQ-CFG-004). Connections that arrive
	// during a long reconcile wait in the kernel's listen backlog.
	ln, err := net.Listen("tcp", cfg.addr)
	if err != nil {
		return fmt.Errorf("FSCACHE_ADDR=%q cannot be listened on: %w", cfg.addr, err)
	}
	defer func() { _ = ln.Close() }()

	registry := prometheus.NewRegistry()
	m := metrics.New(registry)
	return withStores(cfg, log, m, func(c *cache.Cache) error {
		handler := newHandler(cfg, log, c, m, prometheus.Gatherers{prometheus.DefaultGatherer, registry})
		httpServer := server.NewHTTPServer(cfg.addr, handler, tlsCfg)
		// A client can cause these errors at will, so they are DEBUG; NewErrorLog also strips
		// the socket addresses (REQ-OBS-006).
		httpServer.ErrorLog = server.NewErrorLog(log.Handler())

		logStarting(log, ln, cfg, tlsCfg != nil)
		warnAccess(log, cfg)
		return serveUntilShutdown(ctx, log, httpServer, ln, ready)
	})
}

// The marker (REQ-STORE-005) is written and removed only while the index is open: opening it
// takes the lock that keeps a second process off the stores, so a new one writes its own after.
func withStores(cfg config, log *slog.Logger, m *metrics.Metrics, use func(*cache.Cache) error) error {
	blobs, err := blobstore.New(filepath.Join(cfg.dataDir, "blobs"))
	if err != nil {
		return fmt.Errorf("open blob store: %w", err)
	}

	meta, err := metadata.Open(filepath.Join(cfg.dataDir, "meta.db"))
	if err != nil {
		return fmt.Errorf("open metadata store: %w", err)
	}

	c := cache.New(blobs, meta,
		cache.WithMaxBytes(cfg.maxBytes),
		cache.WithLogger(log),
		cache.WithOnEvict(func(key string, size int64) {
			m.EvictedTotal.Inc()
		}),
	)

	marker := uncleanMarkerPath(cfg.dataDir)
	wasUnclean, err := markRunning(marker)
	if err != nil {
		_ = cacheClose(c)
		return err
	}
	// Fails closed: a failed reconcile can leave the stores half repaired (REQ-STORE-005-AC4),
	// and a serving or shutdown error can cut an upload between its blob and its index
	// record (REQ-STORE-005-AC5).
	keepMarker := true
	defer func() {
		if !keepMarker {
			if err := clearMarkerFn(marker); err != nil {
				log.Error("fscache: shutdown marker not cleared; next start will reconcile", "error", err)
			}
		}
		if err := cacheClose(c); err != nil {
			if writeErr := writeMarker(marker); writeErr != nil {
				log.Error("fscache: store close failed; unclean marker not written again", "error", errors.Join(err, writeErr))
				return
			}
			log.Error("fscache: store close failed; unclean marker kept", "error", err)
			return
		}
		if keepMarker {
			log.Warn("fscache: unclean marker kept, next start reconciles")
		}
	}()

	if wasUnclean {
		if err := reconcileAfterCrash(c, log); err != nil {
			return err
		}
	}
	if err := use(c); err != nil {
		return err
	}
	keepMarker = false // the one clean return
	return nil
}

// markRunning reports whether a marker was already there: the last process did not exit cleanly.
func markRunning(marker string) (bool, error) {
	wasUnclean, err := markerPresent(marker)
	if err != nil {
		return false, fmt.Errorf("check shutdown marker: %w", err)
	}
	if err := writeMarker(marker); err != nil {
		return false, fmt.Errorf("write shutdown marker: %w", err)
	}
	return wasUnclean, nil
}

func newHandler(
	cfg config, log *slog.Logger, c *cache.Cache, m *metrics.Metrics, gatherer prometheus.Gatherer,
) http.Handler {
	// Sampled once before the listener is served (REQ-OBS-002-AC10). The blob store's
	// volume also holds the metadata index.
	sampler := storesample.New(filepath.Join(cfg.dataDir, "blobs"), storesample.Deps{}, storesample.Options{Log: log})
	sampler.Start()

	return serverNew(server.Config{
		Sampler:              sampler,
		Cache:                c,
		Metrics:              m,
		Registry:             gatherer,
		Log:                  log,
		Auth:                 server.Credentials{Username: cfg.username, Password: cfg.password},
		ROAuth:               server.Credentials{Username: cfg.roUsername, Password: cfg.roPassword},
		PostQuantumOnly:      cfg.tlsPostQuantumOnly,
		AnonymousLevel:       cfg.anonymousLevel,
		MaxBodyBytes:         cfg.maxBodyBytes,
		MaxBytes:             cfg.maxBytes,
		MaxConcurrentUploads: int(cfg.maxConcurrentUploads),
	})
}

func warnAccess(log *slog.Logger, cfg config) {
	switch {
	case cfg.anonymousLevel == server.LevelReadWrite:
		log.Warn("fscache: anonymous read-write access is on: anyone who can reach this server " +
			"can read and overwrite the cache")
	case cfg.anonymousLevel == server.LevelRead && cfg.username == "":
		log.Info("fscache: uploads are refused: FSCACHE_ANONYMOUS_LEVEL is read and no login is set")
	}
}

// serveUntilShutdown reaps the serving goroutine on every path out.
func serveUntilShutdown(
	ctx context.Context, log *slog.Logger, httpServer *http.Server, ln net.Listener, ready func(),
) error {
	errCh := make(chan error, 1)
	// With TLS on, plain HTTP never reaches the handler: Go's server answers it with a 400.
	serveFn := httpServe
	if httpServer.TLSConfig != nil {
		serveFn = httpServeTLS
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := serveFn(httpServer, ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	defer func() {
		_ = httpServer.Close()
		<-done
	}()

	if ready != nil {
		ready()
	}

	select {
	case err := <-errCh:
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
		log.Info("fscache: shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpShutdown(httpServer, shutdownCtx); err != nil {
			return fmt.Errorf("shutdown: %w", err)
		}
	}
	// A serving error that arrived with the shutdown signal is still an error.
	<-done
	select {
	case err := <-errCh:
		return fmt.Errorf("serve: %w", err)
	default:
	}
	return nil
}
