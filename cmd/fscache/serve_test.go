package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/fosterstack/cache/internal/blobstore"
	"github.com/fosterstack/cache/internal/cache"
	"github.com/fosterstack/cache/internal/metadata"
	"github.com/fosterstack/cache/internal/server"
)

var (
	errTestReconcile   = errors.New("test: reconcile failed")
	errTestClose       = errors.New("test: close failed")
	errTestShutdown    = errors.New("test: shutdown failed")
	errTestClearMarker = errors.New("test: clear marker failed")
	errTestServe       = errors.New("test: serve failed")
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
}

// freePort returns an address that was free a moment ago; another process can
// take it, so use it only where serve fails before it binds, or where the test
// cannot learn the address from a running serve.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

type logRecord struct {
	Level          string `json:"level"`
	Msg            string `json:"msg"`
	Addr           string `json:"addr"`
	Name           string `json:"name"`
	DidYouMean     string `json:"did_you_mean"`
	Anonymous      string `json:"anonymous"`
	Duration       string `json:"duration"`
	Error          string `json:"error"`
	TLS            string `json:"tls"`
	Auth           string `json:"auth"`
	FIPS140        string `json:"fips140"`
	TLSKeyExchange string `json:"tls_key_exchange"`
}

func decodeLog(t *testing.T, log string) []logRecord {
	t.Helper()
	var recs []logRecord
	for _, line := range strings.Split(log, "\n") {
		if line == "" {
			continue
		}
		var r logRecord
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Errorf("log line %q: %v", line, err)
			continue
		}
		recs = append(recs, r)
	}
	return recs
}

func recordsWithMsg(t *testing.T, log, msg string) []logRecord {
	t.Helper()
	var found []logRecord
	for _, r := range decodeLog(t, log) {
		if r.Msg == msg {
			found = append(found, r)
		}
	}
	return found
}

// serve binds before it logs "fscache: starting" and before it calls ready,
// so call this from the ready hook.
func boundAddr(t *testing.T, logs fmt.Stringer) string {
	t.Helper()
	recs := recordsWithMsg(t, logs.String(), "fscache: starting")
	if len(recs) == 0 {
		t.Errorf("no \"fscache: starting\" record in the log:\n%s", logs)
		return ""
	}
	return recs[0].Addr
}

func await[T any](t *testing.T, c <-chan T, failure string) T {
	t.Helper()
	var v T
	select {
	case v = <-c:
	case <-time.After(10 * time.Second):
		t.Fatal(failure)
	}
	return v
}

func startServe(ctx context.Context, log *slog.Logger, ready func()) <-chan error {
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, log, ready) }()
	return errc
}

func serveOnce(t *testing.T, log *slog.Logger, atReady func()) error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	return await(t, startServe(ctx, log, func() {
		defer cancel()
		if atReady != nil {
			atReady()
		}
	}), "serve did not shut down within 10s")
}

func startUntilReady(t *testing.T, ctx context.Context, logs *syncBuffer) (string, <-chan error) {
	t.Helper()
	var addr string
	readyc := make(chan struct{})
	errc := startServe(ctx, slog.New(slog.NewJSONHandler(logs, nil)), func() {
		addr = boundAddr(t, logs)
		close(readyc)
	})
	select {
	case <-readyc:
	case err := <-errc:
		t.Fatalf("serve returned before it was ready: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not become ready")
	}
	return addr, errc
}

func checkMarker(t *testing.T, dir string, want bool, when string) {
	t.Helper()
	if present, err := markerPresent(uncleanMarkerPath(dir)); err != nil || present != want {
		t.Errorf("unclean marker present = %v (err %v) %s, want %v", present, err, when, want)
	}
}

func checkIndexCount(t *testing.T, dir string, want int) {
	t.Helper()
	meta, err := metadata.Open(filepath.Join(dir, "meta.db"))
	if err != nil {
		t.Fatalf("reopen the index: %v", err)
	}
	defer func() {
		if err := meta.Close(); err != nil {
			t.Errorf("close the index: %v", err)
		}
	}()
	if n, err := meta.Count(); err != nil || n != want {
		t.Errorf("index holds %d entries (err %v), want %d", n, err, want)
	}
}

func TestServeGracefulShutdown(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")

	if err := serveOnce(t, quietLogger(), nil); err != nil {
		t.Fatalf("serve returned %v, want nil on graceful shutdown", err)
	}
	if present, _ := markerPresent(uncleanMarkerPath(dir)); present {
		t.Error("unclean marker still present after a clean shutdown")
	}
}

func TestServeShutdownLeavesTheNextProcessMarker(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	orig := cacheClose
	var released bool
	cacheClose = func(c *cache.Cache) error {
		if err := orig(c); err != nil {
			return err
		}
		released = true
		return writeMarker(uncleanMarkerPath(dir))
	}
	defer func() { cacheClose = orig }()

	if err := serveOnce(t, quietLogger(), nil); err != nil {
		t.Fatalf("serve returned %v, want nil on graceful shutdown", err)
	}
	if !released {
		t.Fatal("serve never closed the stores")
	}
	checkMarker(t, dir, true, "after the old server returned: it removed the new process's marker")
}

func TestServeOverlappingStartKeepsMarker(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	marker := uncleanMarkerPath(dir)
	if err := writeMarker(marker); err != nil {
		t.Fatalf("seed marker: %v", err)
	}
	old, err := metadata.Open(filepath.Join(dir, "meta.db"))
	if err != nil {
		t.Fatalf("open the index as the old process: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var atReady bool
	errc := startServe(ctx, quietLogger(), func() {
		atReady, _ = markerPresent(marker)
		cancel()
	})
	for deadline := time.Now().Add(4 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, "blobs")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the new start never created the blobs directory")
		}
	}
	if err := clearMarker(marker); err != nil {
		t.Fatalf("remove the marker as the old process: %v", err)
	}
	if err := old.Close(); err != nil {
		t.Fatalf("close the old process's index: %v", err)
	}
	if err := await(t, errc, "serve did not shut down"); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !atReady {
		t.Error("no unclean marker while the new server runs: the old process's shutdown removed it")
	}
	if present, err := markerPresent(marker); err != nil || present {
		t.Errorf("unclean marker present = %v (err %v) after a clean shutdown, want false", present, err)
	}
}

// An unwritable data dir fails the blob-store open.
func TestServeOpenError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	openEnv(t)
	parent := t.TempDir()
	locked := filepath.Join(parent, "locked")
	if err := os.Mkdir(locked, 0o500); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Setenv("FSCACHE_DATA_DIR", filepath.Join(locked, "data"))
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	if err := serve(context.Background(), quietLogger(), nil); err == nil {
		t.Fatal("serve succeeded against an unwritable data dir")
	}
}

func TestRunMainReturnsOneOnError(t *testing.T) {
	openEnv(t)
	t.Setenv("FSCACHE_MAX_BYTES", "-5")
	if code := runMain(); code != 1 {
		t.Fatalf("runMain = %d, want 1", code)
	}
}

func TestRunMainReturnsZeroOnSignal(t *testing.T) {
	openEnv(t)
	t.Setenv("FSCACHE_DATA_DIR", t.TempDir())
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	done := make(chan int, 1)
	go func() { done <- runMain() }()
	// Time to bind and install the SIGTERM handler; an uncaught SIGTERM would
	// kill the test process.
	time.Sleep(1500 * time.Millisecond)
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM: %v", err)
	}
	if code := await(t, done, "runMain did not return after SIGTERM"); code != 0 {
		t.Fatalf("runMain = %d, want 0 after graceful shutdown", code)
	}
}

func TestMainDelegatesToExit(t *testing.T) {
	openEnv(t)
	t.Setenv("FSCACHE_MAX_BYTES", "garbage")
	var got int
	var once sync.Once
	orig := osExit
	osExit = func(code int) { once.Do(func() { got = code }) }
	defer func() { osExit = orig }()
	main()
	if got != 1 {
		t.Fatalf("main exited %d, want 1", got)
	}
}

func TestMarkerPresentStatError(t *testing.T) {
	dir := t.TempDir()
	notDir := filepath.Join(dir, "afile")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	// ENOTDIR, not IsNotExist.
	_, err := markerPresent(filepath.Join(notDir, "marker"))
	if err == nil {
		t.Fatal("markerPresent returned nil error for a non-directory parent")
	}
}

func TestServeBlobOpenError(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "blobs"), []byte("x"), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	if err := serve(context.Background(), quietLogger(), nil); err == nil ||
		!strings.Contains(err.Error(), "blob store") {
		t.Fatalf("serve error = %v, want a blob store open error", err)
	}
}

func TestServeMetaOpenError(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "meta.db"), 0o750); err != nil {
		t.Fatalf("seed: %v", err)
	}
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	if err := serve(context.Background(), quietLogger(), nil); err == nil ||
		!strings.Contains(err.Error(), "metadata store") {
		t.Fatalf("serve error = %v, want a metadata store open error", err)
	}
	if present, err := markerPresent(uncleanMarkerPath(dir)); err != nil || present {
		t.Errorf("unclean marker present = %v (err %v) after a start without the index, want false",
			present, err)
	}
}

// REQ-STORE-005-AC4: a failed reconcile aborts startup and keeps the marker,
// so the next start reconciles again.
func TestServeReconcileError(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	if err := writeMarker(uncleanMarkerPath(dir)); err != nil {
		t.Fatalf("seed marker: %v", err)
	}
	orig := cacheReconcile
	cacheReconcile = func(*cache.Cache, context.Context) (cache.ReconcileStats, error) {
		return cache.ReconcileStats{}, errTestReconcile
	}
	defer func() { cacheReconcile = orig }()
	closes := countCloses(t)

	served := false
	if err := serve(context.Background(), quietLogger(), func() { served = true }); err == nil ||
		!strings.Contains(err.Error(), "reconciliation") {
		t.Fatalf("serve error = %v, want a reconciliation error", err)
	}
	if served {
		t.Error("serve reached the serving stage after a failed reconcile")
	}
	if *closes != 1 {
		t.Errorf("stores closed %d times, want 1", *closes)
	}
	// The index can be opened again: the failed start released it.
	meta, err := metadata.Open(filepath.Join(dir, "meta.db"))
	if err != nil {
		t.Fatalf("reopen the index after the failed start: %v", err)
	}
	if err := meta.Close(); err != nil {
		t.Fatalf("close the reopened index: %v", err)
	}
	checkMarker(t, dir, true, "after a failed reconcile")
}

// REQ-STORE-005-AC4: a panic in the startup reconcile is not swallowed, and the
// marker stays.
func TestServeReconcilePanicKeepsMarker(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	if err := writeMarker(uncleanMarkerPath(dir)); err != nil {
		t.Fatalf("seed marker: %v", err)
	}
	const boom = "test: reconcile panicked"
	orig := cacheReconcile
	cacheReconcile = func(*cache.Cache, context.Context) (cache.ReconcileStats, error) { panic(boom) }
	defer func() { cacheReconcile = orig }()
	closes := countCloses(t)

	if r := recoverServe(context.Background(), nil); r != boom {
		t.Fatalf("recovered %v from serve, want the reconcile panic %q to propagate", r, boom)
	}
	if *closes != 1 {
		t.Errorf("stores closed %d times, want 1", *closes)
	}
	checkMarker(t, dir, true, "after a panic in reconcile")
}

// REQ-STORE-005-AC4: a reconcile that changed the index and then failed is
// resumed by the next start, which also removes the stale temporary file.
func TestServeReconcileResumesAfterAFailedStart(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")

	keys := []string{"orphan-one", "orphan-two", "orphan-three"}
	stray := seedCrashedStore(t, dir, keys)

	// First start: the reconcile indexes one blob, then fails.
	orig := cacheReconcile
	cacheReconcile = func(c *cache.Cache, ctx context.Context) (cache.ReconcileStats, error) {
		if _, err := c.Put(ctx, keys[0], strings.NewReader("bytes of "+keys[0])); err != nil {
			return cache.ReconcileStats{}, err
		}
		return cache.ReconcileStats{AdoptedBlobs: 1}, errTestReconcile
	}
	err := serve(context.Background(), quietLogger(), nil)
	cacheReconcile = orig
	if err == nil || !strings.Contains(err.Error(), "reconciliation") {
		t.Fatalf("first start error = %v, want a reconciliation error", err)
	}
	if present, _ := markerPresent(uncleanMarkerPath(dir)); !present {
		t.Fatal("marker gone after the failed first start")
	}
	if _, err := os.Stat(stray); err != nil {
		t.Fatalf("stale temp file gone before the resumed reconcile (stat err %v): the test would prove nothing", err)
	}

	var logs syncBuffer
	log := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := serveOnce(t, log, nil); err != nil {
		t.Fatalf("second start returned %v", err)
	}
	out := logs.String()
	if !strings.Contains(out, "fscache: reconciled") || !strings.Contains(out, "adopted_blobs=2") {
		t.Errorf("second start log lacks the reconciled line with adopted_blobs=2:\n%s", out)
	}
	if !strings.Contains(out, "removed_temp_files=1") {
		t.Errorf("second start log lacks removed_temp_files=1:\n%s", out)
	}
	if _, err := os.Stat(stray); !os.IsNotExist(err) {
		t.Errorf("stale temp file still in +tmp after the resumed reconcile (stat err %v)", err)
	}
	checkIndexCount(t, dir, len(keys))
	if present, _ := markerPresent(uncleanMarkerPath(dir)); present {
		t.Error("marker still present after the clean second run")
	}
}

func seedCrashedStore(t *testing.T, dir string, keys []string) string {
	t.Helper()
	blobs, err := blobstore.New(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatalf("open blob store: %v", err)
	}
	for _, k := range keys {
		if _, err := blobs.Put(k, strings.NewReader("bytes of "+k)); err != nil {
			t.Fatalf("seed blob %s: %v", k, err)
		}
	}
	if err := blobs.Close(); err != nil {
		t.Fatalf("close blob store: %v", err)
	}
	stray := filepath.Join(dir, "blobs", "+tmp", ".tmp-cafecafecafecafecafecafecafecafe")
	if err := os.MkdirAll(filepath.Dir(stray), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stray, []byte("interrupted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeMarker(uncleanMarkerPath(dir)); err != nil {
		t.Fatalf("seed marker: %v", err)
	}
	return stray
}

// A store Close failure at shutdown is logged and keeps the marker.
func TestServeCloseErrorKeepsMarker(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	orig := cacheClose
	cacheClose = func(c *cache.Cache) error { _ = orig(c); return errTestClose }
	defer func() { cacheClose = orig }()

	var logs syncBuffer
	if err := serveOnce(t, slog.New(slog.NewJSONHandler(&logs, nil)), nil); err != nil {
		t.Fatalf("serve returned %v; the Close error is logged, not returned", err)
	}
	if present, _ := markerPresent(uncleanMarkerPath(dir)); !present {
		t.Error("marker was cleared despite a Close failure")
	}
	kept := recordsWithMsg(t, logs.String(), "fscache: store close failed; unclean marker kept")
	if len(kept) != 1 || kept[0].Level != "ERROR" || kept[0].Error != errTestClose.Error() {
		t.Errorf("marker kept records = %+v, want one error carrying %q", kept, errTestClose)
	}
}

func TestServeCloseErrorWithMarkerNotWrittenAgainIsLogged(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	orig := cacheClose
	cacheClose = func(c *cache.Cache) error {
		if err := orig(c); err != nil {
			return err
		}
		if err := os.Mkdir(uncleanMarkerPath(dir), 0o750); err != nil {
			return err
		}
		return errTestClose
	}
	defer func() { cacheClose = orig }()

	var logs syncBuffer
	if err := serveOnce(t, slog.New(slog.NewJSONHandler(&logs, nil)), nil); err != nil {
		t.Fatalf("serve returned %v; the Close error is logged, not returned", err)
	}
	var failures []logRecord
	for _, r := range decodeLog(t, logs.String()) {
		if strings.Contains(r.Msg, "marker kept") {
			t.Errorf("the log claims the marker was kept: %+v", r)
		}
		if r.Level == "ERROR" {
			failures = append(failures, r)
		}
	}
	if len(failures) != 1 || failures[0].Msg != "fscache: store close failed; unclean marker not written again" ||
		!strings.Contains(failures[0].Error, errTestClose.Error()) ||
		!strings.Contains(failures[0].Error, uncleanMarkerPath(dir)) {
		t.Errorf("error records = %+v, want one saying the marker was not written again, "+
			"carrying %q and the write error", failures, errTestClose)
	}
}

// A Shutdown failure surfaces as a shutdown error.
func TestServeShutdownError(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	orig := httpShutdown
	httpShutdown = func(*http.Server, context.Context) error { return errTestShutdown }
	defer func() { httpShutdown = orig }()

	if err := serveOnce(t, quietLogger(), nil); err == nil || !strings.Contains(err.Error(), "shutdown") {
		t.Fatalf("serve error = %v, want a shutdown error", err)
	}
}

func countCloses(t *testing.T) *int {
	t.Helper()
	orig := cacheClose
	n := new(int)
	cacheClose = func(c *cache.Cache) error { *n++; return orig(c) }
	t.Cleanup(func() { cacheClose = orig })
	return n
}

// REQ-STORE-005-AC5: a serving error after the startup reconcile keeps the marker.
func TestServeErrorKeepsMarker(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	if err := writeMarker(uncleanMarkerPath(dir)); err != nil {
		t.Fatalf("seed marker: %v", err)
	}
	closes := countCloses(t)
	orig := httpServe
	httpServe = func(*http.Server, net.Listener) error { return errTestServe }
	defer func() { httpServe = orig }()

	var logs syncBuffer
	log := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	err := serve(context.Background(), log, nil)
	if err == nil || !errors.Is(err, errTestServe) || !strings.Contains(err.Error(), "serve:") {
		t.Fatalf("serve error = %v, want a serve error wrapping %v", err, errTestServe)
	}
	if !strings.Contains(logs.String(), "fscache: reconciled") {
		t.Fatalf("the startup reconcile did not complete first:\n%s", logs.String())
	}
	if *closes != 1 {
		t.Errorf("stores closed %d times, want 1", *closes)
	}
	checkMarker(t, dir, true, "after a serving error")
}

// REQ-STORE-005-AC5: a shutdown that fails with an upload in flight keeps the
// marker.
func TestServeShutdownErrorWithUploadInFlightKeepsMarker(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	closes := countCloses(t)
	orig := httpShutdown
	httpShutdown = func(*http.Server, context.Context) error { return context.DeadlineExceeded }
	defer func() { httpShutdown = orig }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var logs syncBuffer
	addr, errc := startUntilReady(t, ctx, &logs)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	holdUpload(t, conn, dir, "/in-flight-key")

	cancel()
	err = await(t, errc, "serve did not return")
	if err == nil || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "shutdown:") {
		t.Fatalf("serve error = %v, want a shutdown error wrapping %v", err, context.DeadlineExceeded)
	}
	if *closes != 1 {
		t.Errorf("stores closed %d times, want 1", *closes)
	}
	checkMarker(t, dir, true, "after a shutdown error with an upload in flight")
}

func holdUpload(t *testing.T, conn net.Conn, dir, path string) {
	t.Helper()
	request := "PUT " + path + " HTTP/1.1\r\nHost: test\r\nContent-Length: 100\r\n\r\n0123456789"
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatalf("write the held request: %v", err)
	}
	// The blob store creates its temporary file before it copies the body, so
	// wait for the bytes, not only the file.
	const heldSent = 10
	tmpDir := filepath.Join(dir, "blobs", "+tmp")
	var heldSize int64 = -1
	deadline := time.Now().Add(10 * time.Second)
	for {
		if entries, _ := os.ReadDir(tmpDir); len(entries) == 1 {
			if fi, err := entries[0].Info(); err == nil {
				heldSize = fi.Size()
			}
		}
		if heldSize == heldSent {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the held upload's temporary file holds %d bytes after 10s (-1: none), want the %d sent",
				heldSize, heldSent)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// REQ-STORE-005-AC5: an upload stored but never indexed when the stores closed
// is adopted by the next start, which then clears the marker.
func TestServeShutdownErrorOrphanAdoptedOnNextStart(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")

	origShutdown := httpShutdown
	httpShutdown = func(*http.Server, context.Context) error { return context.DeadlineExceeded }
	origClose := cacheClose
	// Stands in for the handler's rename: a blob in place with no index record
	// when the stores close.
	cacheClose = func(c *cache.Cache) error {
		b, err := blobstore.New(filepath.Join(dir, "blobs"))
		if err != nil {
			return err
		}
		if _, err := b.Put("orphan-key", strings.NewReader("stored, never indexed")); err != nil {
			return err
		}
		if err := b.Close(); err != nil {
			return err
		}
		return origClose(c)
	}
	err := serveOnce(t, quietLogger(), nil)
	httpShutdown, cacheClose = origShutdown, origClose
	if err == nil || !strings.Contains(err.Error(), "shutdown:") {
		t.Fatalf("first run error = %v, want a shutdown error", err)
	}
	if present, _ := markerPresent(uncleanMarkerPath(dir)); !present {
		t.Fatal("marker gone after the shutdown error")
	}

	var logs syncBuffer
	log := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := serveOnce(t, log, nil); err != nil {
		t.Fatalf("next start returned %v", err)
	}
	out := logs.String()
	if !strings.Contains(out, "fscache: reconciled") || !strings.Contains(out, "adopted_blobs=1") {
		t.Errorf("next start log lacks the reconciled line with adopted_blobs=1:\n%s", out)
	}
	checkIndexCount(t, dir, 1)
	if present, _ := markerPresent(uncleanMarkerPath(dir)); present {
		t.Error("marker still present after the clean next run")
	}
}

// proves: REQ-STORE-005-AC5 — end to end over real sockets, plain and TLS: an
// upload held in flight, a real serving error, then a restart on the same data
// directory
//
// The listener is closed under the real Serve / ServeTLS. A real handler cannot
// be parked between an upload's rename and its index record; that case is
// TestServeShutdownErrorOrphanAdoptedOnNextStart.
func TestServeRealServingErrorWithUploadInFlightThenRestart(t *testing.T) {
	for _, withTLS := range []bool{false, true} {
		name := "plain"
		if withTLS {
			name = "tls"
		}
		t.Run(name, func(t *testing.T) { realServingErrorThenRestart(t, withTLS) })
	}
}

const doneBody = "completed before the serving error"

func realServingErrorThenRestart(t *testing.T, withTLS bool) {
	rig := newRestartRig(t, withTLS)
	failWithUploadInFlight(t, rig)
	restartAndCheck(t, rig)
}

type restartRig struct {
	dir, scheme string
	addr        string // of the run now serving
	client      *http.Client
	dial        func() (net.Conn, error)
	listeners   chan net.Listener
}

func newRestartRig(t *testing.T, withTLS bool) *restartRig {
	t.Helper()
	openEnv(t)
	rig := &restartRig{
		dir:       t.TempDir(),
		scheme:    "http",
		client:    &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}},
		listeners: make(chan net.Listener, 2),
	}
	t.Setenv("FSCACHE_DATA_DIR", rig.dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	rig.dial = func() (net.Conn, error) { return net.DialTimeout("tcp", rig.addr, 10*time.Second) }
	if withTLS {
		rig.useTLS(t)
	}
	handOverListeners(t, withTLS, rig.listeners)
	return rig
}

func (rig *restartRig) useTLS(t *testing.T) {
	t.Helper()
	p := writePair(t, t.TempDir(), "ac5e2e", "MARKER-AC5E2E-7f3d9c")
	t.Setenv("FSCACHE_TLS_CERT", p.certPath)
	t.Setenv("FSCACHE_TLS_KEY", p.keyPath)
	rig.scheme = "https"
	rig.client = tlsTestClient(p.leaf)
	pool := x509.NewCertPool()
	pool.AddCert(p.leaf)
	rig.dial = func() (net.Conn, error) {
		d := &net.Dialer{Timeout: 10 * time.Second}
		return tls.DialWithDialer(d, "tcp", rig.addr, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})
	}
}

func handOverListeners(t *testing.T, withTLS bool, listeners chan<- net.Listener) {
	t.Helper()
	// The real Serve / ServeTLS, with its listener handed to the test; the other
	// one fails the test if serve calls it.
	origPlain, origTLS := httpServe, httpServeTLS
	t.Cleanup(func() { httpServe, httpServeTLS = origPlain, origTLS })
	wrong := func(*http.Server, net.Listener) error {
		t.Error("serve chose the wrong serving path")
		return nil
	}
	handOver := func(real func(*http.Server, net.Listener) error) func(*http.Server, net.Listener) error {
		return func(s *http.Server, l net.Listener) error {
			listeners <- l
			return real(s, l)
		}
	}
	httpServe, httpServeTLS = handOver(origPlain), wrong
	if withTLS {
		httpServe, httpServeTLS = wrong, handOver(origTLS)
	}
}

func (rig *restartRig) do(t *testing.T, method, path, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, rig.scheme+"://"+rig.addr+path, strings.NewReader(body))
	if err != nil {
		t.Fatalf("request %s %s: %v", method, path, err)
	}
	resp, err := rig.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s %s: %v", method, path, err)
	}
	return resp.StatusCode, string(b)
}

func failWithUploadInFlight(t *testing.T, rig *restartRig) {
	t.Helper()
	// First run: no marker at start, so no reconcile; the marker is written.
	closes := countCloses(t)
	var logs syncBuffer
	addr, errc := startUntilReady(t, context.Background(), &logs)
	rig.addr = addr
	ln := await(t, rig.listeners, "the serving goroutine never received the listener")

	if code, _ := rig.do(t, http.MethodPut, "/done-key", doneBody); code != http.StatusCreated {
		t.Fatalf("PUT /done-key answered %d, want 201", code)
	}
	held, err := rig.dial()
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = held.Close() }()
	holdUpload(t, held, rig.dir, "/held-key")

	if err := ln.Close(); err != nil {
		t.Fatalf("close the listener: %v", err)
	}
	err = await(t, errc, "first run did not return on the serving error")
	if err == nil || !errors.Is(err, net.ErrClosed) || !strings.Contains(err.Error(), "serve:") {
		t.Fatalf("first run error = %v, want a serve error wrapping %v", err, net.ErrClosed)
	}
	if *closes != 1 {
		t.Errorf("stores closed %d times, want 1", *closes)
	}
	if present, err := markerPresent(uncleanMarkerPath(rig.dir)); err != nil || !present {
		t.Fatalf("unclean marker present = %v (err %v) after a serving error with an upload in flight, want true",
			present, err)
	}
	checkCutUnanswered(t, held)
}

func checkCutUnanswered(t *testing.T, held net.Conn) {
	t.Helper()
	// The server must have closed the held connection before the handler finished.
	if err := held.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("read deadline: %v", err)
	}
	got, rerr := io.ReadAll(held)
	var ne net.Error
	if errors.As(rerr, &ne) && ne.Timeout() {
		t.Fatal("the held upload's connection is still open after serve returned")
	}
	if len(got) != 0 {
		t.Errorf("the held upload was answered: %q", got)
	}
}

func restartAndCheck(t *testing.T, rig *restartRig) {
	t.Helper()
	var logs syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, errc := startUntilReady(t, ctx, &logs)
	rig.addr = addr
	await(t, rig.listeners, "the second run's serving goroutine never received the listener")

	out := logs.String() // the reconcile runs before ready
	if !strings.Contains(out, "unclean shutdown detected") || !strings.Contains(out, "fscache: reconciled") {
		t.Fatalf("second run did not reconcile before serving:\n%s", out)
	}
	if !strings.Contains(out, `"adopted_blobs":0`) {
		t.Errorf("second run adopted a blob; the held upload was partial:\n%s", out)
	}
	checkRecoveredKeys(t, rig)
	checkStoreCounts(t, rig)

	cancel()
	if err := await(t, errc, "second run did not shut down"); err != nil {
		t.Fatalf("second run returned %v on a clean shutdown", err)
	}
	checkMarker(t, rig.dir, false, "after the clean second run")
}

func checkRecoveredKeys(t *testing.T, rig *restartRig) {
	t.Helper()
	if code, body := rig.do(t, http.MethodGet, "/done-key", ""); code != http.StatusOK || body != doneBody {
		t.Errorf("GET /done-key = %d %q, want 200 %q", code, body, doneBody)
	}
	if code, _ := rig.do(t, http.MethodGet, "/held-key", ""); code != http.StatusNotFound {
		t.Errorf("GET /held-key = %d, want 404: a partial upload is not a hit", code)
	}
	tmpDir := filepath.Join(rig.dir, "blobs", "+tmp")
	if entries, err := os.ReadDir(tmpDir); err != nil || len(entries) != 0 {
		t.Errorf("temporary files after the reconcile: %d (err %v), want none", len(entries), err)
	}
}

func checkStoreCounts(t *testing.T, rig *restartRig) {
	t.Helper()
	_, statusBody := rig.do(t, http.MethodGet, "/statusz", "")
	var st struct {
		Bytes   int64 `json:"store_bytes"`
		Entries int   `json:"store_entries"`
	}
	if err := json.Unmarshal([]byte(statusBody), &st); err != nil {
		t.Fatalf("decode /statusz: %v\n%s", err, statusBody)
	}
	_, scrape := rig.do(t, http.MethodGet, "/metrics", "")
	if metricLine(scrape, "go_goroutines ") == "" {
		t.Errorf("/metrics of the second run in one process has no go_goroutines:\n%s", scrape)
	}
	if st.Entries != 1 || st.Bytes != int64(len(doneBody)) {
		t.Errorf("/statusz entries=%d bytes=%d, want 1 and %d", st.Entries, st.Bytes, len(doneBody))
	}
	got, want := metricLine(scrape, "fscache_store_entries "), fmt.Sprintf("fscache_store_entries %d", st.Entries)
	if got != want {
		t.Errorf("/metrics %q, /statusz says %q", got, want)
	}
	got, want = metricLine(scrape, "fscache_store_bytes "), fmt.Sprintf("fscache_store_bytes %d", st.Bytes)
	if got != want {
		t.Errorf("/metrics %q, /statusz says %q", got, want)
	}
}

func recoverServe(ctx context.Context, ready func()) (r any) {
	defer func() { r = recover() }()
	_ = serve(ctx, quietLogger(), ready)
	return nil
}

// REQ-STORE-005: a panic before the serving loop is not a clean shutdown.
func TestServePanicInReadyKeepsMarker(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	closes := countCloses(t)
	const boom = "test: ready panicked"
	if r := recoverServe(context.Background(), func() { panic(boom) }); r != boom {
		t.Fatalf("recovered %v from serve, want the panic %q to propagate", r, boom)
	}
	if *closes != 1 {
		t.Errorf("stores closed %d times, want 1", *closes)
	}
	checkMarker(t, dir, true, "after a panic in ready")
}

func TestServePanicInServerNewKeepsMarker(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	closes := countCloses(t)
	const boom = "test: server.New panicked"
	orig := serverNew
	serverNew = func(server.Config) http.Handler { panic(boom) }
	defer func() { serverNew = orig }()
	if r := recoverServe(context.Background(), nil); r != boom {
		t.Fatalf("recovered %v from serve, want the panic %q to propagate", r, boom)
	}
	if *closes != 1 {
		t.Errorf("stores closed %d times, want 1", *closes)
	}
	checkMarker(t, dir, true, "after a panic in server.New")
}

// REQ-STORE-005-AC5: a serving error that arrives after the shutdown signal was
// taken is still returned.
func TestServeErrorAfterShutdownSignalIsReturned(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	release := make(chan struct{})
	origServe, origShutdown := httpServe, httpShutdown
	// Serve blocks until Shutdown, so the select can only take the cancelled context.
	httpServe = func(_ *http.Server, l net.Listener) error {
		<-release
		_ = l.Close()
		return errTestServe
	}
	httpShutdown = func(*http.Server, context.Context) error { close(release); return nil }
	defer func() { httpServe, httpShutdown = origServe, origShutdown }()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := serve(ctx, quietLogger(), nil)
	if err == nil || !errors.Is(err, errTestServe) || !strings.Contains(err.Error(), "serve:") {
		t.Fatalf("serve error = %v, want the serving error %v", err, errTestServe)
	}
	checkMarker(t, dir, true, "after a serving error during shutdown")
}

type tlsExit struct {
	name      string
	raceStop  bool // ServeTLS fails only after the shutdown signal was taken
	noSignal  bool // no shutdown signal: serve must return on the error alone
	serveTLS  func(*http.Server, net.Listener) error
	shutdown  func(*http.Server, context.Context) error
	wantErr   error
	wantInErr string
	keep      bool
}

// proves: REQ-STORE-005-AC5 — with TLS on, a listener error, a serving error
// after the shutdown signal and a shutdown error each keep the marker
func TestServeTLSErrorsKeepMarker(t *testing.T) {
	p := writePair(t, t.TempDir(), "ac5", "MARKER-AC5-1a2b3c")
	realTLS := httpServeTLS
	closeFirst := func(s *http.Server, l net.Listener) error {
		_ = l.Close()
		return realTLS(s, l)
	}
	failShutdown := func(*http.Server, context.Context) error { return errTestShutdown }
	for _, tc := range []tlsExit{
		{name: "listener error", serveTLS: closeFirst, noSignal: true,
			wantErr: net.ErrClosed, wantInErr: "serve:", keep: true},
		{name: "serving error after the shutdown signal", raceStop: true,
			wantErr: net.ErrClosed, wantInErr: "serve:", keep: true},
		{name: "shutdown error", serveTLS: realTLS, shutdown: failShutdown,
			wantErr: errTestShutdown, wantInErr: "shutdown:", keep: true},
		{name: "clean return", serveTLS: realTLS, keep: false},
	} {
		t.Run(tc.name, func(t *testing.T) { checkTLSExit(t, p, tc) })
	}
}

func checkTLSExit(t *testing.T, p testPair, tc tlsExit) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	t.Setenv("FSCACHE_TLS_CERT", p.certPath)
	t.Setenv("FSCACHE_TLS_KEY", p.keyPath)
	closes := countCloses(t)

	origPlain, origTLS, origShutdown := httpServe, httpServeTLS, httpShutdown
	t.Cleanup(func() { httpServe, httpServeTLS, httpShutdown = origPlain, origTLS, origShutdown })
	httpServe = func(*http.Server, net.Listener) error {
		t.Error("plain Serve called with TLS configured")
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var logs syncBuffer
	ready := func() { cancel() }
	if tc.noSignal {
		ready = nil
	}
	serveTLS := tc.serveTLS
	if tc.shutdown != nil {
		httpShutdown = tc.shutdown
	}
	if tc.raceStop {
		serveTLS, httpShutdown, ready = listenerFailsAfterSignal(t, p, &logs, cancel)
	}
	var tlsCalls atomic.Int32
	httpServeTLS = func(s *http.Server, l net.Listener) error { tlsCalls.Add(1); return serveTLS(s, l) }

	errc := startServe(ctx, slog.New(slog.NewJSONHandler(&logs, nil)), ready)
	err := await(t, errc, "serve did not return")
	if tc.wantErr == nil {
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
	} else if !errors.Is(err, tc.wantErr) || !strings.Contains(err.Error(), tc.wantInErr) {
		t.Fatalf("serve error = %v, want %q wrapping %v", err, tc.wantInErr, tc.wantErr)
	}
	if n := tlsCalls.Load(); n != 1 {
		t.Errorf("ServeTLS called %d times, want 1", n)
	}
	if *closes != 1 {
		t.Errorf("stores closed %d times, want 1", *closes)
	}
	checkMarker(t, dir, tc.keep, "after "+tc.name)
}

func listenerFailsAfterSignal(t *testing.T, p testPair, logs *syncBuffer, cancel func()) (
	serveTLS func(*http.Server, net.Listener) error,
	shutdown func(*http.Server, context.Context) error,
	ready func(),
) {
	// The signal is given only once a handshake shows the real ServeTLS accepting.
	// Shutdown then closes the listener under it and waits for its accept error
	// (net.ErrClosed: the server is not yet shutting down) before the real Shutdown.
	realTLS, realShutdown := httpServeTLS, httpShutdown
	lnc := make(chan net.Listener, 1)
	returned := make(chan struct{})
	serveTLS = func(s *http.Server, l net.Listener) error {
		lnc <- l
		defer close(returned)
		return realTLS(s, l)
	}
	shutdown = func(s *http.Server, c context.Context) error {
		_ = (<-lnc).Close()
		<-returned
		return realShutdown(s, c)
	}
	pool := x509.NewCertPool()
	pool.AddCert(p.leaf)
	ready = func() {
		d := &net.Dialer{Timeout: 10 * time.Second}
		config := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		conn, err := tls.DialWithDialer(d, "tcp", boundAddr(t, logs), config)
		if err != nil {
			t.Errorf("TLS handshake with the running ServeTLS: %v", err)
		} else {
			_ = conn.Close()
		}
		cancel()
	}
	return serveTLS, shutdown, ready
}

// A symlink loop makes the marker check fail.
func TestServeMarkerCheckError(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	marker := uncleanMarkerPath(dir)
	if err := os.Symlink(marker, marker); err != nil {
		t.Fatalf("seed: %v", err)
	}
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	if err := serve(context.Background(), quietLogger(), nil); err == nil ||
		!strings.Contains(err.Error(), "check shutdown marker") {
		t.Fatalf("serve error = %v, want a shutdown-marker check error", err)
	}
}

func TestServeAuthAndEviction(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	t.Setenv("FSCACHE_USERNAME", "u")
	t.Setenv("FSCACHE_PASSWORD", "p")
	t.Setenv("FSCACHE_MAX_BYTES", "64") // holds one small entry

	var logs syncBuffer
	err := serveOnce(t, slog.New(slog.NewJSONHandler(&logs, nil)), func() {
		base := "http://" + boundAddr(t, &logs)
		do := func(method, path, body string) (int, string) {
			req, err := http.NewRequest(method, base+path, strings.NewReader(body))
			if err != nil {
				t.Errorf("request %s %s: %v", method, path, err)
				return 0, ""
			}
			req.SetBasicAuth("u", "p")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Errorf("%s %s: %v", method, path, err)
				return 0, ""
			}
			defer func() { _ = resp.Body.Close() }()
			b, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Errorf("read %s %s: %v", method, path, err)
			}
			return resp.StatusCode, string(b)
		}
		// The second 40-byte PUT must evict the first.
		blob := strings.Repeat("x", 40)
		for _, path := range []string{"/k1", "/k2"} {
			if code, _ := do(http.MethodPut, path, blob); code != http.StatusCreated {
				t.Errorf("PUT %s answered %d, want 201", path, code)
			}
		}
		if code, got := do(http.MethodGet, "/k2", ""); code != http.StatusOK || got != blob {
			t.Errorf("GET /k2 = %d %q, want 200 and the uploaded bytes", code, got)
		}
		if code, _ := do(http.MethodGet, "/k1", ""); code != http.StatusNotFound {
			t.Errorf("GET /k1 = %d, want 404: it must be evicted", code)
		}
		_, scrape := do(http.MethodGet, "/metrics", "")
		const want = "fscache_evicted_entries_total 1"
		if got := metricLine(scrape, "fscache_evicted_entries_total "); got != want {
			t.Errorf("/metrics shows %q, want %q", got, want)
		}
	})
	if err != nil {
		t.Fatalf("serve returned %v", err)
	}
}

func TestServeClearMarkerError(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	orig := clearMarkerFn
	clearMarkerFn = func(string) error { return errTestClearMarker }
	defer func() { clearMarkerFn = orig }()

	if err := serveOnce(t, quietLogger(), nil); err != nil {
		t.Fatalf("serve returned %v; a clearMarker error is logged, not returned", err)
	}
}

// The first scrape, with no request before it, already holds measured values
// (REQ-OBS-002-AC10).
func TestServeSeedsTheDiskGaugesBeforeAnyRequest(t *testing.T) {
	openEnv(t)
	t.Setenv("FSCACHE_DATA_DIR", t.TempDir())
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	var logs syncBuffer
	var body string
	_ = serveOnce(t, slog.New(slog.NewJSONHandler(&logs, nil)), func() {
		addr := boundAddr(t, &logs)
		resp, err := http.Get("http://" + addr + "/metrics")
		if err != nil {
			t.Errorf("scrape: %v", err)
		} else {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			body = string(b)
		}
	})
	if !strings.Contains(body, "fscache_store_writable 1\n") {
		t.Errorf("the first scrape does not show fscache_store_writable 1:\n%s", body)
	}
	for _, l := range strings.Split(body, "\n") {
		if strings.HasPrefix(l, "fscache_store_free_bytes ") && (strings.HasSuffix(l, " 0")) {
			t.Errorf("fscache_store_free_bytes is 0 on a healthy start: %q", l)
		}
	}
	if !strings.Contains(body, "fscache_store_free_bytes ") {
		t.Errorf("fscache_store_free_bytes is absent from the first scrape")
	}
}

// With a data directory that cannot be written, the line is logged before any
// scrape could trigger a lazy measurement (REQ-OBS-002-AC10).
func TestServeTakesTheFirstSampleBeforeReady(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	openEnv(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "blobs", "+tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "blobs"), 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(filepath.Join(dir, "blobs"), 0o700) }()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	var buf syncBuffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	var atReady string
	_ = serveOnce(t, log, func() { atReady = buf.String() })
	if !strings.Contains(atReady, "store_writable") {
		t.Errorf("no 'store_writable' line was logged before the server announced it was ready:\n%s", atReady)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// REQ-OBS-002-AC10: a volume that stops accepting writes after a healthy start.
func TestServeHealthyStartThenTheVolumeGoesBadKeepsServingGets(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a read-only directory does not stop root")
	}
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	var logs syncBuffer
	var addr string // set in the ready hook, before do is used
	var putOK, putBad, getCode int
	var body string
	do := func(method, path, data string) (int, string) {
		req, _ := http.NewRequest(method, "http://"+addr+path, strings.NewReader(data))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, ""
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(b)
	}
	_ = serveOnce(t, slog.New(slog.NewJSONHandler(&logs, nil)), func() {
		addr = boundAddr(t, &logs)
		if c, _ := do(http.MethodGet, "/healthz", ""); c != 200 {
			t.Errorf("healthz status = %d, want 200", c)
		}
		putOK, _ = do(http.MethodPut, "/kgood", "good data")
		_ = os.Chmod(filepath.Join(dir, "blobs"), 0o500) // the volume stops accepting writes
		defer func() { _ = os.Chmod(filepath.Join(dir, "blobs"), 0o700) }()
		putBad, _ = do(http.MethodPut, "/kbad", "bad data")
		for i := 0; i < 100; i++ { // the failed PUT marked the sample stale
			_, body = do(http.MethodGet, "/metrics", "")
			if strings.Contains(body, "fscache_store_writable 0\n") {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		getCode, _ = do(http.MethodGet, "/kgood", "")
	})
	if putOK != http.StatusCreated && putOK != http.StatusOK && putOK != http.StatusNoContent {
		t.Fatalf("the healthy PUT answered %d", putOK)
	}
	if putBad < 400 {
		t.Errorf("the PUT on the bad volume answered %d; want an error", putBad)
	}
	if !strings.Contains(body, "fscache_store_writable 0\n") {
		t.Errorf("the gauge does not read 0 after the volume went bad:\n%s", body)
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		t.Fatal(err)
	}
	fsFree := float64(st.Bavail) * float64(st.Bsize)
	var gauge float64
	free := metricLine(body, "fscache_store_free_bytes ")
	if _, err := fmt.Sscanf(free, "fscache_store_free_bytes %g", &gauge); err != nil || gauge <= 0 {
		t.Errorf("fscache_store_free_bytes is absent or not positive: %q\n%s", free, body)
	} else if d := gauge - fsFree; d > 256<<20 || d < -(256<<20) {
		// The disk keeps changing under the test: generous, yet far below any wrong constant.
		t.Errorf("fscache_store_free_bytes %.0f is not close to the filesystem's %.0f", gauge, fsFree)
	}
	readOnly := `fscache_put_errors_total{reason="read_only"} `
	if got := metricLine(body, readOnly); got != readOnly+"1" {
		t.Errorf("the failed PUT must count exactly once under read_only; got %q\n%s", got, body)
	}
	for _, other := range []string{"no_space", "too_large", "client_aborted", "other"} {
		series := `fscache_put_errors_total{reason="` + other + `"} `
		if got := metricLine(body, series); got != series+"0" {
			t.Errorf("reason %s moved: %q", other, got)
		}
	}
	if getCode != http.StatusOK {
		t.Errorf("GET of a stored blob answered %d on the bad volume; want 200", getCode)
	}
}

// REQ-OBS-002-AC10: a start on a read-only data directory fails naming the failed
// write and serves nothing.
func TestServeStartOnAReadOnlyDirectoryFailsFastAndServesNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a read-only directory does not stop root")
	}
	openEnv(t)
	dir := t.TempDir()
	blobs, err := blobstore.New(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	if err := blobs.Close(); err != nil {
		t.Fatal(err)
	}
	meta, err := metadata.Open(filepath.Join(dir, "meta.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := meta.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	var serveCalls atomic.Int32
	origPlain, origTLS := httpServe, httpServeTLS
	t.Cleanup(func() { httpServe, httpServeTLS = origPlain, origTLS })
	httpServe = func(*http.Server, net.Listener) error { serveCalls.Add(1); return errTestServe }
	httpServeTLS = func(*http.Server, net.Listener) error { serveCalls.Add(1); return errTestServe }
	ready := false
	err = serve(context.Background(), quietLogger(), func() { ready = true })
	if err == nil || !strings.Contains(err.Error(), "write shutdown marker") {
		t.Fatalf("serve error = %v; want the fatal naming the failed write (write shutdown marker)", err)
	}
	if ready {
		t.Error("the ready hook ran: the server started on a directory it could not write")
	}
	if n := serveCalls.Load(); n != 0 {
		t.Errorf("the server was started %d times on a directory it could not write", n)
	}
}

func metricLine(body, prefix string) string {
	for _, l := range strings.Split(body, "\n") {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	return ""
}
