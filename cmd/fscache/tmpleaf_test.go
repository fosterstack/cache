package main

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/fosterstack/cache/internal/blobstore"
)

// REQ-PROTO-003-AC4: ".tmp-" keys survive the startup reconciliation; only the
// strays in the store's temporary directory are removed.
func TestServeUncleanStartKeepsTmpLeafKeys(t *testing.T) {
	openEnv(t)
	dir := t.TempDir()
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	blobDir := filepath.Join(dir, "blobs")
	keys := []string{".tmp-x", "a/b/.tmp-y", ".tmp-0123456789abcdef0123456789abcdef"}
	stray := seedCrashedStore(t, dir, keys)

	if err := serveOnce(t, quietLogger(), nil); err != nil {
		t.Fatalf("serve with reconcile returned %v", err)
	}

	if _, err := os.Stat(stray); !os.IsNotExist(err) {
		t.Errorf("stray temporary file still present (stat err = %v)", err)
	}
	after, err := blobstore.New(blobDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = after.Close() }()
	for _, k := range keys {
		rc, _, err := after.Get(k)
		if err != nil {
			t.Errorf("Get %s after the unclean start: %v", k, err)
			continue
		}
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		if string(b) != "bytes of "+k {
			t.Errorf("Get %s = %q", k, b)
		}
	}
}
