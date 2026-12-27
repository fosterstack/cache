package blobstore

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func lowerCaseLstat(r *os.Root, name string) (fs.FileInfo, error) {
	return r.Lstat(strings.ToLower(name))
}

func TestNewRefusesAFilesystemThatDoesNotDistinguishCase(t *testing.T) {
	setSeam(t, &probeLstat, lowerCaseLstat)
	s, err := New(t.TempDir())
	if err == nil {
		_ = s.Close()
		t.Fatal("New: want error, got nil")
	}
	if s != nil {
		t.Errorf("New returned a store together with the error %v", err)
	}
	if !strings.Contains(err.Error(), "does not distinguish upper and lower case") {
		t.Errorf("New error = %v, want it to say the filesystem does not distinguish upper and lower case", err)
	}
}

func TestNewAcceptsAFilesystemThatDistinguishesCase(t *testing.T) {
	dir := t.TempDir()
	for range 2 {
		s, err := New(dir)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}
}

func TestNewAcceptsAnUnrelatedUpperCaseEntry(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "+TMP"), 0o750); err != nil {
		t.Fatal(err)
	}
	s, err := New(dir)
	if err != nil {
		t.Fatalf("New beside a separate +TMP entry: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestNewReturnsALookupFailure(t *testing.T) {
	failure := errors.New("lookup failed")
	setSeam(t, &probeLstat, func(*os.Root, string) (fs.FileInfo, error) { return nil, failure })
	s, err := New(t.TempDir())
	if err == nil {
		_ = s.Close()
	}
	if !errors.Is(err, failure) {
		t.Fatalf("New: err = %v, want %v", err, failure)
	}
}

func TestNewFailsWhenTheTempDirCannotBeCreated(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, storeTempDir), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := New(dir)
	if err == nil {
		_ = s.Close()
		t.Fatal("New with a file at the temporary directory: want error, got nil")
	}
}

func walkKeys(t *testing.T, s *Store) map[string]int64 {
	t.Helper()
	seen := map[string]int64{}
	if _, err := s.Walk(func(key string, size int64) error {
		seen[key] = size
		return nil
	}); err != nil {
		t.Fatalf("Walk: %v", err)
	}
	return seen
}

// REQ-PROTO-003-AC4: the key's path "Ab/Abc" opens the file stored at
// "aB/Abc" through a symlink. Walk visits it once, under its key.
func TestWalkVisitsAFileItsKeysPathOpens(t *testing.T) {
	s := newTestStore(t)
	if err := os.MkdirAll(filepath.Join(s.root.Name(), "aB"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.root.Name(), "aB", "Abc"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("aB", filepath.Join(s.root.Name(), "Ab")); err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, s, "Abc"); got != "payload" {
		t.Fatalf("Get Abc = %q; the setup must make the key's path open the file", got)
	}
	if got := walkKeys(t, s); !maps.Equal(got, map[string]int64{"Abc": 7}) {
		t.Fatalf("Walk keys = %v, want map[Abc:7]", got)
	}
}

func TestWalkVisitsABlobInALinkedShardDirectory(t *testing.T) {
	s := newTestStore(t)
	target := filepath.Join(s.root.Name(), "disk+1")
	if err := os.Mkdir(target, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "abc"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("disk+1", filepath.Join(s.root.Name(), "ab")); err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, s, "abc"); got != "payload" {
		t.Errorf("Get abc = %q, want payload", got)
	}
	if got := walkKeys(t, s); !maps.Equal(got, map[string]int64{"abc": 7}) {
		t.Fatalf("Walk keys = %v, want map[abc:7]", got)
	}
}

// REQ-PROTO-003-AC4: a file that names a key but is not the file the key's
// path opens is not visited, even when the key's path holds a blob.
func TestWalkSkipsACopyAwayFromItsKeysPath(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.Put("abc", strings.NewReader("payload")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(s.root.Name(), "zz"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.root.Name(), "zz", "abc"), []byte("other bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := walkKeys(t, s)
	if !maps.Equal(got, map[string]int64{"abc": 7}) {
		t.Fatalf("Walk keys = %v, want map[abc:7]", got)
	}
}
