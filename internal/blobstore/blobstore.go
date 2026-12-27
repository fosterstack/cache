// Package blobstore implements a filesystem-backed, path-keyed content store.
// It is deliberately dumb: callers supply the key (Gradle and the Apache Maven
// Build Cache Extension both compute it client-side), and the store never
// hashes, parses, or interprets the bytes it holds.
//
// Keys may contain '/': Gradle keys are one opaque segment, Maven's remote
// layout is a short path. Every segment is validated, and all filesystem
// access goes through an os.Root scoped to the store's directory, so a key can
// be neither sanitized past nor symlinked past the store root: traversal is
// rejected by the OS, not just by string checks.
package blobstore

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"sync"
	"syscall"
)

// ErrNotFound is returned when a key has no stored blob.
var ErrNotFound = errors.New("blobstore: not found")

// ErrInvalidKey is returned when a key fails validation (empty segment,
// disallowed characters, path traversal attempt, etc).
var ErrInvalidKey = errors.New("blobstore: invalid key")

// segmentOK reports whether seg is one safe path segment: 1 to 255 letters,
// digits, '.', '_' or '-'. That covers Gradle's hex cache keys and Maven's
// group/artifact/version-shaped segments and rejects anything that could
// escape the store root.
func segmentOK(seg string) bool {
	if len(seg) == 0 || len(seg) > 255 {
		return false
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

const maxSegments = 16

// dotLeafShard is the shard directory for a leaf that starts with "..".
const dotLeafShard = "__"

// tempDirName is the directory, at the top of the store, that holds the
// temporary files of writes in flight. '+' is outside segmentOK's set, so no
// key's path can contain this name (REQ-PROTO-003-AC4).
const tempDirName = "+tmp"

// dirPerm/filePerm are deliberately tight: the store holds build-artifact bytes
// that need no group/other access.
const (
	dirPerm  fs.FileMode = 0o750
	filePerm fs.FileMode = 0o600
)

// Test seams: each is the plain call it names, replaced by tests to reach error
// paths a real filesystem cannot produce (fsync, close and fstat have no
// portable fault injection).
var (
	fileSync   = (*os.File).Sync
	fileClose  = (*os.File).Close
	fileStat   = (*os.File).Stat
	probeLstat = (*os.Root).Lstat
	// rootOpen does not block: a FIFO put at the path after the check opens at
	// once and is refused.
	rootOpen = func(r *os.Root, name string) (*os.File, error) {
		return r.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	}
	// On some platforms (e.g. darwin's getattrlistbulk-backed ReadDir) directory
	// entries carry their stat info eagerly, so DirEntry.Info cannot fail even
	// for a file deleted mid-walk.
	dirEntryInfo = fs.DirEntry.Info
)

// Store is a blob store rooted at a directory on disk.
type Store struct {
	root *os.Root
	// dirMu orders a Put's directory creation and rename (read side) against
	// Delete's removal of the directories it emptied (write side), so a Put
	// never renames into a directory removed after it was made.
	dirMu sync.RWMutex
}

// New creates (if necessary) and returns a Store rooted at dir.
func New(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return nil, fmt.Errorf("blobstore: create root: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("blobstore: open root: %w", err)
	}
	if err := prepare(root); err != nil {
		_ = root.Close()
		return nil, err
	}
	return &Store{root: root}, nil
}

func prepare(root *os.Root) error {
	if err := root.MkdirAll(tempDirName, dirPerm); err != nil {
		return fmt.Errorf("blobstore: create temp dir: %w", err)
	}
	lower, lowerErr := root.Lstat(tempDirName)
	upper, upperErr := probeLstat(root, strings.ToUpper(tempDirName))
	if absent(upperErr) {
		return nil
	}
	if err := errors.Join(lowerErr, upperErr); err != nil {
		return fmt.Errorf("blobstore: check letter case: %w", err)
	}
	if os.SameFile(lower, upper) {
		return errors.New("blobstore: the data directory's filesystem does not distinguish upper and lower case; " +
			"use one that does")
	}
	return nil
}

// Close releases the store's root directory handle.
func (s *Store) Close() error { return s.root.Close() }

// ValidateKey reports whether key is safe to use as a store path.
func ValidateKey(key string) error {
	segments := strings.Split(key, "/")
	if len(segments) > maxSegments {
		return ErrInvalidKey
	}
	for _, seg := range segments {
		if seg == "." || seg == ".." || !segmentOK(seg) {
			return ErrInvalidKey
		}
	}
	return nil
}

// relPath returns the store-relative path for key, sharding on the first
// two characters of the leaf segment so no single directory accumulates
// millions of entries. A leaf whose first two characters are ".." uses the
// fixed shard dotLeafShard instead (REQ-PROTO-003-AC3); every other key
// keeps the shard it always had.
func relPath(key string) (string, error) {
	if err := ValidateKey(key); err != nil {
		return "", err
	}
	leaf := path.Base(key)
	shard := leaf[:min(2, len(leaf))]
	if shard == ".." {
		shard = dotLeafShard
	}
	return path.Join(path.Dir(key), shard, leaf), nil
}

// Put stores the bytes read from r under key, atomically: write to a randomly
// named temp file in the store's temporary directory (inside the same root, so
// on the same filesystem), fsync, then rename over the destination. Every path
// goes through s.root, so nothing can land outside the store even if a key
// resolves to a symlink.
func (s *Store) Put(key string, r io.Reader) (int64, error) {
	dest, err := relPath(key)
	if err != nil {
		return 0, err
	}
	dir := path.Dir(dest)

	if err := s.root.MkdirAll(tempDirName, dirPerm); err != nil {
		return 0, fmt.Errorf("blobstore: create temp dir: %w", err)
	}

	tmpRel := path.Join(tempDirName, ".tmp-"+rand.Text())

	tmp, err := s.root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, filePerm)
	if err != nil {
		return 0, fmt.Errorf("blobstore: create temp file: %w", err)
	}
	defer func() {
		// Best-effort cleanup: if Close/Rename below already succeeded,
		// these are no-ops (the file is gone or already closed); if an
		// earlier step failed, that error is what the caller sees.
		_ = tmp.Close()
		_ = s.root.Remove(tmpRel)
	}()

	n, err := io.Copy(tmp, r)
	if err != nil {
		return 0, fmt.Errorf("blobstore: write: %w", err)
	}
	if err := fileSync(tmp); err != nil {
		return 0, fmt.Errorf("blobstore: fsync: %w", err)
	}
	if err := fileClose(tmp); err != nil {
		return 0, fmt.Errorf("blobstore: close temp file: %w", err)
	}
	s.dirMu.RLock()
	defer s.dirMu.RUnlock()
	if err := s.root.MkdirAll(dir, dirPerm); err != nil {
		return 0, fmt.Errorf("blobstore: create dir: %w", err)
	}
	if err := s.root.Rename(tmpRel, dest); err != nil {
		return 0, fmt.Errorf("blobstore: rename: %w", err)
	}
	return n, nil
}

// absent reports whether err says that nothing is stored at the path: the
// path does not exist, or a component of it is a file where a directory
// would have to be (a stored key's blob can sit where another key's
// directory would go).
func absent(err error) bool {
	return os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR)
}

// regularFile returns the description of the entry at rel when it is a
// regular file. A directory, a symbolic link or any other kind of file at
// a key's path is not a blob (REQ-PROTO-003-AC5): the answer is
// ErrNotFound, and nothing is opened, so a FIFO cannot block the caller.
// op names the caller's operation in a failure that is not "absent".
func (s *Store) regularFile(rel, op string) (fs.FileInfo, error) {
	info, err := s.root.Lstat(rel)
	if err != nil {
		if absent(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("blobstore: %s: %w", op, err)
	}
	if !info.Mode().IsRegular() {
		return nil, ErrNotFound
	}
	return info, nil
}

// Get opens the blob stored under key. Callers must Close the returned
// reader. Returns ErrNotFound if the key is unknown, or if the path of the
// key is not a regular file.
func (s *Store) Get(key string) (io.ReadCloser, int64, error) {
	rel, err := relPath(key)
	if err != nil {
		return nil, 0, err
	}
	if _, err := s.regularFile(rel, "open"); err != nil {
		return nil, 0, err
	}
	f, err := rootOpen(s.root, rel)
	if err != nil {
		if absent(err) {
			return nil, 0, ErrNotFound
		}
		return nil, 0, fmt.Errorf("blobstore: open: %w", err)
	}
	info, err := fileStat(f)
	if err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("blobstore: stat: %w", err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, ErrNotFound
	}
	return f, info.Size(), nil
}

// Stat reports the size of the blob stored under key without reading it.
// Returns ErrNotFound if the key is unknown, or if the path of the key is
// not a regular file.
func (s *Store) Stat(key string) (int64, error) {
	rel, err := relPath(key)
	if err != nil {
		return 0, err
	}
	info, err := s.regularFile(rel, "stat")
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

// Delete removes the blob stored under key. Deleting a missing key is not
// an error (idempotent, matches eviction-loop usage).
func (s *Store) Delete(key string) error {
	rel, err := relPath(key)
	if err != nil {
		return err
	}
	if err := s.root.Remove(rel); err != nil && !absent(err) {
		return fmt.Errorf("blobstore: remove: %w", err)
	}
	s.removeEmptyDirs(path.Dir(rel))
	return nil
}

// removeEmptyDirs removes dir and then each parent that is left empty, up to
// but not including the store root, and stops at the first one that is not an
// empty directory. Keys from a Maven build cache carry a new directory per
// build, so without this an evicted key leaves its directories behind, outside
// the size cap. Only a directory is removed: another key's blob can sit where
// this key's directory would go.
func (s *Store) removeEmptyDirs(dir string) {
	s.dirMu.Lock()
	defer s.dirMu.Unlock()
	for ; dir != "."; dir = path.Dir(dir) {
		info, err := s.root.Lstat(dir)
		if err != nil || !info.IsDir() || s.root.Remove(dir) != nil {
			return
		}
	}
}

// Walk calls fn for every stored blob with its key and on-disk size, and
// returns (without visiting) the temporary files left by interrupted writes,
// for startup reconciliation. A file that is not a blob is left alone, files
// that earlier versions left next to blobs among them.
func (s *Store) Walk(fn func(key string, size int64) error) (staleTemp []string, err error) {
	err = fs.WalkDir(s.root.FS(), ".", func(rel string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return fmt.Errorf("blobstore: walk %q: %w", rel, err)
		case entry.IsDir():
			return skipUnlessItCanHoldFiles(rel)
		case isStaleTemp(rel, entry):
			staleTemp = append(staleTemp, rel)
			return nil
		}
		key, size, ok, err := s.blobAt(rel, entry)
		if err != nil || !ok {
			return err
		}
		return fn(key, size)
	})
	return staleTemp, err
}

func skipUnlessItCanHoldFiles(dir string) error {
	switch {
	case dir == "." || dir == tempDirName:
		return nil
	case path.Dir(dir) == tempDirName || !segmentOK(path.Base(dir)):
		return fs.SkipDir
	}
	return nil
}

func isStaleTemp(rel string, entry fs.DirEntry) bool {
	if path.Dir(rel) == tempDirName {
		return true
	}
	return path.Dir(rel) == "." && entry.Type().IsRegular() && strings.HasPrefix(rel, ".tmp-")
}

func (s *Store) blobAt(rel string, entry fs.DirEntry) (key string, size int64, ok bool, err error) {
	if path.Dir(rel) == "." || !entry.Type().IsRegular() {
		return "", 0, false, nil
	}
	info, err := dirEntryInfo(entry)
	if err != nil {
		return "", 0, false, fmt.Errorf("blobstore: walk stat %q: %w", rel, err)
	}
	key = path.Join(path.Dir(path.Dir(rel)), path.Base(rel))
	want, err := relPath(key)
	if err != nil {
		return "", 0, false, nil
	}
	ok = info.Mode().IsRegular() && (want == rel || s.opensFile(want, info))
	return key, info.Size(), ok, nil
}

// opensFile reports whether rel is the regular file described by info: the
// file Get would serve for rel (a link at rel is not followed).
func (s *Store) opensFile(rel string, info fs.FileInfo) bool {
	target, err := s.regularFile(rel, "stat")
	return err == nil && os.SameFile(target, info)
}

// RemoveStaleTemp deletes a stale temporary file found by Walk.
func (s *Store) RemoveStaleTemp(rel string) error { return s.root.Remove(rel) }
