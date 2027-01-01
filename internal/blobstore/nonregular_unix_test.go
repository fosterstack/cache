//go:build unix

package blobstore

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO at a key's path would block an open; Get and Stat must answer not
// found without opening it, and the walk must not report it.
func TestFifoAtAKeysPathIsNotFoundAndDoesNotBlock(t *testing.T) {
	s := newTestStore(t)
	dir := s.root.Name()
	put(t, s, "realkey", "real")
	if err := os.MkdirAll(filepath.Join(dir, "pi"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "pi", "pipekey"), 0o600); err != nil {
		t.Skipf("no fifos here: %v", err)
	}
	type answers struct {
		getErr, statErr, walkErr error
		walked                   map[string]int64
	}
	done := make(chan answers, 1)
	go func() {
		got := answers{walked: map[string]int64{}}
		rc, _, err := s.Get("pipekey")
		if rc != nil {
			_ = rc.Close()
		}
		got.getErr = err
		_, got.statErr = s.Stat("pipekey")
		_, got.walkErr = s.Walk(func(key string, size int64) error {
			got.walked[key] = size
			return nil
		})
		done <- got
	}()
	select {
	case got := <-done:
		if !errors.Is(got.getErr, ErrNotFound) || !errors.Is(got.statErr, ErrNotFound) {
			t.Errorf("Get err = %v, Stat err = %v, want ErrNotFound", got.getErr, got.statErr)
		}
		if got.walkErr != nil {
			t.Errorf("Walk: %v", got.walkErr)
		}
		if has(got.walked, "pipekey") || !has(got.walked, "realkey") {
			t.Errorf("Walk keys = %v, want realkey and not pipekey", got.walked)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Get/Stat/Walk blocked on a FIFO at a key's path")
	}
}

// Between the check and the open, something may replace the regular file
// with a FIFO: the open must not block on it, and it is not served.
func TestGetDoesNotBlockWhenAFifoReplacesTheBlobBeforeTheOpen(t *testing.T) {
	s := newTestStore(t)
	put(t, s, "abc", "payload")
	production := rootOpen
	var fifoErr error
	setSeam(t, &rootOpen, func(r *os.Root, name string) (*os.File, error) {
		_ = r.Remove(name)
		fifoErr = syscall.Mkfifo(filepath.Join(s.root.Name(), name), 0o600)
		return production(r, name)
	})
	done := make(chan error, 1)
	go func() {
		rc, _, err := s.Get("abc")
		if rc != nil {
			_ = rc.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if fifoErr != nil {
			t.Skipf("no fifos here: %v", fifoErr)
		}
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("Get: err = %v, want ErrNotFound", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Get blocked on a FIFO that replaced the blob")
	}
}
