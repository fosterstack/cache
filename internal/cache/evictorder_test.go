package cache

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

type heldPass struct {
	metaStore
	once          sync.Once
	passStarted   chan struct{}
	resume        chan struct{}
	newerRecorded chan struct{}
}

func (h *heldPass) Record(key string, size int64) error {
	err := h.metaStore.Record(key, size)
	if key == "newer" {
		close(h.newerRecorded)
	}
	return err
}

func (h *heldPass) TotalSize() (int64, error) {
	h.once.Do(func() {
		close(h.passStarted)
		<-h.resume
	})
	return h.metaStore.TotalSize()
}

func TestOlderPutNeverEvictsAnEntryRecordedAfterIt(t *testing.T) {
	c := newTestCache(t, WithMaxBytes(15))
	held := &heldPass{
		metaStore:     c.meta,
		passStarted:   make(chan struct{}),
		resume:        make(chan struct{}),
		newerRecorded: make(chan struct{}),
	}
	c.meta = held
	put := func(key string) <-chan error {
		done := make(chan error, 1)
		go func() {
			_, err := c.Put(context.Background(), key, strings.NewReader("0123456789"))
			done <- err
		}()
		return done
	}

	older := put("older")
	select {
	case <-held.passStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("the older Put started no eviction pass")
	}
	newer := put("newer")
	select {
	case <-held.newerRecorded:
		waitUntilUnlocked(t, c, "newer")
	case <-time.After(time.Second):
	}
	close(held.resume)

	for _, done := range []<-chan error{older, newer} {
		if err := <-done; err != nil {
			t.Fatalf("Put: %v", err)
		}
	}
	if _, err := c.Stat("newer"); err != nil {
		t.Errorf("the entry recorded last was evicted: %v", err)
	}
	if total, err := c.TotalSize(); err != nil || total > 15 {
		t.Errorf("TotalSize = %d (err %v), want <= 15", total, err)
	}
}

func waitUntilUnlocked(t *testing.T, c *Cache, key string) {
	t.Helper()
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if release, ok := c.tryLockKey(key); ok {
			release()
			return
		}
	}
}
