package server

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/fosterstack/cache/internal/metrics"
)

// Rule: a scrape of /metrics refreshes store_bytes and store_entries; a PUT never does. When scrapes
// overlap, the gauges end at the store's totals.
func TestGaugesEndAtTheStoreTotalsWhenScrapesOverlap(t *testing.T) {
	setGaugesMaxAge(t, 0)
	c := newTestCache(t)
	cs := &countingStore{Store: c, entered: make(chan struct{}), release: make(chan struct{})}
	reg := prometheus.NewRegistry()
	m := metrics.New(reg)
	cfg := Config{AnonymousLevel: LevelReadWrite, Cache: cs, Metrics: m, Registry: reg, MaxBodyBytes: 1 << 20}
	srv := httptest.NewServer(New(cfg))
	t.Cleanup(srv.Close)
	release := sync.OnceFunc(func() { close(cs.release) })
	t.Cleanup(release)

	put(t, srv.URL, "first", "aaaa")
	cs.hold.Store(true)
	first, second := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(first)
		scrape(t, srv.URL)
	}()
	select {
	case <-cs.entered: // the first refresh has read one entry of 4 bytes and is held
	case <-first:
		t.Fatal("the first scrape ended without its store read being held")
	}
	put(t, srv.URL, "second", "bbbbbbbb")
	go func() {
		defer close(second)
		scrape(t, srv.URL)
	}()
	select { // a second refresh that does not wait ends here, and the held one then overwrites it
	case <-second:
	case <-time.After(300 * time.Millisecond):
	}
	release()
	<-first
	<-second

	total, err := c.TotalSize()
	if err != nil {
		t.Fatal(err)
	}
	count, err := c.EntryCount()
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 || total != 12 {
		t.Fatalf("store holds %d entries, %d bytes; want 2, 12", count, total)
	}
	if got := gaugeValue(t, m.StoreEntries); got != float64(count) {
		t.Errorf("store_entries gauge = %v, want %d", got, count)
	}
	if got := gaugeValue(t, m.StoreBytesTotal); got != float64(total) {
		t.Errorf("store_bytes gauge = %v, want %d", got, total)
	}
	text := scrape(t, srv.URL)
	if !strings.Contains(text, "fscache_store_entries 2\n") || !strings.Contains(text, "fscache_store_bytes 12\n") {
		t.Errorf("final scrape does not show 2 entries, 12 bytes:\n%s", text)
	}
}

// countingStore counts the reads a PUT must not make; set hold to stop the next one after it has read.
type countingStore struct {
	Store
	totals, counts   atomic.Int64
	hold             atomic.Bool
	entered, release chan struct{}
}

func (s *countingStore) TotalSize() (int64, error) {
	s.totals.Add(1)
	return s.Store.TotalSize()
}

func (s *countingStore) EntryCount() (int, error) {
	s.counts.Add(1)
	n, err := s.Store.EntryCount()
	if s.hold.CompareAndSwap(true, false) {
		close(s.entered)
		<-s.release
	}
	return n, err
}

// Rule: a PUT does not read TotalSize or EntryCount; a scrape shows the stored totals.
func TestPutDoesNotRefreshGaugesScrapeDoes(t *testing.T) {
	setGaugesMaxAge(t, 0)
	srv, cs := newCountingServer(t)
	cs.totals.Store(0) // New seeded the gauges once
	cs.counts.Store(0)

	var want int
	for i := 0; i < 20; i++ {
		body := strings.Repeat("x", i+1)
		want += len(body)
		put(t, srv.URL, fmt.Sprintf("k%d", i), body)
	}
	if n, m := cs.totals.Load(), cs.counts.Load(); n != 0 || m != 0 {
		t.Fatalf("20 PUTs made %d TotalSize and %d EntryCount calls, want 0 and 0", n, m)
	}
	text := scrape(t, srv.URL)
	if wantLine := fmt.Sprintf("fscache_store_bytes %d\n", want); !strings.Contains(text, wantLine) {
		t.Errorf("scrape lacks %q:\n%s", wantLine, text)
	}
	if !strings.Contains(text, "fscache_store_entries 20\n") {
		t.Errorf("scrape lacks fscache_store_entries 20:\n%s", text)
	}
}

func newCountingServer(t *testing.T) (*httptest.Server, *countingStore) {
	t.Helper()
	cs := &countingStore{Store: newTestCache(t)}
	cfg := Config{AnonymousLevel: LevelReadWrite, Cache: cs, MaxBodyBytes: 1 << 20}
	srv := httptest.NewServer(newTestServer(t, cfg))
	t.Cleanup(srv.Close)
	return srv, cs
}

// Rule: concurrent scrapes share one gauge refresh.
func TestConcurrentScrapesShareOneGaugeRefresh(t *testing.T) {
	c := newTestCache(t)
	for i := 0; i < 3; i++ {
		if _, err := c.Put(t.Context(), fmt.Sprintf("k%d", i), strings.NewReader("xx")); err != nil {
			t.Fatal(err)
		}
	}
	cs := &countingStore{Store: c}
	reg := prometheus.NewRegistry()
	cfg := Config{Cache: cs, Metrics: metrics.New(reg), Registry: reg}
	srv := httptest.NewServer(metricsEndpoint(cfg, &storeTotals{cfg: cfg})) // totals never read, so stale
	t.Cleanup(srv.Close)

	const n = 32
	start := make(chan struct{})
	texts := make([]string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			texts[i] = scrape(t, srv.URL)
		}(i)
	}
	close(start)
	wg.Wait()
	if a, b := cs.totals.Load(), cs.counts.Load(); a > 1 || b > 1 {
		t.Errorf("%d concurrent scrapes made %d TotalSize and %d EntryCount calls, want at most 1 each", n, a, b)
	}
	for i, text := range texts {
		if !strings.Contains(text, "fscache_store_entries 3\n") {
			t.Fatalf("scrape %d lacks fscache_store_entries 3:\n%s", i, text)
		}
	}
}

// Rule: a scrape within gaugesMaxAge of the last refresh reuses its gauges.
func TestScrapeReusesGaugesWithinMaxAge(t *testing.T) {
	setGaugesMaxAge(t, 0)
	srv, cs := newCountingServer(t)
	put(t, srv.URL, "a", "x")
	if text := scrape(t, srv.URL); !strings.Contains(text, "fscache_store_entries 1\n") {
		t.Fatalf("first scrape lacks fscache_store_entries 1:\n%s", text)
	}

	gaugesMaxAge = time.Hour
	cs.totals.Store(0)
	cs.counts.Store(0)
	put(t, srv.URL, "b", "y")
	text := scrape(t, srv.URL)
	if !strings.Contains(text, "fscache_store_entries 1\n") {
		t.Errorf("scrape within gaugesMaxAge lacks the earlier fscache_store_entries 1:\n%s", text)
	}
	if a, b := cs.totals.Load(), cs.counts.Load(); a != 0 || b != 0 {
		t.Errorf("scrape within gaugesMaxAge made %d TotalSize and %d EntryCount calls, want 0 and 0", a, b)
	}

	gaugesMaxAge = 0
	if text := scrape(t, srv.URL); !strings.Contains(text, "fscache_store_entries 2\n") {
		t.Errorf("scrape with gaugesMaxAge 0 lacks fscache_store_entries 2:\n%s", text)
	}
}

func setGaugesMaxAge(t *testing.T, age time.Duration) {
	t.Helper()
	prev := gaugesMaxAge
	gaugesMaxAge = age
	t.Cleanup(func() { gaugesMaxAge = prev })
}

func TestStatuszAndMetricsShareOneStoreReading(t *testing.T) {
	setGaugesMaxAge(t, time.Hour)
	srv, cs := newCountingServer(t)
	check := func(when string, reads int64, entries int, bytes int64) {
		t.Helper()
		st := decodeStatus(t, srv.URL, nil)
		if st.StoreEntries != entries || st.StoreBytes != bytes {
			t.Errorf("%s: /statusz = %d entries, %d bytes; want %d, %d", when, st.StoreEntries, st.StoreBytes, entries, bytes)
		}
		text := scrape(t, srv.URL)
		gotEntries, gotBytes := mval(text, "fscache_store_entries"), mval(text, "fscache_store_bytes")
		if gotEntries != fmt.Sprint(entries) || gotBytes != fmt.Sprint(bytes) {
			t.Errorf("%s: /metrics lacks %d entries, %d bytes:\n%s", when, entries, bytes, text)
		}
		if a, b := cs.totals.Load(), cs.counts.Load(); a != reads || b != reads {
			t.Errorf("%s: %d TotalSize and %d EntryCount calls, want %d each", when, a, b, reads)
		}
	}
	check("first requests after New", 1, 0, 0)
	put(t, srv.URL, "a", "xx")
	check("after a PUT, within the age", 1, 0, 0)

	gaugesMaxAge = 0
	decodeStatus(t, srv.URL, nil)
	gaugesMaxAge = time.Hour
	check("after /statusz refreshed", 2, 1, 2)

	put(t, srv.URL, "b", "yyy")
	gaugesMaxAge = 0
	scrape(t, srv.URL)
	gaugesMaxAge = time.Hour
	check("after a scrape refreshed", 3, 2, 5)
}

func scrape(t *testing.T, base string) string {
	t.Helper()
	resp, err := http.Get(base + "/metrics")
	if err != nil {
		t.Errorf("GET /metrics: %v", err)
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Errorf("read /metrics: %v", err)
	}
	return string(b)
}

func put(t *testing.T, base, key, body string) {
	t.Helper()
	u, _ := url.JoinPath(base, key)
	resp := doReq(t, mustReq(t, http.MethodPut, u, body))
	if resp.StatusCode != http.StatusCreated {
		t.Errorf("PUT %s status = %d, want 201", key, resp.StatusCode)
	}
}
