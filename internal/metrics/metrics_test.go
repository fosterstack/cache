package metrics

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func gathered(t *testing.T, reg *prometheus.Registry) map[string]int {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	out := map[string]int{}
	for _, f := range families {
		out[f.GetName()] = len(f.GetMetric())
	}
	return out
}

func TestNewExposesTheNamedMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := New(reg)

	m.RequestsTotal.WithLabelValues("GET", "200").Inc()
	m.CacheHitsTotal.Inc()
	m.CacheMissTotal.Inc()
	m.BytesWritten.Add(3)
	m.BytesRead.Add(5)
	m.RequestDuration.WithLabelValues("GET").Observe(0.01)
	m.EvictedTotal.Inc()
	m.StoreBytesTotal.Set(10)
	m.StoreEntries.Set(2)
	m.StoreWritable.Set(1)
	m.StoreFreeBytes.Set(100)

	got := gathered(t, reg)
	for _, name := range []string{
		"fscache_http_requests_total", "fscache_cache_hits_total", "fscache_cache_misses_total",
		"fscache_bytes_written_total", "fscache_bytes_read_total", "fscache_http_request_duration_seconds",
		"fscache_evicted_entries_total", "fscache_store_bytes", "fscache_store_entries",
		"fscache_store_writable", "fscache_store_free_bytes", "fscache_put_errors_total",
	} {
		if got[name] == 0 {
			t.Errorf("metric %s is not exposed", name)
		}
	}
	if n := got["fscache_put_errors_total"]; n != len(PutErrorReasons) {
		t.Errorf("put_errors_total has %d series, want one per reason (%d), all at 0", n, len(PutErrorReasons))
	}
}

func TestNewTwiceOnOneRegistryPanics(t *testing.T) {
	reg := prometheus.NewRegistry()
	New(reg)
	defer func() {
		if recover() == nil {
			t.Fatal("a second New on the same registry did not panic: the metric names must collide")
		}
	}()
	New(reg)
}
