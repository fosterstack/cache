package metrics

import (
	"testing"

	"github.com/fosterstack/cache/internal/storesample"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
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
	m.Disk.Sample = func() storesample.Sample { return storesample.Sample{Writable: true, FreeBytes: 100} }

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

func diskGauges(t *testing.T, reg *prometheus.Registry) (writable, free float64) {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	help := map[string]string{
		"fscache_store_writable": "1 when the server could create, sync and delete a file in the data directory " +
			"within the probe limit, else 0.",
		"fscache_store_free_bytes": "Bytes available to an unprivileged process on the filesystem that holds the data " +
			"directory (what df shows as Avail); 0 if it could not be read. A float64 gauge: " +
			"exact up to 2^53 bytes (/statusz gives the exact count).",
	}
	values := map[string]float64{}
	for _, f := range families {
		want, ok := help[f.GetName()]
		if !ok {
			continue
		}
		if f.GetHelp() != want || f.GetType() != dto.MetricType_GAUGE || len(f.GetMetric()) != 1 {
			t.Fatalf("%s: type %v, %d series, help %q; want one gauge with help %q",
				f.GetName(), f.GetType(), len(f.GetMetric()), f.GetHelp(), want)
		}
		values[f.GetName()] = f.GetMetric()[0].GetGauge().GetValue()
	}
	if len(values) != len(help) {
		t.Fatalf("disk gauges gathered = %v, want both", values)
	}
	return values["fscache_store_writable"], values["fscache_store_free_bytes"]
}

func TestDiskGaugesComeFromOneSamplePerScrape(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := New(reg)
	if w, f := diskGauges(t, reg); w != 0 || f != 0 {
		t.Errorf("with no Sample: writable %v, free %v; want 0 and 0", w, f)
	}
	var calls int
	m.Disk.Sample = func() storesample.Sample {
		calls++
		return storesample.Sample{Writable: calls == 1, FreeBytes: uint64(100 * calls)}
	}
	for i, want := range []struct{ writable, free float64 }{{1, 100}, {0, 200}} {
		if w, f := diskGauges(t, reg); w != want.writable || f != want.free {
			t.Errorf("scrape %d: writable %v, free %v; want %v and %v", i+1, w, f, want.writable, want.free)
		}
		if calls != i+1 {
			t.Errorf("after %d scrapes Sample was called %d times", i+1, calls)
		}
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
