package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// REQ-CFG-002-AC2
func TestAnonymousLevelValues(t *testing.T) {
	tests := []struct {
		value, want string
		refused     bool
	}{
		{"none", "none", false},
		{"read", "read", false},
		{"readwrite", "readwrite", false},
		{"", "none", false},
		{"Read", "", true},
		{"READWRITE", "", true},
		{"rw", "", true},
		{"true", "", true},
		{"reads", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			clearEnv(t)
			t.Setenv("FSCACHE_USERNAME", "u")
			t.Setenv("FSCACHE_PASSWORD", "p")
			t.Setenv("FSCACHE_ANONYMOUS_LEVEL", tt.value)
			cfg, err := loadConfig()
			if !tt.refused {
				if err != nil || cfg.anonymousLevel != tt.want {
					t.Fatalf("level = %q, err = %v, want %q and no error", cfg.anonymousLevel, err, tt.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("loaded %q, want a refusal", tt.value)
			}
			for _, part := range []string{"FSCACHE_ANONYMOUS_LEVEL", tt.value, "none", "read", "readwrite"} {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("error %q does not contain %q", err, part)
				}
			}
		})
	}
}

// REQ-AUTH-008-AC1
func TestNoLoginNeedsALevel(t *testing.T) {
	tests := []struct {
		name, level, user string
		refused           bool
	}{
		{"unset", "", "", true},
		{"none", "none", "", true},
		{"login at none", "none", "u", false},
		{"read without login", "read", "", false},
		{"readwrite without login", "readwrite", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearEnv(t)
			t.Setenv("FSCACHE_ANONYMOUS_LEVEL", tt.level)
			if tt.user != "" {
				t.Setenv("FSCACHE_USERNAME", tt.user)
				t.Setenv("FSCACHE_PASSWORD", "p")
			}
			_, err := loadConfig()
			if !tt.refused {
				if err != nil {
					t.Fatalf("loadConfig: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("loaded, want a refusal")
			}
			for _, name := range []string{"FSCACHE_USERNAME", "FSCACHE_PASSWORD", "FSCACHE_ANONYMOUS_LEVEL"} {
				if !strings.Contains(err.Error(), name) {
					t.Errorf("error %q does not name %s", err, name)
				}
			}
		})
	}
}

// REQ-AUTH-008-AC2
func TestServeWithNoLoginAndNoLevelCreatesNothing(t *testing.T) {
	clearEnv(t)
	freshRegistry(t)
	dir := filepath.Join(t.TempDir(), "absent")
	t.Setenv("FSCACHE_DATA_DIR", dir)
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	called := false
	err := serve(context.Background(), quietLogger(), func() { called = true })
	if err == nil || !strings.Contains(err.Error(), "FSCACHE_ANONYMOUS_LEVEL") {
		t.Fatalf("serve error = %v, want the refusal naming FSCACHE_ANONYMOUS_LEVEL", err)
	}
	if called {
		t.Error("serve reported ready, so it listened")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("data directory exists after the refusal (stat error %v)", err)
	}
}

type logRecord struct {
	Level     string `json:"level"`
	Msg       string `json:"msg"`
	Anonymous string `json:"anonymous"`
}

// startOnce runs serve to its ready point and returns its log records.
func startOnce(t *testing.T, level string, withLogin bool) []logRecord {
	t.Helper()
	clearEnv(t)
	freshRegistry(t)
	t.Setenv("FSCACHE_DATA_DIR", t.TempDir())
	t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
	t.Setenv("FSCACHE_ANONYMOUS_LEVEL", level)
	if withLogin {
		t.Setenv("FSCACHE_USERNAME", "u")
		t.Setenv("FSCACHE_PASSWORD", "p")
	}
	var buf strings.Builder
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, log, cancel) }()
	select {
	case err := <-errc:
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not shut down within 10s")
	}
	var recs []logRecord
	for _, line := range strings.Split(buf.String(), "\n") {
		var r logRecord
		if json.Unmarshal([]byte(line), &r) == nil {
			recs = append(recs, r)
		}
	}
	return recs
}

func countRecords(recs []logRecord, keep func(logRecord) bool) int {
	n := 0
	for _, r := range recs {
		if keep(r) {
			n++
		}
	}
	return n
}

func isWarnRecord(r logRecord) bool { return r.Level == "WARN" }

func isUploadsRefused(r logRecord) bool {
	m := strings.ToLower(r.Msg)
	return strings.Contains(m, "uploads") && strings.Contains(m, "login")
}

// REQ-AUTH-007-AC1
func TestReadWriteWarnsAtEveryStart(t *testing.T) {
	for _, withLogin := range []bool{false, true} {
		recs := startOnce(t, "readwrite", withLogin)
		if n := countRecords(recs, isWarnRecord); n != 1 {
			t.Errorf("login=%v: %d warnings, want 1: %+v", withLogin, n, recs)
		}
		if n := countRecords(recs, func(r logRecord) bool {
			return r.Msg == "fscache: starting" && r.Anonymous == "readwrite"
		}); n != 1 {
			t.Errorf("login=%v: %d startup lines with anonymous=readwrite, want 1", withLogin, n)
		}
	}
}

// REQ-AUTH-007-AC2
func TestReadAndNoneLogLines(t *testing.T) {
	tests := []struct {
		name, level string
		login       bool
		wantUploads int
	}{
		{"read without login", "read", false, 1},
		{"read with login", "read", true, 0},
		{"none with login", "none", true, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recs := startOnce(t, tt.level, tt.login)
			if n := countRecords(recs, isUploadsRefused); n != tt.wantUploads {
				t.Errorf("%d uploads-refused lines, want %d: %+v", n, tt.wantUploads, recs)
			}
			if tt.wantUploads == 0 {
				if n := countRecords(recs, isWarnRecord); n != 0 {
					t.Errorf("%d warnings, want none: %+v", n, recs)
				}
			}
		})
	}
}
