package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// REQ-TLS-002: FSCACHE_TLS_POST_QUANTUM_ONLY in loadConfig, the startup record and the unknown-variable check.

const (
	postQuantumVariable = "FSCACHE_TLS_POST_QUANTUM_ONLY"
	postQuantumText     = "post-quantum key exchange only"
	notValidMessage     = `FSCACHE_TLS_POST_QUANTUM_ONLY="yes" is not valid: set it to 1 for post-quantum key exchange only, or leave it empty`
	needsHTTPSMessage   = "FSCACHE_TLS_POST_QUANTUM_ONLY=1 needs HTTPS: set FSCACHE_TLS_CERT and FSCACHE_TLS_KEY for post-quantum key exchange only, or leave it empty"
)

func setPostQuantumEnv(t *testing.T, value string, withPair bool) string {
	t.Helper()
	clearEnv(t)
	freshRegistry(t)
	dataDir := filepath.Join(t.TempDir(), "never-created")
	t.Setenv("FSCACHE_DATA_DIR", dataDir)
	t.Setenv("FSCACHE_ADDR", freePort(t))
	t.Setenv(postQuantumVariable, value)
	if withPair {
		pair := writePair(t, t.TempDir(), "pq", "MARKER-PQ-3e5a91")
		t.Setenv("FSCACHE_TLS_CERT", pair.certPath)
		t.Setenv("FSCACHE_TLS_KEY", pair.keyPath)
	}
	return dataDir
}

// proves: REQ-TLS-002-AC4 — a value other than 1 or empty stops the server with the exact message, and creates nothing under the data directory
func TestPostQuantumInvalidValueRefused(t *testing.T) {
	for _, withPair := range []bool{false, true} {
		dataDir := setPostQuantumEnv(t, "yes", withPair)
		if _, err := loadConfig(); err == nil || err.Error() != notValidMessage {
			t.Errorf("loadConfig error = %v, want %q", err, notValidMessage)
		}
		err := serve(context.Background(), quietLogger(), nil)
		if err == nil || err.Error() != notValidMessage {
			t.Errorf("serve error = %v, want %q", err, notValidMessage)
		}
		if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
			t.Errorf("the data directory was created (stat err = %v)", err)
		}
	}
}

// proves: REQ-TLS-002-AC4 — the value 1 without a certificate and key stops the server with the exact message, and creates nothing under the data directory
func TestPostQuantumWithoutTLSRefused(t *testing.T) {
	dataDir := setPostQuantumEnv(t, "1", false)
	if _, err := loadConfig(); err == nil || err.Error() != needsHTTPSMessage {
		t.Errorf("loadConfig error = %v, want %q", err, needsHTTPSMessage)
	}
	err := serve(context.Background(), quietLogger(), nil)
	if err == nil || err.Error() != needsHTTPSMessage {
		t.Errorf("serve error = %v, want %q", err, needsHTTPSMessage)
	}
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Errorf("the data directory was created (stat err = %v)", err)
	}
}

// proves: REQ-TLS-002-AC4 — empty is accepted with or without TLS, and 1 is accepted with a certificate and key
func TestPostQuantumAcceptedValues(t *testing.T) {
	for _, tc := range []struct {
		name     string
		value    string
		withPair bool
		want     bool
	}{
		{"empty without TLS", "", false, false},
		{"empty with TLS", "", true, false},
		{"1 with TLS", "1", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setPostQuantumEnv(t, tc.value, tc.withPair)
			cfg, err := loadConfig()
			if err != nil {
				t.Fatalf("loadConfig: %v", err)
			}
			if cfg.tlsPostQuantumOnly != tc.want {
				t.Errorf("tlsPostQuantumOnly = %v, want %v", cfg.tlsPostQuantumOnly, tc.want)
			}
		})
	}
}

// proves: REQ-TLS-002-AC5 — the startup record carries tls_key_exchange, "post-quantum key exchange only" when on and "default" when off
func TestStartupRecordCarriesTLSKeyExchange(t *testing.T) {
	for _, tc := range []struct{ value, want string }{{"", "default"}, {"1", postQuantumText}} {
		t.Run(tc.want, func(t *testing.T) {
			setPostQuantumEnv(t, tc.value, true)
			t.Setenv("FSCACHE_DATA_DIR", t.TempDir())
			t.Setenv("FSCACHE_ADDR", "127.0.0.1:0")
			var logs bytes.Buffer
			ctx, cancel := context.WithCancel(context.Background())
			if err := serve(ctx, slog.New(slog.NewJSONHandler(&logs, nil)), func() { cancel() }); err != nil {
				t.Fatalf("serve: %v", err)
			}
			found := 0
			for _, line := range strings.Split(logs.String(), "\n") {
				var rec map[string]any
				if json.Unmarshal([]byte(line), &rec) != nil || rec["msg"] != "fscache: starting" {
					continue
				}
				found++
				if rec["tls_key_exchange"] != tc.want {
					t.Errorf("tls_key_exchange = %v, want %q", rec["tls_key_exchange"], tc.want)
				}
			}
			if found != 1 {
				t.Fatalf("%d startup records in %q, want one", found, logs.String())
			}
		})
	}
}

// proves: REQ-TLS-002-AC5 — FSCACHE_TLS_POST_QUANTUM_ONLY is a known name and raises no unknown-variable warning
func TestPostQuantumNameIsKnown(t *testing.T) {
	if !slices.Contains(knownEnv, postQuantumVariable) {
		t.Fatalf("%s is not in knownEnv", postQuantumVariable)
	}
	var logs bytes.Buffer
	warnUnknownEnv(slog.New(slog.NewJSONHandler(&logs, nil)), []string{postQuantumVariable + "=1"})
	if logs.Len() != 0 {
		t.Errorf("unknown-variable warning logged: %s", logs.String())
	}
}
