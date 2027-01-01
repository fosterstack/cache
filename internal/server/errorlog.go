package server

import (
	"context"
	"log"
	"log/slog"
	"regexp"
	"strings"
)

// hostPort matches a socket address as Go's net and crypto/tls errors print it: it matches
// "[fe80::1%eth0]:41001" and refuses "x.go:10".
var hostPort = regexp.MustCompile(`(?:\d{1,3}(?:\.\d{1,3}){3}|\[[^\]\s]+\]):\d+`)

// scrubAddrs replaces every socket address in a stdlib log line, so the line
// keeps its reason and loses the peer (REQ-OBS-006).
func scrubAddrs(line string) string {
	return hostPort.ReplaceAllString(line, "<addr>")
}

type scrubWriter struct{ log *slog.Logger }

func (w scrubWriter) Write(p []byte) (int, error) {
	msg := scrubAddrs(strings.TrimRight(string(p), "\n"))
	level := slog.LevelError
	if strings.HasPrefix(msg, "http: TLS handshake error") {
		level = slog.LevelDebug
	}
	w.log.Log(context.Background(), level, msg)
	return len(p), nil
}

// NewErrorLog is the logger for http.Server.ErrorLog: TLS handshake failures, which any scanner
// can cause, are logged at DEBUG and every other line (handler panics, accept errors) at ERROR.
// Those lines name the connecting client, and REQ-OBS-006 forbids a client address in any log.
func NewErrorLog(h slog.Handler) *log.Logger {
	return log.New(scrubWriter{slog.New(h)}, "", 0)
}
