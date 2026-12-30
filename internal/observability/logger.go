// Package observability builds the structured logger.
//
// The logger writes to stderr, never stdout: on the stdio transport
// stdout carries the MCP protocol, and a log line written there would
// corrupt the stream.
package observability

import (
	"log/slog"
	"os"
	"strings"
)

// NewLogger returns a JSON logger at the given level, writing to
// stderr. An unrecognised level falls back to info rather than failing
// startup over a typo in an env var.
func NewLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
}
