// Package obs configures observability for comail services. For now that
// is structured logging: a JSON slog handler installed as the process
// default, so every log line is field-queryable (Gitea #1457, epic #1454)
// and ready for the log-aggregation step once that is unblocked.
//
// Output goes to stderr → journald, where infra/nixos/log-alerts.nix scans
// for `panic:` / `runtime error:` (runtime-emitted, unaffected here) and
// case-insensitive `level=error`. slog's JSON handler emits
// `"level":"ERROR"`, which that alerter already matches by design — so
// adopting slog does not regress alerting.
//
// Convention: log operational facts, never member PII. Do not put raw
// email addresses or DIDs in attributes; prefer domain, message-id, or a
// hash. See CONTRIBUTING.md.
package obs

import (
	"log/slog"
	"os"
	"strings"
)

// SetupLogging installs a JSON slog handler as the default logger, tagged
// with the service name, and returns it. The level is read from
// COMAIL_LOG_LEVEL (debug|info|warn|error; default info) so production can
// stay quiet while debugging can turn verbosity up without a redeploy.
func SetupLogging(service string) *slog.Logger {
	// traceContextHandler stamps trace_id/span_id when a span is in context,
	// so request logs correlate to Tempo traces (Gitea #1496).
	handler := traceContextHandler{slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		Level: LevelFromEnv(),
	})}
	logger := slog.New(handler).With(slog.String("service", service))
	slog.SetDefault(logger)
	return logger
}

// LevelFromEnv parses COMAIL_LOG_LEVEL into an slog.Level, defaulting to
// info for unset/unrecognized values.
func LevelFromEnv() slog.Level {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("COMAIL_LOG_LEVEL"))) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
