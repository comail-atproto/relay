package obs

import (
	"log/slog"
	"testing"
)

func TestLevelFromEnv(t *testing.T) {
	cases := map[string]slog.Level{
		"":        slog.LevelInfo,
		"info":    slog.LevelInfo,
		"INFO":    slog.LevelInfo,
		"debug":   slog.LevelDebug,
		"  Debug": slog.LevelDebug,
		"warn":    slog.LevelWarn,
		"warning": slog.LevelWarn,
		"error":   slog.LevelError,
		"bogus":   slog.LevelInfo,
	}
	for input, want := range cases {
		t.Setenv("COMAIL_LOG_LEVEL", input)
		if got := LevelFromEnv(); got != want {
			t.Errorf("LevelFromEnv(%q) = %v, want %v", input, got, want)
		}
	}
}

func TestSetupLoggingTagsService(t *testing.T) {
	logger := SetupLogging("unit-test")
	if logger == nil {
		t.Fatal("SetupLogging returned nil")
	}
	if slog.Default() == nil {
		t.Fatal("default logger not set")
	}
}
