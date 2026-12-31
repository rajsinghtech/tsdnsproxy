package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestLogfLevels(t *testing.T) {
	for format, want := range map[string]slog.Level{
		"[v] x": slog.LevelDebug, "[v1] x": slog.LevelDebug, "magicsock: [v2] x": slog.LevelDebug,
		"panic in udp listener: %v": slog.LevelError, "failed to close x: %v": slog.LevelInfo, "failed to get grants": slog.LevelWarn,
		"warning: x": slog.LevelWarn, "listening on %s (UDP)": slog.LevelInfo,
	} {
		if got := logfLevel(format); got != want {
			t.Errorf("%q = %v, want %v", format, got, want)
		}
	}
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(prev)
	tsnetLogf(false)("magicsock: chatter")
	logf(false)("[v1] chatter")
	if buf.Len() != 0 {
		t.Fatalf("chatter logged: %s", buf.String())
	}
	tsnetLogf(false)("[unexpected] thing")
	if !strings.Contains(buf.String(), "level=WARN") {
		t.Fatalf("unexpected line missing: %s", buf.String())
	}
}
