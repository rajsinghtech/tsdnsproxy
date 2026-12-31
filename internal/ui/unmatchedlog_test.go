package ui

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestLogUnmatchedOmitsCallers(t *testing.T) {
	tr := NewUnmatchedTracker(8)
	tr.Record("www.example.com.", "example.com", "A", "NOERROR", "100.64.0.9", "alice.example.ts.net")
	var buf bytes.Buffer
	tr.logReport(slog.New(slog.NewJSONHandler(&buf, nil)))
	out := buf.String()
	if !strings.Contains(out, `"name":"www.example.com"`) || !strings.Contains(out, `"total":1`) {
		t.Fatalf("log = %s", out)
	}
	if strings.Contains(out, "100.64.0.9") || strings.Contains(out, "alice") {
		t.Fatalf("log exposes callers: %s", out)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tr.LogEvery(ctx, slog.Default(), time.Hour)
}

func TestUnmatchedWithoutCallers(t *testing.T) {
	tr := NewUnmatchedTracker(8).WithoutCallers()
	tr.Record("www.example.com.", "example.com", "A", "NOERROR", "100.64.0.9", "alice.example.ts.net")
	r := tr.Report()
	if r.Names[0].Total != 1 || len(r.Names[0].Callers)+len(r.Suffixes[0].Callers) != 0 {
		t.Fatalf("report = %+v", r)
	}
}
