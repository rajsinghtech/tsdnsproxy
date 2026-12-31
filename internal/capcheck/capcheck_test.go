package capcheck

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"tailscale.com/tailcfg"
)

const testCap = "example.com/cap/dns"

type logBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuf) take() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.buf.String()
	b.buf.Reset()
	return s
}

type harness struct {
	c     *Checker
	logs  *logBuf
	now   time.Time
	rules []tailcfg.FilterRule
	err   error
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	p, err := grants.NewParserWithName(testCap)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{logs: &logBuf{}, now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	h.c = &Checker{
		Parser:    p,
		Logger:    slog.New(slog.NewTextHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		WarnEvery: 10 * time.Minute,
		Fetch: func(context.Context) ([]tailcfg.FilterRule, error) {
			return h.rules, h.err
		},
		now: func() time.Time { return h.now },
	}
	return h
}

func (h *harness) check(advance time.Duration) string {
	h.now = h.now.Add(advance)
	h.c.Check(context.Background())
	return h.logs.take()
}

func granted(value string) []tailcfg.FilterRule {
	return []tailcfg.FilterRule{{
		SrcIPs:   []string{"100.64.0.0/10"},
		CapGrant: []tailcfg.CapGrant{{CapMap: tailcfg.PeerCapMap{testCap: {tailcfg.RawMessage(value)}}}},
	}}
}

func TestWarnOnceThenRateLimited(t *testing.T) {
	h := newHarness(t)
	if st := h.c.Status(); st.Checked || st.CapName != testCap {
		t.Fatalf("before check: %+v", st)
	}

	out := h.check(0)
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "cap_name="+testCap) {
		t.Fatalf("first check did not warn: %q", out)
	}
	if st := h.c.Status(); !st.Checked || st.Granted {
		t.Fatalf("after first check: %+v", st)
	}

	if out := h.check(time.Minute); strings.Contains(out, "WARN") {
		t.Fatalf("warned again inside the window: %q", out)
	}
	if out := h.check(9 * time.Minute); !strings.Contains(out, "WARN") {
		t.Fatalf("did not repeat after the window: %q", out)
	}
	if out := h.check(time.Minute); strings.Contains(out, "WARN") {
		t.Fatalf("repeat did not reset the window: %q", out)
	}
}

func TestGrantArrivesAndLeaves(t *testing.T) {
	h := newHarness(t)
	h.check(0)

	h.rules = granted(`{"example.internal":{"dns":["10.0.0.53:53"]},"lab.example.com":{"dns":["192.0.2.53:53"]}}`)
	out := h.check(time.Minute)
	if !strings.Contains(out, "now reaches") || !strings.Contains(out, "grant_rules=2") {
		t.Fatalf("recovery not logged: %q", out)
	}
	if st := h.c.Status(); !st.Granted || st.GrantRules != 2 {
		t.Fatalf("after grant: %+v", st)
	}
	if out := h.check(time.Minute); out != "" {
		t.Fatalf("steady grant logged: %q", out)
	}

	h.rules = nil
	if out := h.check(time.Minute); !strings.Contains(out, "WARN") {
		t.Fatalf("lost grant did not warn at once: %q", out)
	}
	if st := h.c.Status(); st.Granted || st.GrantRules != 0 {
		t.Fatalf("after loss: %+v", st)
	}
}

func TestFirstCheckGranted(t *testing.T) {
	h := newHarness(t)
	h.rules = granted(`{"example.internal":{"dns":["10.0.0.53:53"]}}`)
	out := h.check(0)
	if strings.Contains(out, "WARN") || !strings.Contains(out, "reaches this node") {
		t.Fatalf("first granted check: %q", out)
	}
}

func TestFetchErrorKeepsState(t *testing.T) {
	h := newHarness(t)
	h.err = errors.New("no netmap")
	if out := h.check(0); strings.Contains(out, "WARN") {
		t.Fatalf("fetch error warned: %q", out)
	}
	if h.c.Status().Checked {
		t.Fatal("fetch error marked the check done")
	}
	h.err = nil
	if out := h.check(time.Minute); !strings.Contains(out, "WARN") {
		t.Fatalf("first successful check did not warn: %q", out)
	}
}

func TestRulesOnlyDoesNotWarn(t *testing.T) {
	h := newHarness(t)
	h.c.RulesOnly = true
	if out := h.check(0); strings.Contains(out, "WARN") {
		t.Fatalf("rules-only warned: %q", out)
	}
	if !h.c.Status().Checked {
		t.Fatal("rules-only check not recorded")
	}
}

func TestStatusCountsRulesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(path, []byte(`{"example.internal":{"dns":["10.0.0.53:53"]},"10.0.0.0/8":{"dns":["10.0.0.53:53"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rules, err := grants.OpenRulesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t)
	h.c.Rules = rules
	if st := h.c.Status(); st.FileRules != 2 || st.GrantRules != 0 {
		t.Fatalf("status: %+v", st)
	}
}

func TestRunChecksImmediately(t *testing.T) {
	h := newHarness(t)
	done := make(chan struct{})
	h.c.Fetch = func(context.Context) ([]tailcfg.FilterRule, error) {
		select {
		case <-done:
		default:
			close(done)
		}
		return nil, nil
	}
	h.c.Interval = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan struct{})
	go func() {
		h.c.Run(ctx)
		close(finished)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not check at start")
	}
	cancel()
	<-finished
}

func TestNilChecker(t *testing.T) {
	var c *Checker
	c.Check(context.Background())
	if st := c.Status(); st != (Status{}) {
		t.Fatalf("nil status: %+v", st)
	}
}

func TestCheckCountsInvalidRules(t *testing.T) {
	h := newHarness(t)
	bad := granted(`{"ok.example.com":{"dns":["192.0.2.53"]},"bad.example.com":{"static":{"a":["x"]}},"typo.example.com":{"dns":["192.0.2.53"],"translate_id":1}}`)
	h.rules = append(append(bad, bad...), granted(`[]`)...)
	h.check(0)
	st := h.c.Status()
	if st.GrantRules != 2 || st.InvalidRules != 2 || st.UnknownFieldRules != 1 {
		t.Fatalf("status = %+v", st)
	}
	h.rules = granted(`{"ok.example.com":{"dns":["192.0.2.53"]}}`)
	h.check(time.Minute)
	if st := h.c.Status(); st.InvalidRules != 0 || st.UnknownFieldRules != 0 {
		t.Fatalf("after fix: %+v", st)
	}
}
