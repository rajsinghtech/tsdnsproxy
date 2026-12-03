package metrics

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestRuleLabelsCap(t *testing.T) {
	r := newRuleLabels(2)
	for _, tc := range []struct{ in, want string }{
		{"a.example.com", "a.example.com"},
		{"10.0.0.0/8", "10.0.0.0/8"},
		{"c.example.com", RuleOther},
		{"a.example.com", "a.example.com"},
		{"", RuleDefault},
		{RuleDefault, RuleDefault},
	} {
		if got := r.label(tc.in); got != tc.want {
			t.Fatalf("label(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if len(r.known) != 2 {
		t.Fatalf("known %d", len(r.known))
	}
}

func TestRuleLabelsConcurrent(t *testing.T) {
	r := newRuleLabels(10)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.label(fmt.Sprintf("host%d.example.com", i))
		}()
	}
	wg.Wait()
	if len(r.known) != 10 {
		t.Fatalf("known %d, want 10", len(r.known))
	}
}

func TestCallerSetWindow(t *testing.T) {
	now := time.Unix(1000, 0)
	c := newCallerSet(time.Minute, 100)
	c.now = func() time.Time { return now }
	c.add(netip.MustParseAddr("100.64.0.1"))
	c.add(netip.MustParseAddr("::ffff:100.64.0.1"))
	c.add(netip.MustParseAddr("100.64.0.2"))
	c.add(netip.Addr{})
	if got := c.count(); got != 2 {
		t.Fatalf("count %d, want 2", got)
	}
	now = now.Add(45 * time.Second)
	c.add(netip.MustParseAddr("100.64.0.2"))
	now = now.Add(30 * time.Second)
	if got := c.count(); got != 1 {
		t.Fatalf("count after window %d, want 1", got)
	}
}

func TestCallerSetLimit(t *testing.T) {
	now := time.Unix(1000, 0)
	c := newCallerSet(time.Minute, 2)
	c.now = func() time.Time { return now }
	for i := 1; i <= 3; i++ {
		c.add(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}))
	}
	if got := c.count(); got != 2 {
		t.Fatalf("count %d, want 2", got)
	}
	now = now.Add(2 * time.Minute)
	c.add(netip.MustParseAddr("192.0.2.4"))
	if got := c.count(); got != 1 {
		t.Fatalf("count after expiry %d, want 1", got)
	}
}

func TestNewOptionsRuleLimit(t *testing.T) {
	m := New(Options{RuleLimit: 1})
	m.RuleQuery("a.example.com", "forward", "NOERROR")
	m.RuleQuery("b.example.com", "zone", "NOERROR")
	if got := m.rules.label("b.example.com"); got != RuleOther {
		t.Fatalf("label %q", got)
	}
}
