package metrics

import (
	"net/netip"
	"sync"
	"time"
)

const (
	// RuleDefault labels queries that matched no rule.
	RuleDefault = "default"
	// RuleOther labels rules past the rule limit.
	RuleOther = "other"
)

// ruleLabels hands out label values for rule keys.
// The first limit distinct keys keep their name. Later keys share RuleOther.
// Keys are never released, so a reload that renames rules can push new
// names into RuleOther until the process restarts.
type ruleLabels struct {
	*cappedLabels
}

func newRuleLabels(limit int) *ruleLabels {
	return &ruleLabels{newCappedLabels(limit)}
}

func (r *ruleLabels) label(rule string) string {
	if rule == "" || rule == RuleDefault {
		return RuleDefault
	}
	return r.cappedLabels.label(rule)
}

// cappedLabels keeps the first limit distinct values as label values.
// Later values share RuleOther. Values are never released.
type cappedLabels struct {
	limit int
	mu    sync.RWMutex
	known map[string]struct{}
}

func newCappedLabels(limit int) *cappedLabels {
	return &cappedLabels{limit: limit, known: map[string]struct{}{}}
}

func (c *cappedLabels) label(v string) string {
	c.mu.RLock()
	_, ok := c.known[v]
	c.mu.RUnlock()
	if ok {
		return v
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.known[v]; ok {
		return v
	}
	if len(c.known) >= c.limit {
		return RuleOther
	}
	c.known[v] = struct{}{}
	return v
}

// callerSet counts distinct client addresses seen within window.
// It holds at most limit addresses. When it is full and nothing has expired,
// new addresses are not counted, so the gauge is a lower bound.
type callerSet struct {
	window time.Duration
	limit  int
	now    func() time.Time
	mu     sync.Mutex
	seen   map[netip.Addr]time.Time
}

func newCallerSet(window time.Duration, limit int) *callerSet {
	return &callerSet{window: window, limit: limit, now: time.Now, seen: map[netip.Addr]time.Time{}}
}

func (c *callerSet) add(ip netip.Addr) {
	if !ip.IsValid() {
		return
	}
	ip = ip.Unmap()
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.seen[ip]; ok || len(c.seen) < c.limit {
		c.seen[ip] = now
		return
	}
	c.pruneLocked(now)
	if len(c.seen) < c.limit {
		c.seen[ip] = now
	}
}

func (c *callerSet) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(c.now())
	return len(c.seen)
}

func (c *callerSet) pruneLocked(now time.Time) {
	for ip, t := range c.seen {
		if now.Sub(t) > c.window {
			delete(c.seen, ip)
		}
	}
}
