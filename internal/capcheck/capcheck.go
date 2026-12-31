// Package capcheck reports whether ACL grants for the configured
// capability reach this node, and how many rules are loaded.
package capcheck

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"tailscale.com/tailcfg"
)

// Default timings for Run.
const (
	DefaultInterval  = time.Minute
	DefaultWarnEvery = 15 * time.Minute
)

// Status is a point-in-time view of grant reach and loaded rules.
type Status struct {
	CapName string
	// Checked is false until the first packet filter has been read.
	Checked bool
	// Granted is true when at least one grant for CapName reaches the node.
	Granted bool
	// GrantRules is the number of distinct rules in grants for CapName that
	// reach the node. FileRules is the number of rules in the rules file.
	GrantRules int
	FileRules  int
	// InvalidRules and UnknownFieldRules count distinct grant rules that
	// fail to parse or carry an unknown field.
	InvalidRules      int
	UnknownFieldRules int
}

// Checker reads this node's packet filter and warns while no grant for the
// capability reaches it.
type Checker struct {
	Parser *grants.Parser
	// Rules is the rules file. It may be nil.
	Rules *grants.RulesFile
	// RulesOnly ignores ACL grants, so a missing grant is not warned about.
	RulesOnly bool
	// Fetch returns the node's current packet filter rules.
	Fetch  func(ctx context.Context) ([]tailcfg.FilterRule, error)
	Logger *slog.Logger
	// Interval is the time between checks. Zero means DefaultInterval.
	Interval time.Duration
	// WarnEvery is the shortest time between repeated warnings.
	// Zero means DefaultWarnEvery.
	WarnEvery time.Duration

	now func() time.Time

	mu         sync.Mutex
	checked    bool
	granted    bool
	grantRules int
	invalid    int
	unknown    int
	warned     bool
	lastWarn   time.Time
}

// Status returns the latest check result and the current rules file size.
// It is safe to call before Run and from any goroutine.
func (c *Checker) Status() Status {
	if c == nil {
		return Status{}
	}
	st := Status{CapName: c.Parser.CapName()}
	if c.Rules != nil {
		if cfg, ok := c.Rules.Current(); ok {
			st.FileRules = len(cfg)
		}
	}
	c.mu.Lock()
	st.Checked = c.checked
	st.Granted = c.granted
	st.GrantRules = c.grantRules
	st.InvalidRules = c.invalid
	st.UnknownFieldRules = c.unknown
	c.mu.Unlock()
	return st
}

// Run checks once, then every Interval until ctx is done.
func (c *Checker) Run(ctx context.Context) {
	interval := c.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	c.Check(ctx)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.Check(ctx)
		}
	}
}

// Check reads the packet filter once and logs when grant reach changes.
// The first check without a grant warns. Later checks repeat the warning
// at most once per WarnEvery while no grant reaches the node.
func (c *Checker) Check(ctx context.Context) {
	if c == nil || c.Fetch == nil {
		return
	}
	log := c.Logger
	if log == nil {
		log = slog.Default()
	}
	rules, err := c.Fetch(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log.Debug("grant check: read packet filter", "err", err.Error())
		}
		return
	}
	scan := c.Parser.ScanFilter(rules)
	found, n := scan.Found, scan.Rules
	now := c.clock()

	c.mu.Lock()
	first := !c.checked
	wasGranted := c.granted
	c.checked = true
	c.granted = found
	c.grantRules = n
	c.invalid, c.unknown = scan.Invalid, scan.Unknown
	warn := false
	recovered := false
	switch {
	case found:
		recovered = c.warned && !wasGranted
		c.warned = false
	case c.RulesOnly:
	case !c.warned || now.Sub(c.lastWarn) >= c.warnEvery():
		warn = true
		c.warned = true
		c.lastWarn = now
	}
	c.mu.Unlock()

	name := c.Parser.CapName()
	switch {
	case warn:
		log.Warn("no ACL grant for the capability reaches this node; check the cap name and the grant dst",
			"cap_name", name, "rules_file", c.Rules != nil)
	case recovered:
		log.Info("ACL grant for the capability now reaches this node", "cap_name", name, "grant_rules", n)
	case first && found:
		log.Info("ACL grant for the capability reaches this node", "cap_name", name, "grant_rules", n)
	}
}

func (c *Checker) warnEvery() time.Duration {
	if c.WarnEvery <= 0 {
		return DefaultWarnEvery
	}
	return c.WarnEvery
}

func (c *Checker) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}
