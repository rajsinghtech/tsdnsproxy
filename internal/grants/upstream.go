package grants

import (
	"fmt"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/backend"
)

// UpstreamPolicy returns the attempt timeout and retry count set on the rule.
// Unset fields fall back to the process defaults.
func (g DNSGrant) UpstreamPolicy() backend.Policy {
	p := backend.Policy{Retries: -1}
	if g.Timeout != "" {
		if d, err := parseUpstreamTimeout(g.Timeout); err == nil {
			p.Timeout = d
		}
	}
	if g.Retries != nil {
		p.Retries = *g.Retries
	}
	return p
}

// HasUpstreamPolicy reports whether the rule sets timeout or retries.
func (g DNSGrant) HasUpstreamPolicy() bool {
	return g.Timeout != "" || g.Retries != nil
}

func parseUpstreamTimeout(raw string) (time.Duration, error) {
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("timeout %q: %w", raw, err)
	}
	if err := backend.CheckTimeout(d); err != nil {
		return 0, err
	}
	return d, nil
}

func validateUpstream(domain string, g DNSGrant, isPrefix bool) error {
	if !g.HasUpstreamPolicy() {
		return nil
	}
	if isPrefix {
		return fmt.Errorf("timeout and retries cannot use CIDR key %s", domain)
	}
	if g.Static != nil || g.IPNames != nil {
		return fmt.Errorf("timeout and retries cannot be combined with static or ipnames for %s", domain)
	}
	if g.Timeout != "" {
		if _, err := parseUpstreamTimeout(g.Timeout); err != nil {
			return fmt.Errorf("rule %s: %w", domain, err)
		}
	}
	if g.Retries != nil {
		if err := backend.CheckRetries(*g.Retries); err != nil {
			return fmt.Errorf("rule %s: %w", domain, err)
		}
	}
	return nil
}
