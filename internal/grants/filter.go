package grants

import (
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
)

// FilterGrants reports whether any capability grant in rules names this
// parser's capability, and how many distinct domain or CIDR rules those
// grants carry. rules is this node's packet filter, so a match means at
// least one ACL grant for the capability reaches the node. A grant whose
// value fails to parse still counts as found but adds no rules.
func (p *Parser) FilterGrants(rules []tailcfg.FilterRule) (found bool, ruleCount int) {
	name := peercap.Cap(p.CapName())
	var raw []tailcfg.RawMessage
	for _, rule := range rules {
		for _, cg := range rule.CapGrant {
			if vals, ok := cg.CapMap[name]; ok {
				found = true
				raw = append(raw, vals...)
			}
			for _, c := range cg.Caps {
				if c == name {
					found = true
				}
			}
		}
	}
	if len(raw) == 0 {
		return found, 0
	}
	cfgs, err := p.ParseGrants(tailcfg.PeerCapMap{name: raw})
	if err != nil {
		return found, 0
	}
	seen := make(map[string]struct{})
	for _, cfg := range cfgs {
		for key := range cfg {
			seen[NormalizeDomain(key)] = struct{}{}
		}
	}
	return found, len(seen)
}
