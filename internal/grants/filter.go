package grants

import (
	"encoding/json"

	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
)

// FilterGrants reports whether any capability grant in rules names this
// parser's capability, and how many distinct domain or CIDR rules those
// grants carry. rules is this node's packet filter, so a match means at
// least one ACL grant for the capability reaches the node. A grant whose
// value fails to parse still counts as found but adds no rules.
func (p *Parser) FilterGrants(rules []tailcfg.FilterRule) (found bool, ruleCount int) {
	scan := p.ScanFilter(rules)
	return scan.Found, scan.Rules
}

// FilterScan summarizes the grants for one capability in a packet filter.
type FilterScan struct {
	Found bool
	Rules int
	// Invalid counts distinct rules that fail to parse, plus distinct grant
	// values that cannot be read. Unknown counts distinct rules with a field
	// the schema does not define.
	Invalid int
	Unknown int
}

// ScanFilter is FilterGrants that also counts invalid rules.
func (p *Parser) ScanFilter(rules []tailcfg.FilterRule) FilterScan {
	found, raw := p.filterValues(rules)
	scan := FilterScan{Found: found}
	if len(raw) == 0 {
		return scan
	}
	name := peercap.Cap(p.CapName())
	cfgs, failures := p.ParseGrantsChecked(tailcfg.PeerCapMap{name: raw})
	seen := make(map[string]struct{})
	for _, cfg := range cfgs {
		for key := range cfg {
			seen[NormalizeDomain(key)] = struct{}{}
		}
	}
	scan.Rules = len(seen)
	invalid := map[string]struct{}{}
	for _, f := range failures {
		key := "rule:" + f.Rule
		if f.Rule == "" {
			key = "value:" + string(raw[f.Index])
		}
		invalid[key] = struct{}{}
	}
	scan.Invalid = len(invalid)
	unknown := map[string]struct{}{}
	checked := map[tailcfg.RawMessage]bool{}
	for _, value := range raw {
		if checked[value] {
			continue
		}
		checked[value] = true
		var members map[string]json.RawMessage
		if json.Unmarshal([]byte(value), &members) != nil {
			continue
		}
		for key, rule := range members {
			if _, bad, err := decodeRule(rule); err == nil && bad != nil {
				unknown[NormalizeDomain(key)] = struct{}{}
			}
		}
	}
	scan.Unknown = len(unknown)
	return scan
}

func (p *Parser) filterValues(rules []tailcfg.FilterRule) (found bool, raw []tailcfg.RawMessage) {
	name := peercap.Cap(p.CapName())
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
	return found, raw
}
