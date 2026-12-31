package grants

import (
	"fmt"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// validateOptions checks the opt-in exact, strictfilter and forwardtypes fields.
func validateOptions(domain string, g DNSGrant, isPrefix bool) error {
	if g.Exact {
		switch {
		case isPrefix:
			return fmt.Errorf("exact cannot use CIDR key %s", domain)
		case g.Static != nil || g.Service != "":
			return fmt.Errorf("exact cannot be combined with static or service for %s; those already match one name", domain)
		case g.IPNames != nil:
			return fmt.Errorf("exact cannot be combined with ipnames for %s", domain)
		}
	}
	if g.StrictFilter {
		switch {
		case isPrefix:
			return fmt.Errorf("strictfilter cannot use CIDR key %s", domain)
		case g.Static != nil || g.Service != "" || g.IPNames != nil || g.Zone != nil:
			return fmt.Errorf("strictfilter cannot be combined with static, service, ipnames, or zone for %s", domain)
		case len(g.AllowIPs) == 0 && len(g.DenyIPs) == 0:
			return fmt.Errorf("strictfilter requires allowips or denyips for %s", domain)
		}
	}
	if len(g.ForwardTypes) > 0 {
		if isPrefix || !g.Authoritative() || g.Zone != nil {
			return fmt.Errorf("forwardtypes requires a translateid rule without zone for %s", domain)
		}
		for _, name := range g.ForwardTypes {
			if _, ok := forwardType(name); !ok {
				return fmt.Errorf("forwardtypes %q for %s is not SRV, TXT, or MX", name, domain)
			}
		}
	}
	return nil
}

// forwardType accepts only types that carry no addresses.
func forwardType(name string) (dnsmessage.Type, bool) {
	switch strings.ToUpper(name) {
	case "SRV":
		return dnsmessage.TypeSRV, true
	case "TXT":
		return dnsmessage.TypeTXT, true
	case "MX":
		return dnsmessage.TypeMX, true
	}
	return 0, false
}

// ForwardsType reports whether forwardtypes lists qtype.
func (g DNSGrant) ForwardsType(qtype dnsmessage.Type) bool {
	for _, name := range g.ForwardTypes {
		if t, ok := forwardType(name); ok && t == qtype {
			return true
		}
	}
	return false
}
