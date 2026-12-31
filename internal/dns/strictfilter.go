package dns

import (
	"net/netip"

	"github.com/rajsinghtech/tsdnsproxy/internal/cidr"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"golang.org/x/net/dns/dnsmessage"
)

// strictFilterTTL is the negative-cache TTL of an answer strictfilter emptied.
const strictFilterTTL = 60

// strictPolicy is the rule's own allowips and denyips, without the built-in
// translation defaults.
func strictPolicy(g *grants.DNSGrant) cidr.Policy {
	p, err := g.IPPolicy()
	if err != nil {
		// Fail closed: deny everything.
		return cidr.Policy{Deny: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}}
	}
	p.ApplyDefaults = false
	return p
}

// strictFilter drops address records the rule rejects, and HTTPS and SVCB
// records, whose address hints bypass the filter.
func strictFilter(resp *dnsmessage.Message, g *grants.DNSGrant, domain string) {
	policy := strictPolicy(g)
	keep := func(rs []dnsmessage.Resource) []dnsmessage.Resource {
		out := rs[:0]
		for _, rr := range rs {
			switch body := rr.Body.(type) {
			case *dnsmessage.AResource:
				if !policy.Permits(netip.AddrFrom4(body.A)) {
					continue
				}
			case *dnsmessage.AAAAResource:
				if !policy.Permits(netip.AddrFrom16(body.AAAA).Unmap()) {
					continue
				}
			}
			if rr.Header.Type == dnsmessage.TypeHTTPS || rr.Header.Type == dnsmessage.TypeSVCB {
				continue
			}
			out = append(out, rr)
		}
		return out
	}
	had := len(resp.Answers)
	resp.Answers = keep(resp.Answers)
	resp.Authorities = keep(resp.Authorities)
	resp.Additionals = keep(resp.Additionals)
	if had != len(resp.Answers) {
		resp.AuthenticData = false
		if onlyAliases(resp.Answers) && len(soaRecords(resp.Authorities)) == 0 {
			resp.Authorities = append(resp.Authorities, strictSOA(domain)...)
		}
	}
}

func onlyAliases(rs []dnsmessage.Resource) bool {
	for _, rr := range rs {
		if rr.Header.Type != dnsmessage.TypeCNAME {
			return false
		}
	}
	return true
}

func strictSOA(domain string) []dnsmessage.Resource {
	soa, name, err := staticSOA(domain, strictFilterTTL)
	if err != nil {
		return nil
	}
	return []dnsmessage.Resource{soaRecord(name, strictFilterTTL, soa)}
}

// strictKeeps reports whether an upstream record of the asked type passes
// the rule's filter. Other records are left to the caller to skip.
func strictKeeps(rr dnsmessage.Resource, askType dnsmessage.Type, g *grants.DNSGrant) bool {
	if rr.Header.Type != askType {
		return true
	}
	switch body := rr.Body.(type) {
	case *dnsmessage.AResource:
		return strictPolicy(g).Permits(netip.AddrFrom4(body.A))
	case *dnsmessage.AAAAResource:
		return strictPolicy(g).Permits(netip.AddrFrom16(body.AAAA).Unmap())
	}
	return true
}
