package dns

import (
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"golang.org/x/net/dns/dnsmessage"
)

// handleNXDomain answers an nxdomain rule. The key and every name under it
// get an authoritative NXDOMAIN for every query type, with an SOA owned by
// the key so resolvers can cache the negative answer for
// grants.NXDomainNegativeTTL seconds. No upstream is asked.
func (s *Server) handleNXDomain(query *dnsmessage.Message, zone string) ([]byte, error) {
	if query.OpCode != 0 {
		return ipNamesStatus(query, dnsmessage.RCodeNotImplemented, nil, nil)
	}
	if len(query.Questions) != 1 {
		return ipNamesStatus(query, dnsmessage.RCodeFormatError, nil, nil)
	}
	question := query.Questions[0]
	if question.Class != dnsmessage.ClassINET {
		return ipNamesStatus(query, dnsmessage.RCodeRefused, nil, nil)
	}
	const ttl = grants.NXDomainNegativeTTL
	var auth []dnsmessage.Resource
	if soa, owner, err := staticSOA(zone, ttl); err == nil {
		auth = []dnsmessage.Resource{soaRecord(owner, ttl, soa)}
	}
	if s != nil && s.Logf != nil {
		s.Logf("[v] nxdomain %s %s (rule %s)", question.Name, question.Type, grants.NormalizeDomain(zone))
	}
	return ipNamesStatus(query, dnsmessage.RCodeNameError, nil, auth)
}
