package dns

import (
	"encoding/binary"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	// optionCodeEDE is the EDNS0 Extended DNS Error option (RFC 8914).
	optionCodeEDE = 15
	// edeBlocked is the Extended DNS Error info code for a name blocked by
	// the server operator's policy.
	edeBlocked = 15
)

// handleNXDomain answers an nxdomain rule. The key and every name under it
// get an authoritative NXDOMAIN for every query type, with an SOA owned by
// the key so resolvers can cache the negative answer for
// grants.NXDomainNegativeTTL seconds. No upstream is asked. A query with an
// EDNS0 OPT record also gets an OPT carrying Extended DNS Error 15 (Blocked)
// with the rule's reason, or grants.DefaultBlockedReason.
func (s *Server) handleNXDomain(query *dnsmessage.Message, zone, reason string) ([]byte, error) {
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
	maxUDP := 0
	if s != nil {
		maxUDP = s.MaxUDP
	}
	return authStatus(query, dnsmessage.RCodeNameError, nil, auth, blockedOPT(query, reason, maxUDP))
}

// blockedOPT is the OPT record for a blocked answer: the client's UDP limit,
// its DO bit, and an Extended DNS Error option. It is nil when the query has
// no OPT, since a server must not send OPT to a client that did not.
func blockedOPT(query *dnsmessage.Message, reason string, maxUDP int) []dnsmessage.Resource {
	if query == nil || !hasOPT(query) {
		return nil
	}
	if reason == "" {
		reason = grants.DefaultBlockedReason
	}
	data := make([]byte, 2, 2+len(reason))
	binary.BigEndian.PutUint16(data, edeBlocked)
	data = append(data, reason...)
	var h dnsmessage.ResourceHeader
	if err := h.SetEDNS0(clientUDPLimit(query, maxUDP), dnsmessage.RCodeSuccess, queryDO(query)); err != nil {
		return nil
	}
	return []dnsmessage.Resource{{
		Header: h,
		Body:   &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: optionCodeEDE, Data: data}}},
	}}
}
