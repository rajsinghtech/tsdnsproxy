package dns

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/rajsinghtech/tsdnsproxy/internal/backend"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"github.com/rajsinghtech/tsdnsproxy/internal/ui"
	"golang.org/x/net/dns/dnsmessage"
)

// Explain describes the rule a peer would hit for name and qtype.
// Upstream servers are contacted only when forward is true.
func (s *Server) Explain(ctx context.Context, req ui.LookupRequest) (ui.Lookup, error) {
	out := ui.Lookup{
		Name: strings.Trim(strings.TrimSpace(req.Name), "."),
		Type: strings.ToUpper(strings.TrimSpace(req.Type)),
		Peer: strings.TrimSpace(req.Peer),
	}
	if out.Type == "" {
		out.Type = "A"
	}
	if s == nil || s.GrantParser == nil {
		return out, fmt.Errorf("dns server is not ready")
	}
	qtype, err := parseQType(out.Type)
	if err != nil {
		return out, err
	}
	name := out.Name
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	qname, err := dnsmessage.NewName(name)
	if err != nil {
		return out, fmt.Errorf("name: %w", err)
	}
	var cfgs []grants.GrantConfig
	if out.Peer != "" {
		cfgs, err = s.getGrantsForSource(ctx, netJoin(out.Peer))
		if err != nil {
			out.Error = err.Error()
			return out, err
		}
		brief := s.peerBrief(out.Peer)
		out.Identity = brief.id
		out.Node = brief.node
		out.User = brief.user
		out.Tags = brief.tags
		out.Origin = brief.origin
	}
	facts := s.describeQuery(out.Peer, qname.String(), cfgs)
	out.Action = facts.action
	domain, grant, ok := s.GrantParser.FindBestMatch(grants.NormalizeDomain(qname.String()), cfgs)
	if ok {
		out.Matched = true
		rule := ruleFrom(domain, grant, facts.source)
		s.describeService(rule.ServiceVIP)
		out.Rule = &rule
		if grant.Rewrite != "" {
			out.RewriteTo = strings.TrimSuffix(s.GrantParser.RewriteDomain(qname.String(), domain, grant.Rewrite), ".")
		}
	}
	msg := &dnsmessage.Message{
		Header: dnsmessage.Header{ID: 1, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  qname,
			Type:  qtype,
			Class: dnsmessage.ClassINET,
		}},
	}
	src := parsePeerIP(out.Peer)
	switch {
	case s.answers == nil:
		out.Cache = "off"
	case s.answers.peek(newAnswerKey(msg, cfgs, src)) || s.answers.peek(ednsKey(newAnswerKey(msg, cfgs, src))):
		out.Cache = "hit"
	default:
		out.Cache = "miss"
	}
	if !req.Forward {
		return out, nil
	}
	traced, trace := backend.WithTrace(ctx)
	raw, err := s.processQuery(traced, msg, cfgs, src)
	out.Forwarded = true
	out.Upstreams = trace.Upstreams()
	if err != nil {
		out.RCode = "SERVFAIL"
		out.Error = err.Error()
		return out, err
	}
	_, out.Answers = answerLines(raw)
	out.RCode = rcodeOf(raw)
	return out, nil
}

// ednsKey is key for a query that carried EDNS.
func ednsKey(key answerKey) answerKey {
	key.edns = true
	return key
}

func parseQType(s string) (dnsmessage.Type, error) {
	switch strings.ToUpper(s) {
	case "A":
		return dnsmessage.TypeA, nil
	case "AAAA":
		return dnsmessage.TypeAAAA, nil
	case "TXT":
		return dnsmessage.TypeTXT, nil
	case "CNAME":
		return dnsmessage.TypeCNAME, nil
	case "NS":
		return dnsmessage.TypeNS, nil
	case "SOA":
		return dnsmessage.TypeSOA, nil
	case "MX":
		return dnsmessage.TypeMX, nil
	case "PTR":
		return dnsmessage.TypePTR, nil
	case "SRV":
		return dnsmessage.TypeSRV, nil
	default:
		return 0, fmt.Errorf("unsupported type %s", s)
	}
}

func netJoin(ip string) string {
	if strings.Count(ip, ":") >= 2 {
		return "[" + ip + "]:0"
	}
	return ip + ":0"
}

func parsePeerIP(ip string) netip.Addr {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Addr{}
	}
	return addr
}
