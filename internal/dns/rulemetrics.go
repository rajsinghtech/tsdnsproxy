package dns

import (
	"context"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/backend"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"github.com/rajsinghtech/tsdnsproxy/internal/metrics"
)

// ruleMatch names the rule a client query fell under, for metrics.
type ruleMatch struct {
	rule string
	kind string
}

type ruleMatchKey struct{}

func withRuleMatch(ctx context.Context, m ruleMatch) context.Context {
	return context.WithValue(ctx, ruleMatchKey{}, m)
}

func ruleMatchFrom(ctx context.Context) (ruleMatch, bool) {
	m, ok := ctx.Value(ruleMatchKey{}).(ruleMatch)
	return m, ok
}

// matchRule finds the rule processQuery will use for qname.
func (s *Server) matchRule(qname string, cfgs []grants.GrantConfig) ruleMatch {
	if s.GrantParser == nil {
		return ruleMatch{rule: metrics.RuleDefault, kind: metrics.RuleDefault}
	}
	domain, grant, ok := s.GrantParser.FindBestMatch(grants.NormalizeDomain(qname), cfgs)
	if !ok {
		if s.RefuseUnmatched {
			return ruleMatch{rule: metrics.RuleDefault, kind: "refuse"}
		}
		return ruleMatch{rule: metrics.RuleDefault, kind: metrics.RuleDefault}
	}
	return ruleMatch{rule: domain, kind: ruleKind(grant)}
}

// ruleKind follows the dispatch order in processQuery.
func ruleKind(g grants.DNSGrant) string {
	switch {
	case g.Static != nil:
		return "static"
	case g.IPNames != nil:
		return "ipnames"
	case g.Zone != nil:
		return "zone"
	case g.Authoritative():
		return "authoritative"
	case g.Rewrite != "":
		return "rewrite"
	default:
		return "forward"
	}
}

// askUpstream sends raw to backends and records the ask under the query's rule.
// Asks without a rule in ctx, such as status UI lookups, are not recorded.
func (s *Server) askUpstream(ctx context.Context, backends []backend.Backend, raw []byte) ([]byte, error) {
	m, ok := ruleMatchFrom(ctx)
	if !ok {
		return s.BackendMgr.Query(ctx, backends, raw)
	}
	start := time.Now()
	resp, err := s.BackendMgr.Query(ctx, backends, raw)
	s.Metrics.RuleUpstream(m.rule, m.kind, time.Since(start), err != nil)
	return resp, err
}
