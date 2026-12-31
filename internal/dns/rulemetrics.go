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

// Rule kinds. processQuery dispatches on them, and metrics, the query log,
// and Lookup report them.
const (
	kindNXDomain      = "nxdomain"
	kindStatic        = "static"
	kindIPNames       = "ipnames"
	kindService       = "service"
	kindZone          = "zone"
	kindVia6          = "4via6"
	kindAuthoritative = "authoritative"
	kindRewrite       = "rewrite"
	kindForward       = "forward"
)

// ruleKind classifies a matched rule. A translateid from 1 through
// MaxTranslateID is 4via6, and 0 is authoritative.
func ruleKind(g grants.DNSGrant) string {
	switch {
	case g.NXDomain:
		return kindNXDomain
	case g.Static != nil:
		return kindStatic
	case g.IPNames != nil:
		return kindIPNames
	case g.Service != "":
		return kindService
	case g.Zone != nil:
		return kindZone
	case g.Authoritative():
		if id, _ := g.ExplicitTranslateID(); id > 0 {
			return kindVia6
		}
		return kindAuthoritative
	case g.Rewrite != "":
		return kindRewrite
	default:
		return kindForward
	}
}

// askUpstream sends raw to backends and records the ask under the query's rule.
// Asks without a rule in ctx, such as status UI lookups, are not recorded.
func (s *Server) askUpstream(ctx context.Context, backends []backend.Backend, raw []byte) ([]byte, error) {
	if len(backends) == 0 && s.noDefaultUpstream() {
		return nil, errNoDefaultUpstream
	}
	m, ok := ruleMatchFrom(ctx)
	if !ok {
		return s.BackendMgr.Query(ctx, backends, raw)
	}
	start := time.Now()
	resp, err := s.BackendMgr.Query(ctx, backends, raw)
	s.Metrics.RuleUpstream(m.rule, m.kind, time.Since(start), err != nil)
	return resp, err
}
