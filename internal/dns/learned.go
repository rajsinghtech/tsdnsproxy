package dns

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"github.com/rajsinghtech/tsdnsproxy/internal/logging"
	"github.com/rajsinghtech/tsdnsproxy/internal/ui"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg/peercap"
)

const learnedPeerLimit = 512

// seenPeer is one identity observed on a DNS query.
type seenPeer struct {
	id        string
	ip        string
	node      string
	user      string
	tags      []string
	addrs     []string
	seen      time.Time
	acl       []grants.GrantConfig
	caps      []string
	origin    string
	rulesOnly bool
}

type peerBook struct {
	mu    sync.Mutex
	peers map[string]*seenPeer
	order []string
}

func newPeerBook() *peerBook {
	return &peerBook{peers: map[string]*seenPeer{}}
}

func (b *peerBook) put(p *seenPeer) {
	if b == nil || p == nil || p.id == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if prev, ok := b.peers[p.id]; ok {
		for _, addr := range p.addrs {
			if addr != "" && !contains(prev.addrs, addr) {
				prev.addrs = append(prev.addrs, addr)
			}
		}
		prev.seen = p.seen
		if p.node != "" {
			prev.node = p.node
		}
		if p.user != "" {
			prev.user = p.user
		}
		if len(p.tags) > 0 {
			prev.tags = p.tags
		}
		if p.acl != nil {
			prev.acl = p.acl
		}
		if p.caps != nil {
			prev.caps = p.caps
		}
		prev.origin = p.origin
		prev.rulesOnly = p.rulesOnly
		return
	}
	if p.ip != "" && !contains(p.addrs, p.ip) {
		p.addrs = append([]string{p.ip}, p.addrs...)
	}
	b.peers[p.id] = p
	b.order = append(b.order, p.id)
	for len(b.order) > learnedPeerLimit {
		drop := b.order[0]
		b.order = b.order[1:]
		delete(b.peers, drop)
	}
}

func (b *peerBook) list() []*seenPeer {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]*seenPeer, 0, len(b.order))
	for i := len(b.order) - 1; i >= 0; i-- {
		if p := b.peers[b.order[i]]; p != nil {
			cp := *p
			cp.tags = append([]string(nil), p.tags...)
			cp.addrs = append([]string(nil), p.addrs...)
			cp.caps = append([]string(nil), p.caps...)
			out = append(out, &cp)
		}
	}
	return out
}

// peers returns the learned peer book, creating it once. Queries record
// peers concurrently, so every access goes through here.
func (s *Server) peers() *peerBook {
	s.learnOnce.Do(func() {
		if s.learn == nil {
			s.learn = newPeerBook()
		}
	})
	return s.learn
}

// notePeer records who asked from host, for the query log and Lookup.
// origin is where its rules came from: grant, rules, or default.
func (s *Server) notePeer(host string, whois *apitype.WhoIsResponse, acl []grants.GrantConfig, origin string, rulesOnly bool) {
	if s == nil {
		return
	}
	p := &seenPeer{
		id:        host,
		ip:        host,
		seen:      time.Now(),
		acl:       acl,
		origin:    origin,
		rulesOnly: rulesOnly,
	}
	if whois != nil {
		if whois.Node != nil {
			p.node = logging.Redact(strings.TrimSuffix(whois.Node.Name, "."))
			p.tags = append([]string(nil), whois.Node.Tags...)
			for _, addr := range whois.Node.Addresses {
				p.addrs = append(p.addrs, addr.String())
			}
		}
		if whois.UserProfile != nil {
			p.user = logging.Redact(whois.UserProfile.LoginName)
		}
		if id := s.getIdentity(whois); id != "" && id != "unknown" {
			p.id = logging.Redact(id)
		}
		p.caps = rawCaps(whois, s.capName())
	}
	if p.id == "" {
		p.id = host
	}
	if p.node == "" {
		p.node = p.id
	}
	s.peers().put(p)
}

// rawCaps returns the peer's capability values under capName, redacted.
// Values under other capability names are not kept.
func rawCaps(whois *apitype.WhoIsResponse, capName string) []string {
	if whois == nil {
		return nil
	}
	vals := whois.CapMap[peercap.Cap(capName)]
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		out = append(out, logging.Redact(string(v)))
	}
	return out
}

// UIPeers is each recently seen peer with the rules it gets and its raw
// capability values, newest first.
func (s *Server) UIPeers() []ui.Peer {
	if s == nil {
		return []ui.Peer{}
	}
	file, _ := s.fileRules()
	out := []ui.Peer{}
	for _, p := range s.peers().list() {
		out = append(out, ui.Peer{
			Node:   p.node,
			User:   p.user,
			Tags:   p.tags,
			IPs:    p.addrs,
			Seen:   p.seen,
			Origin: p.origin,
			Rules:  displayRules(file, p.acl, p.origin, p.rulesOnly, ruleOrigin{file: s.Rules.Path(), grantee: p.node}),
			Caps:   p.caps,
		})
	}
	for i := range out {
		s.describeServices(out[i].Rules)
	}
	return out
}

func (s *Server) capName() string {
	if s != nil && s.GrantParser != nil {
		return s.GrantParser.CapName()
	}
	return grants.DefaultCapName
}

// ruleOrigin names where displayed rules came from: the rules file path,
// and who an ACL grant was granted to.
type ruleOrigin struct {
	file    string
	grantee string
}

func (o ruleOrigin) fileLabel() string {
	if o.file != "" {
		return o.file
	}
	return "rules file"
}

// displayRules is the effective rule set for one caller. A grant rule
// replaces the file rule with the same key.
func displayRules(file grants.GrantConfig, acl []grants.GrantConfig, origin string, rulesOnly bool, from ruleOrigin) []ui.Rule {
	if origin == "default" {
		return rulesFromGrants(acl, "default", "this node")
	}
	if rulesOnly || origin == "rules" {
		return rulesFromMap(file, "rules", from.fileLabel())
	}
	over := map[string]struct{}{}
	for _, cfg := range acl {
		for domain := range cfg {
			key := grants.NormalizeDomain(domain)
			if _, ok := file[key]; ok {
				over[key] = struct{}{}
			}
		}
	}
	var out []ui.Rule
	for domain, grant := range file {
		key := grants.NormalizeDomain(domain)
		if _, skip := over[key]; skip {
			continue
		}
		r := ruleFrom(key, grant, "rules")
		r.From = from.fileLabel()
		out = append(out, r)
	}
	out = append(out, rulesFromGrants(acl, "grant", from.grantee)...)
	sortRules(out)
	return out
}

func rulesFromMap(cfg grants.GrantConfig, source, from string) []ui.Rule {
	var out []ui.Rule
	for domain, grant := range cfg {
		r := ruleFrom(grants.NormalizeDomain(domain), grant, source)
		r.From = from
		out = append(out, r)
	}
	sortRules(out)
	return out
}

// rulesFromGrants labels each rule with the grant value it came from, as
// "grant 2 to alice.example.ts.net". Values are numbered from 1 in capmap order.
func rulesFromGrants(cfgs []grants.GrantConfig, source, grantee string) []ui.Rule {
	if grantee == "" {
		grantee = "this node"
	}
	var out []ui.Rule
	for i, cfg := range cfgs {
		out = append(out, rulesFromMap(cfg, source, fmt.Sprintf("grant %d to %s", i+1, grantee))...)
	}
	sortRules(out)
	return out
}

func ruleFrom(domain string, grant grants.DNSGrant, source string) ui.Rule {
	rule := ui.Rule{
		Domain:   domain,
		Source:   source,
		Kind:     ruleKind(grant),
		Rewrite:  grant.Rewrite,
		Backends: append([]string(nil), grant.DNS...),
		AllowIPs: append([]string(nil), grant.AllowIPs...),
		DenyIPs:  append([]string(nil), grant.DenyIPs...),
		Timeout:  grant.Timeout,
	}
	if grant.Retries != nil {
		n := *grant.Retries
		rule.Retries = &n
	}
	if id, ok := grant.ExplicitTranslateID(); ok {
		idCopy := id
		rule.TranslateID = &idCopy
		if id > 0 {
			rule.SitePrefix = sitePrefix(id)
		}
	}
	if grant.IPNames != nil {
		view := &ui.IPNames{
			A:         grant.IPNames.A,
			AllowSrc:  append([]string(nil), grant.IPNames.AllowSrc...),
			AllowIPs:  append([]string(nil), grant.IPNames.AllowIPs...),
			DirectSrc: append([]string(nil), grant.IPNames.DirectSrc...),
		}
		if grant.IPNames.SiteID != nil {
			view.SiteID = *grant.IPNames.SiteID
			view.SitePrefix = sitePrefix(view.SiteID)
			rule.SitePrefix = view.SitePrefix
		}
		if view.A == "" {
			view.A = "never"
		}
		rule.IPNames = view
		rule.AllowSrc = view.AllowSrc
	}
	if grant.Static != nil {
		rule.Static = &ui.Static{
			A:    append([]string(nil), grant.Static.A...),
			AAAA: append([]string(nil), grant.Static.AAAA...),
			TTL:  int(grant.Static.AnswerTTL()),
			Apex: grant.Static.ApexEnabled(),
		}
		rule.AllowSrc = append([]string(nil), grant.Static.AllowSrc...)
	}
	rule.NXDomain = grant.NXDomain
	rule.Reason = grant.Reason
	rule.Priority = grant.Priority
	if grant.Zone != nil {
		rule.Zone = &ui.Zone{
			Fallback: append([]string(nil), grant.Zone.Fallback...),
			Timeout:  grant.Zone.TimeoutValue().String(),
		}
		if len(rule.AllowIPs) == 0 {
			rule.AllowIPs = append([]string(nil), grants.DefaultZonePrivate...)
		}
	}
	if grant.Service != "" {
		rule.ServiceVIP = &ui.ServiceVIP{
			Name:  grant.Service,
			Addrs: append([]string(nil), grant.Addrs...),
			TTL:   int(grant.ServiceTTL()),
		}
	}
	return rule
}

func sortRules(rules []ui.Rule) {
	for i := 1; i < len(rules); i++ {
		j := i
		for j > 0 && rules[j].Domain < rules[j-1].Domain {
			rules[j], rules[j-1] = rules[j-1], rules[j]
			j--
		}
	}
}

func sitePrefix(id int) string {
	if id <= 0 {
		return ""
	}
	p, err := viaPrefix(uint32(id)) //nolint:gosec // site id is limited to 0..65535
	if err != nil {
		return ""
	}
	return p
}

func viaPrefix(siteID uint32) (string, error) {
	pfx, err := tsaddr.MapVia(siteID, netip.PrefixFrom(netip.IPv4Unspecified(), 0))
	if err != nil {
		return "", err
	}
	return pfx.Masked().String(), nil
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}
