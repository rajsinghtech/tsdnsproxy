package dns

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"golang.org/x/net/dns/dnsmessage"
)

func TestNXDomainRule(t *testing.T) {
	cfgs := mustStaticRules(t, `{
		"blocked.example.com": {"nxdomain": true},
		"keep.blocked.example.com": {"dns": ["10.0.0.53:53"]},
		"example.com": {"dns": ["10.0.0.53:53"]}
	}`)
	src := netip.MustParseAddr("192.0.2.10")
	for _, tc := range []struct {
		name  string
		qname string
		qtype dnsmessage.Type
		nx    bool
	}{
		{"apex a", "blocked.example.com.", dnsmessage.TypeA, true},
		{"apex soa", "blocked.example.com.", dnsmessage.TypeSOA, true},
		{"apex ns", "blocked.example.com.", dnsmessage.TypeNS, true},
		{"child aaaa", "Host.Blocked.Example.Com.", dnsmessage.TypeAAAA, true},
		{"deep child txt", "a.b.c.blocked.example.com.", dnsmessage.TypeTXT, true},
		{"longer rule forwards", "x.keep.blocked.example.com.", dnsmessage.TypeA, false},
		{"sibling forwards", "other.example.com.", dnsmessage.TypeA, false},
		{"suffix lookalike forwards", "notblocked.example.com.", dnsmessage.TypeA, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := staticServer(t, &calls)
			raw, err := server.processQuery(context.Background(), staticQuery(tc.qname, tc.qtype), cfgs, src)
			if err != nil {
				t.Fatal(err)
			}
			got := unpackStatic(t, raw)
			if !tc.nx {
				if got.RCode != dnsmessage.RCodeSuccess || calls.Load() != 1 {
					t.Fatalf("rcode %v calls %d, want forwarded", got.RCode, calls.Load())
				}
				return
			}
			if got.RCode != dnsmessage.RCodeNameError {
				t.Fatalf("rcode %v, want NXDOMAIN", got.RCode)
			}
			if !got.Authoritative || len(got.Answers) != 0 {
				t.Fatalf("aa %v answers %d", got.Authoritative, len(got.Answers))
			}
			if calls.Load() != 0 {
				t.Fatalf("upstream asked %d times", calls.Load())
			}
			if len(got.Authorities) != 1 {
				t.Fatalf("authorities %d", len(got.Authorities))
			}
			soa, ok := got.Authorities[0].Body.(*dnsmessage.SOAResource)
			if !ok || got.Authorities[0].Header.Name.String() != "blocked.example.com." {
				t.Fatalf("authority %v", got.Authorities[0].Header)
			}
			if soa.MinTTL != grants.NXDomainNegativeTTL || got.Authorities[0].Header.TTL != grants.NXDomainNegativeTTL {
				t.Fatalf("negative ttl %d/%d", soa.MinTTL, got.Authorities[0].Header.TTL)
			}
		})
	}
}

func TestNXDomainRuleNonINET(t *testing.T) {
	var calls atomic.Int32
	server := staticServer(t, &calls)
	cfgs := mustStaticRules(t, `{"blocked.example.com": {"nxdomain": true}}`)
	q := staticQuery("a.blocked.example.com.", dnsmessage.TypeA)
	q.Questions[0].Class = dnsmessage.ClassCHAOS
	raw, err := server.processQuery(context.Background(), q, cfgs, netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	if got := unpackStatic(t, raw); got.RCode != dnsmessage.RCodeRefused || calls.Load() != 0 {
		t.Fatalf("rcode %v calls %d", got.RCode, calls.Load())
	}
}

func TestNXDomainRuleDescribe(t *testing.T) {
	var calls atomic.Int32
	server := staticServer(t, &calls)
	cfgs := mustStaticRules(t, `{"blocked.example.com": {"nxdomain": true}}`)
	if k := ruleKind(cfgs[0]["blocked.example.com"]); k != "nxdomain" {
		t.Fatalf("kind %s", k)
	}
	zone, action, _, backend, _, _ := describeMatch(server.GrantParser, cfgs, "a.blocked.example.com.")
	if zone != "blocked.example.com" || action != "nxdomain" || backend != "" {
		t.Fatalf("describe %s %s %q", zone, action, backend)
	}
	m := server.matchRule("a.blocked.example.com.", cfgs)
	if m.rule != "blocked.example.com" || m.kind != "nxdomain" {
		t.Fatalf("match %+v", m)
	}
	rule := ruleFrom(zone, cfgs[0]["blocked.example.com"], "rules")
	if !rule.NXDomain || rule.Kind != "nxdomain" {
		t.Fatalf("rule %+v", rule)
	}
}
