package dns

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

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

// withOPT adds an EDNS0 OPT record to q, as dig +edns sends.
func withOPT(t *testing.T, q *dnsmessage.Message, udp int, do bool) *dnsmessage.Message {
	t.Helper()
	var h dnsmessage.ResourceHeader
	if err := h.SetEDNS0(udp, dnsmessage.RCodeSuccess, do); err != nil {
		t.Fatal(err)
	}
	q.Additionals = append(q.Additionals, dnsmessage.Resource{Header: h, Body: &dnsmessage.OPTResource{}})
	return q
}

// responseOPT returns the only OPT record in msg, or nil when there is none.
func responseOPT(t *testing.T, msg *dnsmessage.Message) *dnsmessage.Resource {
	t.Helper()
	var found *dnsmessage.Resource
	for i := range msg.Additionals {
		if msg.Additionals[i].Header.Type != dnsmessage.TypeOPT {
			continue
		}
		if found != nil {
			t.Fatal("more than one OPT record")
		}
		found = &msg.Additionals[i]
	}
	return found
}

// edeOption returns the info code and extra text of the one Extended DNS
// Error option in opt.
func edeOption(t *testing.T, opt *dnsmessage.Resource) (uint16, string) {
	t.Helper()
	body, ok := opt.Body.(*dnsmessage.OPTResource)
	if !ok {
		t.Fatalf("OPT body %T", opt.Body)
	}
	var edes []dnsmessage.Option
	for _, o := range body.Options {
		if o.Code == optionCodeEDE {
			edes = append(edes, o)
		}
	}
	if len(edes) != 1 {
		t.Fatalf("EDE options %d in %v", len(edes), body.Options)
	}
	data := edes[0].Data
	if len(data) < 2 {
		t.Fatalf("EDE data %x", data)
	}
	return uint16(data[0])<<8 | uint16(data[1]), string(data[2:])
}

func TestNXDomainRuleExtendedError(t *testing.T) {
	cfgs := mustStaticRules(t, `{
		"blocked.example.com": {"nxdomain": true},
		"ads.example.com": {"nxdomain": true, "reason": "Ads are blocked; see https://wiki.example.com/dns-policy"}
	}`)
	for _, tc := range []struct {
		name     string
		qname    string
		opt      bool
		udp      int
		do       bool
		maxUDP   int
		wantText string
		wantUDP  int
	}{
		{name: "no opt", qname: "a.blocked.example.com."},
		{name: "no opt with reason", qname: "ads.example.com."},
		{name: "opt default text", qname: "a.blocked.example.com.", opt: true, udp: 1232, wantText: "Blocked by DNS policy", wantUDP: 1232},
		{name: "opt apex", qname: "blocked.example.com.", opt: true, udp: 4096, wantText: "Blocked by DNS policy", wantUDP: 1232},
		{name: "opt reason", qname: "x.ads.example.com.", opt: true, udp: 1232, wantText: "Ads are blocked; see https://wiki.example.com/dns-policy", wantUDP: 1232},
		{name: "opt do bit", qname: "a.blocked.example.com.", opt: true, udp: 1232, do: true, wantText: "Blocked by DNS policy", wantUDP: 1232},
		{name: "opt small buffer", qname: "a.blocked.example.com.", opt: true, udp: 512, wantText: "Blocked by DNS policy", wantUDP: 512},
		{name: "opt server cap", qname: "a.blocked.example.com.", opt: true, udp: 4096, maxUDP: 2048, wantText: "Blocked by DNS policy", wantUDP: 2048},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := staticServer(t, &calls)
			server.MaxUDP = tc.maxUDP
			q := staticQuery(tc.qname, dnsmessage.TypeA)
			if tc.opt {
				withOPT(t, q, tc.udp, tc.do)
			}
			raw, err := server.processQuery(context.Background(), q, cfgs, netip.Addr{})
			if err != nil {
				t.Fatal(err)
			}
			got := unpackStatic(t, raw)
			if got.RCode != dnsmessage.RCodeNameError || !got.Authoritative || len(got.Answers) != 0 || len(got.Authorities) != 1 {
				t.Fatalf("rcode %v aa %v answers %d authorities %d", got.RCode, got.Authoritative, len(got.Answers), len(got.Authorities))
			}
			if calls.Load() != 0 {
				t.Fatalf("upstream asked %d times", calls.Load())
			}
			opt := responseOPT(t, got)
			if !tc.opt {
				if opt != nil || len(got.Additionals) != 0 {
					t.Fatalf("additionals %v, want none without a client OPT", got.Additionals)
				}
				return
			}
			if opt == nil {
				t.Fatal("no OPT in the response to an EDNS query")
			}
			if opt.Header.Name.String() != "." {
				t.Fatalf("OPT owner %s", opt.Header.Name)
			}
			if int(opt.Header.Class) != tc.wantUDP {
				t.Fatalf("OPT udp size %d, want %d", opt.Header.Class, tc.wantUDP)
			}
			if opt.Header.ExtendedRCode(got.RCode) != dnsmessage.RCodeNameError {
				t.Fatalf("extended rcode %v", opt.Header.ExtendedRCode(got.RCode))
			}
			if opt.Header.DNSSECAllowed() != tc.do {
				t.Fatalf("DO %v, want %v", opt.Header.DNSSECAllowed(), tc.do)
			}
			code, text := edeOption(t, opt)
			if code != 15 {
				t.Fatalf("EDE info code %d, want 15 (Blocked)", code)
			}
			if text != tc.wantText {
				t.Fatalf("EDE text %q, want %q", text, tc.wantText)
			}
		})
	}
}

func TestNXDomainRuleErrorsHaveNoExtendedError(t *testing.T) {
	var calls atomic.Int32
	server := staticServer(t, &calls)
	cfgs := mustStaticRules(t, `{"blocked.example.com": {"nxdomain": true}}`)
	q := withOPT(t, staticQuery("a.blocked.example.com.", dnsmessage.TypeA), 1232, false)
	q.Questions[0].Class = dnsmessage.ClassCHAOS
	raw, err := server.processQuery(context.Background(), q, cfgs, netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	got := unpackStatic(t, raw)
	if got.RCode != dnsmessage.RCodeRefused || len(got.Additionals) != 0 {
		t.Fatalf("rcode %v additionals %v", got.RCode, got.Additionals)
	}
}

// A cached blocked answer carries the EDNS client's OPT, so it must not be
// served to a client that sent no OPT, and the reverse.
func TestNXDomainRuleCacheKeepsEDNSApart(t *testing.T) {
	var calls atomic.Int32
	server := staticServer(t, &calls)
	server.answers = newAnswerCache(16, 0, time.Hour, nil)
	cfgs := mustStaticRules(t, `{"blocked.example.com": {"nxdomain": true, "reason": "Blocked for testing"}}`)
	ask := func(opt bool) (*dnsmessage.Message, cacheResult) {
		t.Helper()
		q := staticQuery("a.blocked.example.com.", dnsmessage.TypeA)
		if opt {
			withOPT(t, q, 1232, false)
		}
		raw, res, err := server.resolveCached(context.Background(), q, cfgs, netip.Addr{})
		if err != nil {
			t.Fatal(err)
		}
		return unpackStatic(t, raw), res
	}
	for _, step := range []struct {
		opt bool
		res cacheResult
	}{
		{true, cacheMiss},
		{false, cacheMiss},
		{true, cacheHit},
		{false, cacheHit},
	} {
		got, res := ask(step.opt)
		if res != step.res {
			t.Fatalf("opt %v cache %v, want %v", step.opt, res, step.res)
		}
		if got.RCode != dnsmessage.RCodeNameError {
			t.Fatalf("rcode %v", got.RCode)
		}
		opt := responseOPT(t, got)
		if !step.opt {
			if opt != nil {
				t.Fatalf("OPT sent to a client without EDNS on cache %v", res)
			}
			continue
		}
		if opt == nil {
			t.Fatalf("no OPT on cache %v", res)
		}
		if code, text := edeOption(t, opt); code != 15 || text != "Blocked for testing" {
			t.Fatalf("EDE %d %q on cache %v", code, text, res)
		}
	}
}
