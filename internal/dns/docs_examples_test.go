package dns

import (
	"context"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/net/tsaddr"
)

// The tests in this file pin the worked examples in docs/4via6.md.
// Update the guide when one of them changes.

func TestDocsVia6Addresses(t *testing.T) {
	for _, tc := range []struct {
		site uint32
		ip   string
		want string
	}{
		{1, "10.0.0.1", "fd7a:115c:a1e0:b1a:0:1:a00:1"},
		{1, "10.1.2.3", "fd7a:115c:a1e0:b1a:0:1:a01:203"},
		{7, "10.1.2.3", "fd7a:115c:a1e0:b1a:0:7:a01:203"},
		{10, "10.0.0.0", "fd7a:115c:a1e0:b1a:0:a:a00:0"},
		{300, "192.168.1.0", "fd7a:115c:a1e0:b1a:0:12c:c0a8:100"},
		{65535, "10.0.0.1", "fd7a:115c:a1e0:b1a:0:ffff:a00:1"},
		{0, "10.0.0.1", "fd7a:115c:a1e0:b1a::a00:1"},
	} {
		if got := mustVia6(t, tc.site, tc.ip); got != tc.want {
			t.Errorf("site %d %s = %s, want %s", tc.site, tc.ip, got, tc.want)
		}
	}
}

func TestDocsVia6Routes(t *testing.T) {
	for _, tc := range []struct {
		v4   string
		want string
	}{
		{"0.0.0.0/0", "fd7a:115c:a1e0:b1a:0:1::/96"},
		{"10.0.0.0/8", "fd7a:115c:a1e0:b1a:0:1:a00:0/104"},
		{"172.16.0.0/12", "fd7a:115c:a1e0:b1a:0:1:ac10:0/108"},
		{"10.1.0.0/16", "fd7a:115c:a1e0:b1a:0:1:a01:0/112"},
		{"10.1.2.0/24", "fd7a:115c:a1e0:b1a:0:1:a01:200/120"},
		{"10.0.0.1/32", "fd7a:115c:a1e0:b1a:0:1:a00:1/128"},
		// Host bits are not masked.
		{"10.1.2.3/8", "fd7a:115c:a1e0:b1a:0:1:a01:203/104"},
	} {
		got, err := tsaddr.MapVia(1, netip.MustParsePrefix(tc.v4))
		if err != nil {
			t.Fatal(err)
		}
		if got.String() != tc.want {
			t.Errorf("site 1 %s = %s, want %s", tc.v4, got, tc.want)
		}
	}
}

// docsUpstream answers like the LAN resolver in the guide.
func docsUpstream(q dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource, bool) {
	a := map[string][]string{
		"nas.example.internal.":   {"10.1.2.3"},
		"multi.example.internal.": {"10.1.2.3", "10.1.2.4"},
		"lab.example.internal.":   {"172.16.5.5"},
		"web.example.internal.":   {"192.0.2.10"},
		"cgnat.example.internal.": {"100.64.0.9"},
		"far.example.internal.":   {"10.9.0.1"},
	}
	name := q.Name.String()
	switch {
	case name == "missing.example.internal.":
		return dnsmessage.RCodeNameError, nil, false
	case name == "v6only.example.internal." && q.Type == dnsmessage.TypeAAAA:
		return dnsmessage.RCodeSuccess, []dnsmessage.Resource{zoneAAAA(q, "2001:db8::5")}, false
	case q.Type == dnsmessage.TypeA:
		var out []dnsmessage.Resource
		for _, ip := range a[name] {
			out = append(out, zoneA(q, ip))
		}
		return dnsmessage.RCodeSuccess, out, false
	}
	return dnsmessage.RCodeSuccess, nil, false
}

func docsQuery(t *testing.T, s *Server, name string, qtype dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	q := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 1, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name: dnsmessage.MustNewName(name), Type: qtype, Class: dnsmessage.ClassINET,
		}},
	}
	cfgs, err := s.getGrantsForSource(context.Background(), "100.64.0.7:53000")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.processQuery(context.Background(), &q, cfgs, netip.MustParseAddr("100.64.0.7"))
	if err != nil {
		t.Fatalf("%s %v: %v", name, qtype, err)
	}
	return unpackZone(t, raw)
}

func docsServer(t *testing.T, rules func(upstream string) string) *Server {
	t.Helper()
	up := serveZoneDNS(t, docsUpstream)
	s := zoneTestServer(t, []string{up.addr})
	withRules(t, s, rules("direct://"+up.addr))
	return s
}

func wantAnswers(t *testing.T, msg dnsmessage.Message, rcode dnsmessage.RCode, want ...string) {
	t.Helper()
	if msg.RCode != rcode {
		t.Fatalf("%s %v rcode = %v, want %v", msg.Questions[0].Name, msg.Questions[0].Type, msg.RCode, rcode)
	}
	got := answerAddrs(msg)
	if len(got) != len(want) {
		t.Fatalf("%s %v answers = %v, want %v", msg.Questions[0].Name, msg.Questions[0].Type, got, want)
	}
	for i := range want {
		if got[i] != netip.MustParseAddr(want[i]) {
			t.Fatalf("%s %v answers = %v, want %v", msg.Questions[0].Name, msg.Questions[0].Type, got, want)
		}
	}
}

func TestDocsAllowIPs(t *testing.T) {
	const (
		A    = dnsmessage.TypeA
		AAAA = dnsmessage.TypeAAAA
		ok   = dnsmessage.RCodeSuccess
	)
	with := docsServer(t, func(up string) string {
		return `{"example.internal": {"dns": ["` + up + `"], "translateid": 1, "allowips": ["10.0.0.0/8"]}}`
	})
	wantAnswers(t, docsQuery(t, with, "nas.example.internal.", A), ok)
	wantAnswers(t, docsQuery(t, with, "nas.example.internal.", AAAA), ok, "fd7a:115c:a1e0:b1a:0:1:a01:203")
	wantAnswers(t, docsQuery(t, with, "lab.example.internal.", AAAA), ok)
	wantAnswers(t, docsQuery(t, with, "web.example.internal.", A), ok, "192.0.2.10")
	wantAnswers(t, docsQuery(t, with, "web.example.internal.", AAAA), ok)
	wantAnswers(t, docsQuery(t, with, "cgnat.example.internal.", AAAA), ok)

	without := docsServer(t, func(up string) string {
		return `{"example.internal": {"dns": ["` + up + `"], "translateid": 1}}`
	})
	wantAnswers(t, docsQuery(t, without, "lab.example.internal.", AAAA), ok, "fd7a:115c:a1e0:b1a:0:1:ac10:505")
	wantAnswers(t, docsQuery(t, without, "web.example.internal.", AAAA), ok, "fd7a:115c:a1e0:b1a:0:1:c000:20a")
	wantAnswers(t, docsQuery(t, without, "cgnat.example.internal.", AAAA), ok)
}

func TestDocsAuthoritativeDetails(t *testing.T) {
	s := docsServer(t, func(up string) string {
		return `{"example.internal": {"dns": ["` + up + `"], "translateid": 1, "allowips": ["10.0.0.0/8"]}}`
	})
	multi := docsQuery(t, s, "multi.example.internal.", dnsmessage.TypeAAAA)
	wantAnswers(t, multi, dnsmessage.RCodeSuccess, "fd7a:115c:a1e0:b1a:0:1:a01:203", "fd7a:115c:a1e0:b1a:0:1:a01:204")
	if ttl := multi.Answers[0].Header.TTL; ttl != 60 {
		t.Fatalf("ttl = %d, want the upstream 60", ttl)
	}
	wantAnswers(t, docsQuery(t, s, "missing.example.internal.", dnsmessage.TypeAAAA), dnsmessage.RCodeNameError)
	wantAnswers(t, docsQuery(t, s, "missing.example.internal.", dnsmessage.TypeA), dnsmessage.RCodeNameError)
	wantAnswers(t, docsQuery(t, s, "v6only.example.internal.", dnsmessage.TypeAAAA), dnsmessage.RCodeSuccess)
	wantAnswers(t, docsQuery(t, s, "nas.example.internal.", dnsmessage.TypeMX), dnsmessage.RCodeSuccess)

	zero := docsServer(t, func(up string) string {
		return `{"example.internal": {"dns": ["` + up + `"], "translateid": 0}}`
	})
	wantAnswers(t, docsQuery(t, zero, "multi.example.internal.", dnsmessage.TypeA), dnsmessage.RCodeSuccess, "10.1.2.3", "10.1.2.4")
	wantAnswers(t, docsQuery(t, zero, "nas.example.internal.", dnsmessage.TypeAAAA), dnsmessage.RCodeSuccess)
	wantAnswers(t, docsQuery(t, zero, "missing.example.internal.", dnsmessage.TypeA), dnsmessage.RCodeNameError)
	wantAnswers(t, docsQuery(t, zero, "v6only.example.internal.", dnsmessage.TypeAAAA), dnsmessage.RCodeSuccess, "2001:db8::5")
}

func TestDocsCIDRKeys(t *testing.T) {
	cidrs := `, "10.1.0.0/16": {"translateid": 2}, "172.16.0.0/12": {"translateid": 3}}`
	s := docsServer(t, func(up string) string {
		return `{"example.internal": {"dns": ["` + up + `"], "translateid": 1, "allowips": ["10.0.0.0/8"]}` + cidrs
	})
	wantAnswers(t, docsQuery(t, s, "nas.example.internal.", dnsmessage.TypeAAAA), dnsmessage.RCodeSuccess, "fd7a:115c:a1e0:b1a:0:2:a01:203")
	wantAnswers(t, docsQuery(t, s, "lab.example.internal.", dnsmessage.TypeAAAA), dnsmessage.RCodeSuccess, "fd7a:115c:a1e0:b1a:0:3:ac10:505")
	wantAnswers(t, docsQuery(t, s, "far.example.internal.", dnsmessage.TypeAAAA), dnsmessage.RCodeSuccess, "fd7a:115c:a1e0:b1a:0:1:a09:1")

	// CIDR keys are ignored when the domain rule does not translate.
	for _, domain := range []string{`"translateid": 0`, `"translateid": -1`} {
		s := docsServer(t, func(up string) string {
			return `{"example.internal": {"dns": ["` + up + `"], ` + domain + `}` + cidrs
		})
		wantAnswers(t, docsQuery(t, s, "nas.example.internal.", dnsmessage.TypeA), dnsmessage.RCodeSuccess, "10.1.2.3")
	}
}

func TestDocsEncodedNames(t *testing.T) {
	s := zoneTestServer(t, nil)
	withRules(t, s, `{"site.example": {"ipnames": {"siteid": 1, "allowips": ["10.0.0.0/8"]}}}`)
	wantAnswers(t, docsQuery(t, s, "10-1-2-3.site.example.", dnsmessage.TypeA), dnsmessage.RCodeSuccess)
	wantAnswers(t, docsQuery(t, s, "10-1-2-3.site.example.", dnsmessage.TypeAAAA), dnsmessage.RCodeSuccess, "fd7a:115c:a1e0:b1a:0:1:a01:203")
	wantAnswers(t, docsQuery(t, s, "192-0-2-1.site.example.", dnsmessage.TypeAAAA), dnsmessage.RCodeNameError)
	wantAnswers(t, docsQuery(t, s, "10-01-2-3.site.example.", dnsmessage.TypeAAAA), dnsmessage.RCodeNameError)
}
