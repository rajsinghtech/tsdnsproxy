package dns

import (
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestRefuseDefaultUpstream(t *testing.T) {
	nx := serveZoneDNS(t, func(dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource, bool) {
		return dnsmessage.RCodeNameError, nil, false
	})
	down := serveZoneDNS(t, func(dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource, bool) {
		return dnsmessage.RCodeServerFailure, nil, false
	})
	fallback := serveZoneDNS(t, answerFor("192.0.2.7", ""))
	for _, tc := range []struct {
		name, rules string
		want        string
	}{
		{"zone miss", zoneRule(nx.addr, ""), "NXDOMAIN"},
		{"zone down", zoneRule(down.addr, ""), "SERVFAIL"},
		{"zone explicit fallback", zoneRule(nx.addr, fallback.addr), "NOERROR"},
		{"rewrite", `{"example.com": {"rewrite": "example.net"}}`, "REFUSED"},
		{"4via6 rewrite", `{"example.com": {"rewrite": "example.net", "translateid": 1}}`, "REFUSED"},
		{"service", `{"a.example.com": {"service": "svc:app"}}`, "SERVFAIL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			def := serveZoneDNS(t, answerFor("192.0.2.99", ""))
			s := zoneTestServer(t, []string{"direct://" + def.addr})
			withRules(t, s, tc.rules)
			s.RefuseUnmatched, s.RefuseDefaultUpstream = true, true
			if got := rcodeOf(askFrom(t, s, "100.64.0.2", "a.example.com.", dnsmessage.TypeA)); got != tc.want {
				t.Fatalf("rcode = %s, want %s", got, tc.want)
			}
			if n := def.queries.Load(); n != 0 {
				t.Fatalf("default upstream asked %d times", n)
			}
			if tc.name == "zone explicit fallback" {
				return
			}
			// Off by default, and inert in forward mode.
			for _, mode := range [][2]bool{{true, false}, {false, true}} {
				s.RefuseUnmatched, s.RefuseDefaultUpstream = mode[0], mode[1]
				n := def.queries.Load()
				askFrom(t, s, "100.64.0.2", "a.example.com.", dnsmessage.TypeA)
				if def.queries.Load() == n {
					t.Fatalf("refuse=%v flag=%v: default upstream not asked", mode[0], mode[1])
				}
			}
		})
	}
}
