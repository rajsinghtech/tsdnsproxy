package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"github.com/rajsinghtech/tsdnsproxy/internal/metrics"
	"golang.org/x/net/dns/dnsmessage"
)

func TestRuleMetrics(t *testing.T) {
	backend := &mockBackend{queryFunc: func(ctx context.Context, query []byte) ([]byte, error) {
		var q dnsmessage.Message
		if err := q.Unpack(query); err != nil {
			return nil, err
		}
		name := q.Questions[0].Name.String()
		switch {
		case strings.HasPrefix(name, "missing."):
			return packedNXDOMAIN(q.ID, name, 60, 60), nil
		case strings.HasPrefix(name, "down."):
			return nil, errors.New("upstream down")
		default:
			return packedA(q.ID, name, 60, [4]byte{192, 0, 2, 1}), nil
		}
	}}
	server := serverWithGrants(t, []grants.GrantConfig{{
		"example.internal": {DNS: []string{"10.0.0.53:53"}},
		"zone.example.com": {DNS: []string{"10.0.0.53:53"}, Zone: &grants.ZoneConfig{}},
	}}, backend)
	m := metrics.New(metrics.Options{})
	server.Metrics = m

	ask := func(ip net.IP, name string) {
		pc := &mockPacketConn{}
		server.handleQuery(context.Background(), pc, &net.UDPAddr{IP: ip, Port: 5353}, packQuestion(t, 1, name, dnsmessage.TypeA), "udp")
	}
	alice := net.IPv4(100, 64, 0, 1)
	bob := net.IPv4(100, 64, 0, 2)
	ask(alice, "app.example.internal.")
	ask(alice, "missing.example.internal.")
	ask(bob, "down.example.internal.")
	ask(bob, "www.example.com.")
	ask(bob, "host.zone.example.com.")

	body := metricText(t, m)
	for _, want := range []string{
		`tsdnsproxy_rule_hits_total{kind="forward",rule="example.internal"} 3`,
		`tsdnsproxy_rule_nxdomain_total{kind="forward",rule="example.internal"} 1`,
		`tsdnsproxy_rule_upstream_errors_total{kind="forward",rule="example.internal"} 1`,
		`tsdnsproxy_rule_upstream_duration_seconds_count{kind="forward",rule="example.internal"} 3`,
		`tsdnsproxy_rule_hits_total{kind="default",rule="default"} 1`,
		`tsdnsproxy_rule_hits_total{kind="zone",rule="zone.example.com"} 1`,
		"tsdnsproxy_callers 2",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s\n%s", want, body)
		}
	}

	// Status UI lookups call processQuery without a rule and are not counted.
	msg := &dnsmessage.Message{Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName("app.example.internal."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	}}}
	if _, err := server.processQuery(context.Background(), msg, server.serverGrants, netip.MustParseAddr("100.64.0.1")); err != nil {
		t.Fatal(err)
	}
	if body := metricText(t, m); !strings.Contains(body, `tsdnsproxy_rule_upstream_duration_seconds_count{kind="forward",rule="example.internal"} 3`) {
		t.Fatalf("lookup was recorded\n%s", body)
	}
}

func TestRuleKind(t *testing.T) {
	for _, tc := range []struct {
		g    grants.DNSGrant
		want string
	}{
		{grants.DNSGrant{}, "forward"},
		{grants.DNSGrant{Rewrite: "example.com"}, "rewrite"},
		{grants.DNSGrant{TranslateID: pint(1)}, "4via6"},
		{grants.DNSGrant{TranslateID: pint(0)}, "authoritative"},
		{grants.DNSGrant{TranslateID: pint(0), Rewrite: "example.com"}, "authoritative"},
		{grants.DNSGrant{TranslateID: pint(-1)}, "forward"},
		{grants.DNSGrant{TranslateID: pint(-1), Rewrite: "example.com"}, "rewrite"},
		{grants.DNSGrant{Static: &grants.StaticConfig{}}, "static"},
		{grants.DNSGrant{Service: "svc:app"}, "service"},
		{grants.DNSGrant{IPNames: &grants.IPNamesConfig{}}, "ipnames"},
		{grants.DNSGrant{Zone: &grants.ZoneConfig{}}, "zone"},
	} {
		if got := ruleKind(tc.g); got != tc.want {
			t.Errorf("ruleKind(%+v) = %q, want %q", tc.g, got, tc.want)
		}
	}
}

func TestRuleKindAgreesAcrossReports(t *testing.T) {
	rules, err := grants.ParseRules([]byte(`{
	  "fwd.example.internal": {"dns": ["10.0.0.1:53"]},
	  "rw.example.ts.net": {"dns": ["10.0.0.1:53"], "rewrite": "example.internal"},
	  "site.example.internal": {"dns": ["10.0.0.1:53"], "translateid": 7},
	  "plain.example.internal": {"dns": ["10.0.0.1:53"], "translateid": 0},
	  "zone.example.com": {"dns": ["10.0.0.1:53"], "translateid": 7, "zone": {}},
	  "app.example.internal": {"static": {"a": ["192.0.2.10"]}},
	  "ip.example": {"ipnames": {"siteid": 1}},
	  "svc.example.internal": {"service": "svc:app"}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	cfgs := []grants.GrantConfig{rules}
	s := &Server{GrantParser: grants.NewParser()}
	for name, want := range map[string]string{
		"a.fwd.example.internal.":   "forward",
		"a.rw.example.ts.net.":      "rewrite",
		"a.site.example.internal.":  "4via6",
		"a.plain.example.internal.": "authoritative",
		"a.zone.example.com.":       "zone",
		"app.example.internal.":     "static",
		"10-0-0-1.ip.example.":      "ipnames",
		"svc.example.internal.":     "service",
	} {
		if got := s.matchRule(name, cfgs).kind; got != want {
			t.Errorf("%s: metrics kind %q, want %q", name, got, want)
		}
		if _, action, _, _, _, _ := describeMatch(s.GrantParser, cfgs, name); action != want {
			t.Errorf("%s: query log action %q, want %q", name, action, want)
		}
	}
}
