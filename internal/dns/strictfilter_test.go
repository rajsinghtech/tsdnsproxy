package dns

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"golang.org/x/net/dns/dnsmessage"
)

// replyServer answers every upstream query with build's message.
func replyServer(build func(q dnsmessage.Question, resp *dnsmessage.Message)) *Server {
	return &Server{
		GrantParser: grants.NewParser(),
		Logf:        func(string, ...any) {},
		BackendMgr: &mockBackendManager{backend: &mockBackend{queryFunc: func(_ context.Context, raw []byte) ([]byte, error) {
			var q dnsmessage.Message
			if err := q.Unpack(raw); err != nil {
				return nil, err
			}
			resp := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions}
			build(q.Questions[0], &resp)
			return resp.Pack()
		}}},
	}
}

func resolveRule(t *testing.T, s *Server, rules, name string, qtype dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	raw, err := s.processQuery(context.Background(), staticQuery(name, qtype), mustStaticRules(t, rules), netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	return unpackZone(t, raw)
}

func TestExactRule(t *testing.T) {
	cfgs := mustStaticRules(t, `{"a.example.com": {"dns": ["192.0.2.53"], "exact": true}, "example.com": {"dns": ["192.0.2.54"]}, "b.example.net": {"nxdomain": true, "exact": true}}`)
	p := grants.NewParser()
	for name, want := range map[string]string{"A.example.com.": "a.example.com", "x.a.example.com": "example.com", "b.example.net": "b.example.net", "x.b.example.net": ""} {
		if got, _, _ := p.FindBestMatch(name, cfgs); got != want {
			t.Errorf("%s matched %q, want %q", name, got, want)
		}
	}
}

func TestStrictFilter(t *testing.T) {
	s := replyServer(func(q dnsmessage.Question, resp *dnsmessage.Message) {
		switch q.Type {
		case dnsmessage.TypeA:
			resp.Answers = []dnsmessage.Resource{zoneA(q, "198.51.100.5"), zoneA(q, "198.51.100.153")}
		case dnsmessage.TypeAAAA:
			resp.Answers = []dnsmessage.Resource{zoneAAAA(q, "2001:db8::5"), zoneAAAA(q, "2001:db8:1::9")}
		case dnsmessage.TypeHTTPS:
			resp.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60},
				Body: &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName(".")}}}}
		}
		resp.Additionals = []dnsmessage.Resource{zoneA(q, "192.0.2.200")}
	})
	rule := func(extra, allow string) string {
		return `{"example.com": {"dns": ["192.0.2.53"], "allowips": ["` + allow + `"], "strictfilter": true` + extra + `}, "198.51.100.144/28": {"translateid": 2}}`
	}
	for _, tc := range []struct {
		name, rules string
		qtype       dnsmessage.Type
		want        []string
	}{
		{"4via6 A", rule(`, "translateid": 1`, "198.51.100.5/32"), dnsmessage.TypeA, nil},
		{"4via6 AAAA ignores wider CIDR", rule(`, "translateid": 1`, "198.51.100.5/32"), dnsmessage.TypeAAAA, []string{mustVia6(t, 1, "198.51.100.5")}},
		{"4via6 none", rule(`, "translateid": 1`, "198.51.100.16/28"), dnsmessage.TypeA, nil},
		{"authoritative A", rule(`, "translateid": 0`, "198.51.100.5/32"), dnsmessage.TypeA, []string{"198.51.100.5"}},
		{"authoritative AAAA", rule(`, "translateid": 0`, "2001:db8::/48"), dnsmessage.TypeAAAA, []string{"2001:db8::5"}},
		{"forward A", rule("", "198.51.100.5/32"), dnsmessage.TypeA, []string{"198.51.100.5"}},
		{"forward AAAA", rule("", "2001:db8::/48"), dnsmessage.TypeAAAA, []string{"2001:db8::5"}},
		{"forward none", rule("", "198.51.100.16/28"), dnsmessage.TypeA, nil},
		{"forward HTTPS", rule("", "198.51.100.0/24"), dnsmessage.TypeHTTPS, nil},
		{"deny only", `{"example.com": {"dns": ["192.0.2.53"], "denyips": ["198.51.100.144/28", "192.0.2.0/24"], "strictfilter": true}}`, dnsmessage.TypeA, []string{"198.51.100.5"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := resolveRule(t, s, tc.rules, "a.example.com.", tc.qtype)
			raw, _ := resp.Pack()
			wantAddrs(t, raw, tc.want...)
			if len(resp.Additionals) != 0 {
				t.Errorf("additionals kept: %v", resp.Additionals)
			}
			if tc.want == nil && tc.name != "4via6 A" && (len(resp.Answers) != 0 || len(soaRecords(resp.Authorities)) != 1) {
				t.Errorf("want NODATA with SOA, got %v %v", resp.Answers, resp.Authorities)
			}
		})
	}
}

func TestRuleOptionsValidation(t *testing.T) {
	for doc, want := range map[string]string{
		`{"example.com": {"static": {"a": ["192.0.2.1"]}, "exact": true}}`:                             "exact cannot",
		`{"example.com": {"ipnames": {"siteid": 1}, "exact": true}}`:                                   "exact cannot",
		`{"198.51.100.0/24": {"translateid": 1, "exact": true}}`:                                       "exact cannot",
		`{"example.com": {"dns": ["192.0.2.53"], "strictfilter": true}}`:                               "requires allowips",
		`{"example.com": {"nxdomain": true, "strictfilter": true}}`:                                    "strictfilter",
		`{"example.com": {"dns": ["192.0.2.53"], "translateid": 1, "zone": {}, "strictfilter": true}}`: "strictfilter cannot",
	} {
		if _, err := grants.ParseRules([]byte(doc)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", doc, err, want)
		}
	}
}
