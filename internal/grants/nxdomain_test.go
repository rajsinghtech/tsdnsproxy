package grants

import (
	"strings"
	"testing"
)

func TestParseRulesNXDomain(t *testing.T) {
	cfg, err := ParseRules([]byte(`{
		// blocked subtree
		"Blocked.Example.Com.": {"nxdomain": true},
		"keep.blocked.example.com": {"dns": ["10.0.0.53:53"]}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	g, ok := cfg["blocked.example.com"]
	if !ok || !g.NXDomain {
		t.Fatalf("rule %+v ok %v", g, ok)
	}
	p := NewParser()
	for _, tc := range []struct {
		q, want string
	}{
		{"blocked.example.com", "blocked.example.com"},
		{"a.blocked.example.com.", "blocked.example.com"},
		{"a.b.blocked.example.com", "blocked.example.com"},
		{"keep.blocked.example.com", "keep.blocked.example.com"},
		{"x.keep.blocked.example.com", "keep.blocked.example.com"},
	} {
		got, _, found := p.FindBestMatch(tc.q, []GrantConfig{cfg})
		if !found || got != tc.want {
			t.Errorf("%s matched %q found %v, want %s", tc.q, got, found, tc.want)
		}
	}
	if _, _, found := p.FindBestMatch("other.example.com", []GrantConfig{cfg}); found {
		t.Error("sibling matched the nxdomain rule")
	}
}

func TestParseRulesNXDomainRejects(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
	}{
		{"dns", `{"example.com":{"nxdomain":true,"dns":["10.0.0.53:53"]}}`, "combined with dns"},
		{"rewrite", `{"example.com":{"nxdomain":true,"rewrite":"example.net"}}`, "combined with rewrite"},
		{"translateid", `{"example.com":{"nxdomain":true,"translateid":-1}}`, "combined with translateid"},
		{"allowips", `{"example.com":{"nxdomain":true,"allowips":["10.0.0.0/8"]}}`, "combined with allowips"},
		{"denyips", `{"example.com":{"nxdomain":true,"denyips":["10.0.0.0/8"]}}`, "combined with denyips"},
		{"ipnames", `{"example.com":{"nxdomain":true,"ipnames":{"siteid":1}}}`, "combined with ipnames"},
		{"static", `{"example.com":{"nxdomain":true,"static":{"a":["192.0.2.1"]}}}`, "combined with static"},
		{"zone", `{"example.com":{"nxdomain":true,"zone":{}}}`, "combined with zone"},
		{"service", `{"example.com":{"nxdomain":true,"service":"svc:app"}}`, "combined with service"},
		{"addrs", `{"example.com":{"nxdomain":true,"addrs":["192.0.2.1"]}}`, "combined with addrs"},
		{"ttl", `{"example.com":{"nxdomain":true,"ttl":30}}`, "combined with ttl"},
		{"timeout", `{"example.com":{"nxdomain":true,"timeout":"1s"}}`, "combined with timeout"},
		{"retries", `{"example.com":{"nxdomain":true,"retries":1}}`, "combined with retries"},
		{"several", `{"example.com":{"nxdomain":true,"dns":["10.0.0.53"],"timeout":"1s"}}`, "dns, timeout"},
		{"cidr", `{"10.0.0.0/8":{"nxdomain":true}}`, "CIDR"},
		{"wildcard", `{"*.example.com":{"nxdomain":true}}`, "wildcard"},
		{"false is empty", `{"example.com":{"nxdomain":false}}`, "empty grant"},
		{"not bool", `{"example.com":{"nxdomain":"yes"}}`, "parse rules"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseRules([]byte(tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
		})
	}
}

func TestApplyRulesNXDomainOverriddenByGrant(t *testing.T) {
	file, err := ParseRules([]byte(`{"blocked.example.com":{"nxdomain":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	acl := []GrantConfig{{"blocked.example.com": {DNS: []string{"10.0.0.53:53"}}}}
	_, g, ok := NewParser().FindBestMatch("a.blocked.example.com", ApplyRules(file, acl, false))
	if !ok || g.NXDomain || len(g.DNS) != 1 {
		t.Fatalf("grant with the same key should replace the file rule, got %+v", g)
	}
	_, g, ok = NewParser().FindBestMatch("a.blocked.example.com", ApplyRules(file, acl, true))
	if !ok || !g.NXDomain {
		t.Fatalf("rules-only should keep the file rule, got %+v", g)
	}
}

func TestParseRulesNXDomainReason(t *testing.T) {
	cfg, err := ParseRules([]byte(`{
		"ads.example.com": {"nxdomain": true, "reason": "Ads are blocked; see https://wiki.example.com/dns"},
		"blocked.example.com": {"nxdomain": true, "priority": 2}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg["ads.example.com"].Reason; got != "Ads are blocked; see https://wiki.example.com/dns" {
		t.Fatalf("reason %q", got)
	}
	if got := cfg["blocked.example.com"].Reason; got != "" {
		t.Fatalf("reason without one set %q", got)
	}
	if _, err := ParseRules([]byte(`{"example.com":{"nxdomain":true,"reason":"` + strings.Repeat("é", MaxReasonLen/2) + `"}}`)); err != nil {
		t.Fatalf("reason of exactly %d bytes: %v", MaxReasonLen, err)
	}
}

func TestParseRulesNXDomainReasonRejects(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
	}{
		{"without nxdomain", `{"example.com":{"dns":["198.51.100.5:53"],"reason":"no"}}`, "reason requires nxdomain"},
		{"alone", `{"example.com":{"reason":"no"}}`, "reason requires nxdomain"},
		{"nxdomain false", `{"example.com":{"nxdomain":false,"reason":"no"}}`, "reason requires nxdomain"},
		{"too long", `{"example.com":{"nxdomain":true,"reason":"` + strings.Repeat("a", MaxReasonLen+1) + `"}}`, "longer than 200 bytes"},
		{"newline", `{"example.com":{"nxdomain":true,"reason":"line\nbreak"}}`, "non-printing"},
		{"tab", `{"example.com":{"nxdomain":true,"reason":"a\tb"}}`, "non-printing"},
		{"nul", `{"example.com":{"nxdomain":true,"reason":"a\u0000b"}}`, "non-printing"},
		{"bidi override", `{"example.com":{"nxdomain":true,"reason":"a\u202eb"}}`, "non-printing"},
		{"padded", `{"example.com":{"nxdomain":true,"reason":" padded "}}`, "leading or trailing space"},
		{"not string", `{"example.com":{"nxdomain":true,"reason":5}}`, "parse rules"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseRules([]byte(tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
		})
	}
}

func TestParseGrantsDropsBadReason(t *testing.T) {
	captureWarnings(t)
	cfgs := parseGrantJSON(t, `{
		"ok.example.com": {"nxdomain": true, "reason": "Blocked by security"},
		"bad.example.com": {"dns": ["198.51.100.5:53"], "reason": "not a block"}
	}`)
	if len(cfgs) != 1 {
		t.Fatalf("grants %d", len(cfgs))
	}
	if g, ok := cfgs[0]["ok.example.com"]; !ok || g.Reason != "Blocked by security" {
		t.Fatalf("ok rule %+v %v", g, ok)
	}
	if _, ok := cfgs[0]["bad.example.com"]; ok {
		t.Fatal("reason on a forward rule was kept")
	}
}
