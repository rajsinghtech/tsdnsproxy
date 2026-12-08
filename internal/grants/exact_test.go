package grants

import (
	"strings"
	"testing"
)

func TestExactMatch(t *testing.T) {
	p := NewParser()
	deny := GrantConfig{"example.com": {DNS: []string{"direct://127.0.0.1:9"}}}
	allow := GrantConfig{
		"example.com":     {DNS: []string{"10.0.0.53"}, Exact: true},
		"www.example.com": {DNS: []string{"10.0.0.53"}, Exact: true},
	}

	tests := []struct {
		name    string
		query   string
		grants  []GrantConfig
		wantKey string
		wantDNS string
	}{
		{name: "exact beats suffix on apex", query: "example.com", grants: []GrantConfig{deny, allow}, wantKey: "example.com", wantDNS: "10.0.0.53"},
		{name: "exact beats suffix in either order", query: "Example.Com.", grants: []GrantConfig{allow, deny}, wantKey: "example.com", wantDNS: "10.0.0.53"},
		{name: "exact on longer key", query: "www.example.com", grants: []GrantConfig{deny, allow}, wantKey: "www.example.com", wantDNS: "10.0.0.53"},
		{name: "subdomain falls to suffix", query: "api.example.com", grants: []GrantConfig{allow, deny}, wantKey: "example.com", wantDNS: "direct://127.0.0.1:9"},
		{name: "child of exact falls to suffix", query: "a.www.example.com", grants: []GrantConfig{allow, deny}, wantKey: "example.com", wantDNS: "direct://127.0.0.1:9"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key, grant, found := p.FindBestMatch(tc.query, tc.grants)
			if !found || key != tc.wantKey || len(grant.DNS) != 1 || grant.DNS[0] != tc.wantDNS {
				t.Fatalf("FindBestMatch(%q) = %q %v, %v; want %q [%s]", tc.query, key, grant.DNS, found, tc.wantKey, tc.wantDNS)
			}
		})
	}

	if _, _, found := p.FindBestMatch("api.example.com", []GrantConfig{allow}); found {
		t.Fatal("exact rule matched a name under its key")
	}
}

func TestSuffixMatchUnchanged(t *testing.T) {
	p := NewParser()
	cfg := GrantConfig{
		"example.com":     {DNS: []string{"10.0.0.1"}},
		"api.example.com": {DNS: []string{"10.0.0.2"}},
	}
	tests := []struct {
		query string
		want  string
	}{
		{query: "example.com", want: "example.com"},
		{query: "www.example.com", want: "example.com"},
		{query: "a.b.example.com", want: "example.com"},
		{query: "api.example.com", want: "api.example.com"},
		{query: "v1.api.example.com", want: "api.example.com"},
	}
	for _, tc := range tests {
		got, _, found := p.FindBestMatch(tc.query, []GrantConfig{cfg})
		if !found || got != tc.want {
			t.Fatalf("FindBestMatch(%q) = %q, %v; want %q", tc.query, got, found, tc.want)
		}
	}
	got, _, found := p.FindBestMatch("example.com", []GrantConfig{{"example.com": {DNS: []string{"10.0.0.3"}, Exact: true}}, cfg})
	if !found || got != "example.com" {
		t.Fatalf("FindBestMatch(example.com) = %q, %v", got, found)
	}
	if _, _, found := p.FindBestMatch("www.example.com", []GrantConfig{{"example.com": {DNS: []string{"10.0.0.3"}, Exact: true}}}); found {
		t.Fatal("exact rule matched a child")
	}
}

func TestExactValidation(t *testing.T) {
	cfg, err := ParseRules([]byte(`{"example.com":{"dns":["10.0.0.53"],"exact":true}}`))
	if err != nil {
		t.Fatalf("ParseRules: %v", err)
	}
	if !cfg["example.com"].Exact {
		t.Fatal("exact not decoded")
	}

	bad := []struct {
		name string
		body string
		want string
	}{
		{name: "cidr", body: `{"10.0.0.0/8":{"translateid":1,"exact":true}}`, want: "exact cannot use CIDR"},
		{name: "static", body: `{"app.example.com":{"static":{"a":["192.0.2.10"]},"exact":true}}`, want: "combined with static"},
		{name: "ipnames", body: `{"ip.example.com":{"ipnames":{"siteid":1},"exact":true}}`, want: "combined with ipnames"},
		{name: "zone", body: `{"example.internal":{"dns":["10.0.0.53"],"translateid":1,"zone":{},"exact":true}}`, want: "combined with zone"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseRules([]byte(tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want substring %q", err, tc.want)
			}
		})
	}
}
