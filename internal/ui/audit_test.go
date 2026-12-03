package ui

import (
	"context"
	"net/http"
	"net/netip"
	"testing"
)

// auditPaths are the views that show other callers: raw grants, queries,
// and access.
var auditPaths = []string{"/api/queries", "/api/lookup?name=app.example.internal&peer=100.64.0.9"}

func TestAuditViewsFailClosed(t *testing.T) {
	const proxyIP = "100.64.0.50"
	whois := tailnetWhoIs(map[string]*Caller{
		"100.64.0.2": {Caps: []string{viewCap, auditCap}, Login: "alice@example.com", Node: "laptop"},
		proxyIP:      {Tags: []string{"tag:proxy"}, Caps: []string{viewCap, auditCap}, Node: "proxy"},
	})
	cidrs := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	user := map[string]string{"Tailscale-User-Login": "alice@example.com", "X-Tailscale-Groups": "dns-admins"}

	viewers := []struct {
		name string
		do   func(h http.Handler, path string) int
	}{
		{"direct", func(h http.Handler, path string) int { return call(h, "100.64.0.2:9", path).Code }},
		{"tag proxy", func(h http.Handler, path string) int { return callHeaders(h, proxyIP+":9", path, user).Code }},
		{"cidr proxy", func(h http.Handler, path string) int { return callLocal(h, "10.0.0.5:9", path, user).Code }},
	}
	lookup := func(context.Context, LookupRequest) (Lookup, error) { return Lookup{}, nil }
	closed := &Server{Viewers: []string{viewCap, "dns-admins"}, WhoIs: whois, Lookup: lookup, TrustedProxyTags: []string{"tag:proxy"}, TrustedProxyCIDRs: cidrs}
	for _, v := range viewers {
		h := closed.Handler()
		if code := v.do(h, "/api/config"); code != http.StatusOK {
			t.Fatalf("%s: config %d, want the view rule to still apply", v.name, code)
		}
		for _, path := range auditPaths {
			if code := v.do(h, path); code != http.StatusForbidden {
				t.Errorf("%s %s with no audit rule: %d, want 403", v.name, path, code)
			}
		}
	}

	open := &Server{
		Viewers:  []string{viewCap},
		Auditors: []string{auditCap, "dns-admins"},
		WhoIs:    whois, Lookup: lookup, TrustedProxyTags: []string{"tag:proxy"}, TrustedProxyCIDRs: cidrs,
	}
	for _, v := range viewers {
		h := open.Handler()
		for _, path := range auditPaths {
			if code := v.do(h, path); code != http.StatusOK {
				t.Errorf("%s %s with an audit rule: %d, want 200", v.name, path, code)
			}
		}
	}
}
