package ui

import (
	"context"
	"net/http"
	"testing"
)

// A trusted proxy node's own capabilities must never admit the users behind
// it. Only the forwarded groups count for a proxied user, for both lists.
func TestProxyNodeCapabilityIsNotTheUsers(t *testing.T) {
	const (
		proxyIP  = "100.64.0.50"
		directIP = "100.64.0.2"
	)
	whois := tailnetWhoIs(map[string]*Caller{
		proxyIP:  {Tags: []string{"tag:proxy"}, Caps: []string{viewCap, auditCap}, Node: "proxy.example.ts.net"},
		directIP: {Caps: []string{viewCap, auditCap}, Login: "alice@example.com", Node: "laptop.example.ts.net"},
	})
	srv := &Server{
		Viewers:          []string{viewCap, "dns-readers"},
		Auditors:         []string{auditCap, "dns-auditors"},
		TrustedProxyTags: []string{"tag:proxy"},
		WhoIs:            whois,
		Lookup:           func(context.Context, LookupRequest) (Lookup, error) { return Lookup{}, nil },
	}
	h := srv.Handler()
	user := func(groups string) map[string]string {
		return map[string]string{"Tailscale-User-Login": "carol@example.com", "X-Tailscale-Groups": groups}
	}
	lookupOther := "/api/lookup?name=app.example.internal&peer=100.64.0.3"
	for _, tc := range []struct {
		name    string
		remote  string
		headers map[string]string
		paths   []string
		want    int
	}{
		{"proxied user with no listed group, viewer page", proxyIP, user("dns-other"), []string{"/api/config"}, http.StatusForbidden},
		{"proxied user with no listed group, audit pages", proxyIP, user("dns-other"), append(append([]string{}, auditPaths...), lookupOther), http.StatusForbidden},
		{"proxied user with no groups at all", proxyIP, user(""), append([]string{"/api/config"}, auditPaths...), http.StatusForbidden},
		{"proxied user in a viewer group, viewer page", proxyIP, user("dns-readers"), []string{"/api/config"}, http.StatusOK},
		{"proxied user in a viewer group, audit pages", proxyIP, user("dns-readers"), auditPaths, http.StatusForbidden},
		{"proxied user in an auditor group, audit pages", proxyIP, user("dns-auditors"), auditPaths, http.StatusOK},
		{"proxied user in an auditor group, viewer page", proxyIP, user("dns-auditors"), []string{"/api/config"}, http.StatusOK},
		{"direct peer holding the capabilities, viewer page", directIP, nil, []string{"/api/config"}, http.StatusOK},
		{"direct peer holding the capabilities, audit pages", directIP, nil, auditPaths, http.StatusOK},
	} {
		for _, path := range tc.paths {
			if got := callHeaders(h, tc.remote+":9", path, tc.headers).Code; got != tc.want {
				t.Errorf("%s %s: %d, want %d", tc.name, path, got, tc.want)
			}
		}
	}

	// The lookup for another peer is the audit rule: a proxied auditor gets
	// scope any, a proxied viewer is refused.
	srvLookup, _ := lookupServer(&Server{
		Viewers: []string{viewCap, "dns-readers"}, Auditors: []string{auditCap, "dns-auditors"},
		TrustedProxyTags: []string{"tag:proxy"}, WhoIs: whois,
	})
	lh := srvLookup.Handler()
	if got := callHeaders(lh, proxyIP+":9", lookupOther, user("dns-readers")).Code; got != http.StatusForbidden {
		t.Errorf("proxied viewer lookup for another peer: %d, want 403", got)
	}
	res := callHeaders(lh, proxyIP+":9", lookupOther, user("dns-auditors"))
	if res.Code != http.StatusOK || lookupScope(t, res.Code, res.Body.Bytes()) != "any" {
		t.Errorf("proxied auditor lookup for another peer: %d %s", res.Code, res.Body.String())
	}
}
