package ui

import (
	"net/http"
	"strings"
	"testing"
)

func TestProxyHeaderNames(t *testing.T) {
	const (
		proxyIP = "100.64.0.50"
		otherIP = "100.64.0.3"
	)
	whois := tailnetWhoIs(map[string]*Caller{
		proxyIP: {Tags: []string{"tag:tsdnsproxy"}, Node: "proxy.example.ts.net"},
		otherIP: {Login: "bob@example.com", Node: "bob.example.ts.net"},
	})
	defaults := map[string]string{
		"Tailscale-User-Login": "alice@example.com",
		"Tailscale-User-Name":  "Alice",
		"X-Tailscale-Groups":   "dns-readers",
	}
	caddy := map[string]string{
		"X-Tailscale-Login":  "alice@example.com",
		"X-Tailscale-Name":   "Alice",
		"X-Tailscale-Groups": "dns-readers",
	}
	custom := map[string]string{
		"X-Auth-User":   "alice@example.com",
		"X-Auth-Name":   "Alice",
		"X-Auth-Groups": "dns-readers",
	}
	for _, tc := range []struct {
		name                  string
		login, display, group string
		remote                string
		headers               map[string]string
		want                  int
		wantLogin             string
	}{
		{"default names", "", "", "", proxyIP, defaults, http.StatusOK, "alice@example.com"},
		{"caddy names", "X-Tailscale-Login", "X-Tailscale-Name", "X-Tailscale-Groups", proxyIP, caddy, http.StatusOK, "alice@example.com"},
		{"custom names", "X-Auth-User", "X-Auth-Name", "X-Auth-Groups", proxyIP, custom, http.StatusOK, "alice@example.com"},
		{"default names ignored when caddy is set", "X-Tailscale-Login", "X-Tailscale-Name", "X-Tailscale-Groups", proxyIP, defaults, http.StatusForbidden, ""},
		{"missing login header", "X-Tailscale-Login", "X-Tailscale-Name", "X-Tailscale-Groups", proxyIP, map[string]string{"X-Tailscale-Name": "Alice", "X-Tailscale-Groups": "dns-readers"}, http.StatusForbidden, ""},
		{"empty login header", "X-Tailscale-Login", "X-Tailscale-Name", "X-Tailscale-Groups", proxyIP, map[string]string{"X-Tailscale-Login": " ", "X-Tailscale-Groups": "dns-readers"}, http.StatusForbidden, ""},
		{"untrusted peer sending caddy names", "X-Tailscale-Login", "X-Tailscale-Name", "X-Tailscale-Groups", otherIP, caddy, http.StatusForbidden, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &Server{
				Viewers:          []string{viewCap, "dns-readers"},
				TrustedProxyTags: []string{"tag:tsdnsproxy"},
				LoginHeader:      tc.login,
				NameHeader:       tc.display,
				GroupsHeader:     tc.group,
				WhoIs:            whois,
			}
			res := callHeaders(srv.Handler(), tc.remote+":9", "/api/config", tc.headers)
			if res.Code != tc.want {
				t.Fatalf("status %d, want %d: %s", res.Code, tc.want, res.Body.String())
			}
			if tc.wantLogin != "" && (!strings.Contains(res.Body.String(), tc.wantLogin) || !strings.Contains(res.Body.String(), `"via_proxy":true`)) {
				t.Fatalf("viewer not taken from the headers: %s", res.Body.String())
			}
		})
	}

	// An untrusted peer is a direct viewer: the headers never replace its
	// own identity, even when it may open the page.
	open := &Server{TrustedProxyTags: []string{"tag:tsdnsproxy"}, LoginHeader: "X-Tailscale-Login", WhoIs: whois}
	res := callHeaders(open.Handler(), otherIP+":9", "/api/config", caddy)
	if res.Code != http.StatusOK || strings.Contains(res.Body.String(), "alice@example.com") || !strings.Contains(res.Body.String(), "bob@example.com") {
		t.Fatalf("untrusted peer headers were read: %d %s", res.Code, res.Body.String())
	}
}
