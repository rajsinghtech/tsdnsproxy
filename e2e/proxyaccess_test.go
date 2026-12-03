package e2e

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

// proxyAccessChecks runs the proxied-user access rules for -ui-viewers and
// -ui-auditors with the proxy node holding both UI capabilities, as v1.2.0
// required. A proxied user must match on its own groups; the proxy node's
// capabilities must not count. Direct peers still match on capabilities.
// The audit views are Queries, Peers (when served) and Lookup for another
// peer.
func (r *run) proxyAccessChecks(clients map[string]*tsnet.Server, v4 string, aliceDNS []tailcfg.RawMessage) {
	alice := map[string]string{"Tailscale-User-Login": "alice@example.com", "Tailscale-User-Name": "Alice"}
	groups := func(g string) map[string]string {
		m := map[string]string{"X-Tailscale-Groups": g}
		for k, v := range alice {
			m[k] = v
		}
		return m
	}
	aliceCaps := tailcfg.PeerCapMap{capUI: {"{}"}, capAudit: {"{}"}, capDNS: aliceDNS}
	r.tn.SetGrants(
		Grant{Srcs: []string{"alice"}, Caps: aliceCaps},
		Grant{Srcs: []string{"carol"}, Caps: tailcfg.PeerCapMap{capUI: {"{}"}}},
		Grant{Srcs: []string{"uiproxy"}, Caps: tailcfg.PeerCapMap{capUI: {"{}"}, capAudit: {"{}"}}},
	)
	defer r.setGrants(aliceDNS)
	time.Sleep(grantSettle)

	base := "http://" + v4
	bobIP := ""
	if ps := r.tn.NodeAddrs("bob"); len(ps) > 0 {
		bobIP = ps[0].Addr().String()
	}
	lookupOther := "/api/lookup?" + url.Values{"name": {"static.example"}, "peer": {bobIP}}.Encode()
	auditViews := []string{"/api/queries", "/api/peers", lookupOther}
	// Drop audit views this build does not serve, judged by an auditor.
	var served []string
	for _, p := range auditViews {
		code, _ := HTTPGet(clients["alice"].HTTPClient(), base+p, nil)
		if code == 404 {
			r.na("proxy-access", "PA-"+p, "audit view "+p, "not served by this build (404 for a direct auditor)")
			continue
		}
		served = append(served, p)
	}

	type tc struct {
		id, who string
		hdr     map[string]string
		paths   []string
		allow   bool
		desc    string
	}
	cases := []tc{
		{"P1", "uiproxy", groups("other"), []string{"/api/config"}, false, "proxy node holds the viewer cap, proxied user in no listed group: viewer page"},
		{"P2", "uiproxy", groups("other"), served, false, "proxy node holds the auditor cap, proxied user in no listed group: audit views"},
		{"P3", "uiproxy", groups("dns-viewers"), served, false, "proxy node holds the auditor cap, proxied user only in a viewer group: audit views"},
		{"P4", "uiproxy", groups("dns-viewers"), []string{"/api/config"}, true, "proxied user in a viewer group: viewer page"},
		{"P5", "uiproxy", groups("dns-admins"), append([]string{"/api/config"}, served...), true, "proxied user in an auditor group: viewer page and audit views"},
		{"P6", "alice", nil, append([]string{"/api/config"}, served...), true, "direct peer holding the viewer and auditor caps: viewer page and audit views"},
		{"P7", "carol", nil, []string{"/api/config"}, true, "direct peer holding the viewer cap: viewer page"},
		{"P8", "carol", nil, served, false, "direct peer holding only the viewer cap: audit views"},
	}
	for _, c := range cases {
		got := ""
		pass := true
		for _, p := range c.paths {
			code, body := HTTPGet(clients[c.who].HTTPClient(), base+p, c.hdr)
			ok := code == 200
			note := ""
			if p == "/api/peers" && !c.allow && code == 200 {
				// The Peers view is shared: a non-auditor gets only its own
				// entry, without raw capmap JSON.
				ok = !r.peersScoped(body, c.who)
				note = map[bool]string{true: "(self only)", false: "(LEAK)"}[!ok]
			}
			if ok != c.allow {
				pass = false
			}
			got += fmt.Sprintf("%s=%d%s ", shortPath(p), code, note)
		}
		want := "403 on each"
		if c.allow {
			want = "200 on each"
		}
		r.rec("proxy-access", c.id, c.desc+" ("+c.who+")", want, got, pass)
	}
}

func shortPath(p string) string {
	if u, err := url.Parse(p); err == nil && u.RawQuery != "" {
		return u.Path + "?peer=other"
	}
	return p
}

// peersScoped reports whether a /api/peers body seen by who holds only who's
// own entry and no raw capmap JSON.
func (r *run) peersScoped(body, who string) bool {
	var doc struct {
		Scope string `json:"scope"`
	}
	_ = json.Unmarshal([]byte(body), &doc)
	if doc.Scope == "any" || strings.Contains(body, rawCapMarker) {
		return false
	}
	for _, h := range []string{"alice", "bob", "carol", "uiproxy"} {
		if h == who {
			continue
		}
		for _, p := range r.tn.NodeAddrs(h) {
			if strings.Contains(body, `"`+p.Addr().String()+`"`) {
				return false
			}
		}
	}
	return true
}
