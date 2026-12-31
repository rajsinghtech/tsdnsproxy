//go:build unix

package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"github.com/rajsinghtech/tsdnsproxy/internal/ui"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/ipn"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
)

const (
	e2eCap      = "example.com/cap/dns"
	e2eViewCap  = "example.com/cap/view"
	e2eAuditCap = "example.com/cap/audit"
	e2eProxyTag = "tag:proxy"

	typeA    = dnsmessage.TypeA
	typeAAAA = dnsmessage.TypeAAAA

	defaultAnswer = "203.0.113.1"
	siteAnswer    = "198.51.100.10"
	routedAnswer  = "198.51.100.20"
)

// pinnedFlags sets every behavior flag, so the wiring scenarios do not
// depend on defaults. Later flags in overrides win.
func pinnedFlags(overrides ...string) []string {
	return append([]string{
		"-listen-addrs=tailscale", "-log-level=info", "-log-queries=false",
		"-cap-name=" + e2eCap, "-grants=true", "-unmatched=forward", "-peer-cache-ttl=50ms",
		"-peerapi-acl=enforce", "-last-good-per-rule=true", "-refuse-default-upstream=false",
		"-unknown-env=reject", "-log-unmatched=0", "-refusal-log-interval=1m",
		"-max-inflight=64", "-max-udp-bytes=1232", "-rate-limit=0", "-rate-burst=50", "-metrics-rule-limit=100",
		"-upstream-timeout=5s", "-upstream-retries=1", "-upstream-budget=10s", "-serve-stale=0",
		"-cache-size=512", "-cache-min-ttl=5s", "-cache-max-ttl=1h",
		"-failover-on-rcode=true", "-translate-soa=true", "-validate-replies=true", "-require-whois=true",
		"-normalize-queries=true",
		"-ui-addr=:80", "-ui-history=200", "-ui-viewers=", "-ui-auditors=", "-ui-trusted-proxies=",
		"-ui-proxy-headers=tailscale", "-ui-proxy-login-header=X-Forwarded-User",
		"-ui-proxy-name-header=X-Forwarded-Name", "-ui-proxy-groups-header=X-Forwarded-Groups",
	}, overrides...)
}

func forwarded(group string) map[string]string {
	return map[string]string{"X-Forwarded-User": "user@example.com", "X-Forwarded-Name": "Example User", "X-Forwarded-Groups": group}
}

func staticRule(name, ip string) string {
	return fmt.Sprintf(`%q: {"static": {"a": [%q]}}`, name, ip)
}

func ruleSet(rules ...string) string { return "{" + strings.Join(rules, ",") + "}" }

type e2eEnv struct {
	tn *e2eTailnet
	// alice is an auditor, bob a viewer, and carol holds no capability and
	// may reach only port 80. gateway routes a subnet and is a trusted proxy.
	alice, bob, carol, gateway *testNode
	def, site, failing         *fakeUpstream
}

func (e *e2eEnv) filter(caps ...tailcfg.FilterRule) []tailcfg.FilterRule {
	return append([]tailcfg.FilterRule{allowPorts(e.alice, 53, 80), allowPorts(e.bob, 53, 80),
		allowPorts(e.carol, 80), allowPorts(e.gateway, 53, 80)}, caps...)
}

// TestEndToEnd runs main in child processes on an in-process tailnet and
// checks that its settings reach the DNS server, the status UI and the
// health endpoints.
func TestEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end test")
	}
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	e := &e2eEnv{tn: startE2ETailnet(t)}
	e.gateway = startNode(t, ctx, e.tn.url, "gateway", false)
	e.alice = startNode(t, ctx, e.tn.url, "alice", false)
	e.bob = startNode(t, ctx, e.tn.url, "bob", false)
	e.carol = startNode(t, ctx, e.tn.url, "carol", false)
	e.tn.tag(e.gateway, e2eProxyTag)

	route := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	if _, err := e.gateway.lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{AdvertiseRoutes: route}, AdvertiseRoutesSet: true}); err != nil {
		t.Fatal(err)
	}
	e.tn.control.SetSubnetRoutes(e.gateway.status.Self.PublicKey, route)
	routed := netip.MustParseAddrPort("192.0.2.53:53")
	defer e.gateway.RegisterFallbackTCPHandler(func(_, dst netip.AddrPort) (func(net.Conn), bool) {
		if dst != routed {
			return nil, false
		}
		return func(c net.Conn) { serveUpstream(c, netip.MustParseAddr(routedAnswer).As4()) }, true
	})()

	e.def = startFakeUpstream(t, defaultAnswer, nil)
	e.failing = startFakeUpstream(t, "SERVFAIL", nil)
	e.site = startFakeUpstream(t, "NXDOMAIN", map[string]string{
		"site.example.com": siteAnswer, "target.example.com": siteAnswer, "failover.example.com": siteAnswer,
		"inside.zone.example.com": siteAnswer, "outside.zone.example.com": "203.0.113.10",
		"stray.example.com": "stray:" + siteAnswer,
	})

	// Start every process before checking any, so their startups overlap.
	forward, checkForward := e.startForward(t, ctx)
	refuse, checkRefuse := e.startRefuse(t, ctx)
	plain, checkDefaults := e.startDefaults(t, ctx)
	t.Run("forward", checkForward)
	t.Run("refuse", checkRefuse)
	t.Run("defaults", checkDefaults)
	t.Run("shutdown", func(t *testing.T) { stopAll(t, forward, refuse, plain) })
}

// sharedRules are used by every process. Their answers depend on flags.
func (e *e2eEnv) sharedRules() []string {
	return []string{
		fmt.Sprintf(`"site.example.com": {"dns": [%q], "translateid": 1, "allowips": ["198.51.100.0/24"]}`, e.site.addr),
		fmt.Sprintf(`"failover.example.com": {"dns": [%q, %q]}`, e.failing.addr, e.site.addr),
		fmt.Sprintf(`"stray.example.com": {"dns": [%q], "translateid": 1, "allowips": ["198.51.100.0/24"]}`, e.site.addr),
		`"bare.example.com": {"rewrite": "target.example.com"}`,
	}
}

var lastGoodStart = []string{staticRule("kept.example.com", "203.0.113.31"), staticRule("dropped.example.com", "203.0.113.32")}

// lastGoodUpdate replaces lastGoodStart with a set that breaks
// kept.example.com and removes dropped.example.com. marker.example.com shows
// that the update arrived.
func lastGoodUpdate(t *testing.T, p *e2eProxy, from *testNode, set func(string)) {
	t.Helper()
	set(ruleSet(`"kept.example.com": {"static": {"a": ["invalid"]}}`, staticRule("marker.example.com", "203.0.113.30")))
	p.await(t, from, "marker.example.com", typeA, "203.0.113.30")
	p.want(t, from, "kept.example.com", typeA, "203.0.113.31")
}

func statusQuery(t *testing.T, name string) []byte {
	q := dnsQuery(t, name+".", typeA)
	q[2] |= 2 << 3 // opcode STATUS
	return q
}

func (e *e2eEnv) startForward(t *testing.T, ctx context.Context) (*e2eProxy, func(*testing.T)) {
	const host = "forward"
	path := filepath.Join(t.TempDir(), "rules.json")
	fileRules := func(ip string) string {
		return ruleSet(append(e.sharedRules(),
			staticRule("static.example.com", ip),
			fmt.Sprintf(`"alias.example.com": {"dns": [%q], "rewrite": "target.example.com"}`, e.site.addr),
			fmt.Sprintf(`"zone.example.com": {"dns": [%q], "translateid": 2, "allowips": ["198.51.100.0/24"], "zone": {"fallback": [%q], "timeout": "5s"}}`, e.site.addr, e.def.addr),
			`"blocked.example.com": {"nxdomain": true, "reason": "example reason"}`)...)
	}
	writeRules(t, path, fileRules("203.0.113.40"))

	setGrant := func(rules string) {
		e.tn.setFilter(host, e.filter(
			grantTo(e.alice, map[string]string{e2eCap: rules, e2eAuditCap: "{}"}),
			grantTo(e.bob, map[string]string{e2eCap: ruleSet(staticRule("bob.example.com", "203.0.113.50")), e2eViewCap: "{}"}),
			grantTo(e.gateway, map[string]string{e2eAuditCap: "{}"})))
	}
	setGrant(ruleSet(append(slices.Clone(lastGoodStart), `"routed.example.com": {"dns": ["192.0.2.53:53"], "timeout": "1s", "translateid": 1, "allowips": ["198.51.100.0/24"]}`)...))

	p := spawnProxy(t, ctx, e.tn, host, e.def.addr, nil, pinnedFlags("-rules-file="+path,
		"-ui-viewers="+e2eViewCap+",viewers", "-ui-auditors="+e2eAuditCap+",auditors",
		"-ui-trusted-proxies="+e2eProxyTag+",127.0.0.1/32")...)

	return p, func(t *testing.T) {
		p.waitReady(t, e.tn, host, e.alice, e.bob, e.carol, e.gateway)
		p.connect(t, e.alice, e.bob, e.gateway)
		step := stepper(t)

		step("health", func(t *testing.T) {
			h := p.awaitHealth(t, "grant check", func(h e2eHealth) bool { return h.Cap.Checked })
			if h.Status != "ok" || !h.Ready || !h.Tailscale.Connected || h.Tailscale.Hostname != host ||
				h.Cap.Name != e2eCap || !h.Cap.Granted || h.Rules.Grant != 4 || h.Rules.File != 8 {
				t.Errorf("health = %+v", h)
			}
			p.wantMetric(t, "tsdnsproxy_cap_granted", 1)
			p.wantMetric(t, `tsdnsproxy_rules{source="file"}`, 8)
			p.wantMetric(t, `tsdnsproxy_config_info{grants_enabled="true",refuse_unmatched="false"}`, 1)
			p.wantMetric(t, "tsdnsproxy_max_inflight", 64)
			p.wantMetric(t, "tsdnsproxy_cache_capacity", 512)
			p.wantMetric(t, "tsdnsproxy_tailnet_route_all", 1)
			p.wantMetric(t, "tsdnsproxy_tailnet_accepted_routes", 1)
		})

		step("listeners", func(t *testing.T) {
			p.want(t, e.alice, "static.example.com", typeA, "203.0.113.40")
			q := dnsQuery(t, "static.example.com.", typeA)
			expect(t, "udp6", summarize(udpAsk(ctx, e.alice, p.v6, q)), "203.0.113.40")
			expect(t, "tcp4", summarize(tcpAsk(ctx, e.alice, p.v4, q)), "203.0.113.40")
			expect(t, "tcp6", summarize(tcpAsk(ctx, e.alice, p.v6, q)), "203.0.113.40")
			expect(t, "peerapi", p.peerAPI(t, e.alice, "static.example.com"), "203.0.113.40")
			expect(t, "peerapi without port 53", p.peerAPI(t, e.carol, "static.example.com"), "REFUSED")
			p.wantMetric(t, `tsdnsproxy_peerapi_acl_checks_total{mode="enforce",result="denied"}`, 1)
		})

		step("answers", func(t *testing.T) {
			p.want(t, e.alice, "app.site.example.com", typeAAAA, via6(t, 1, siteAnswer))
			p.want(t, e.alice, "app.site.example.com", typeA, "NODATA+SOA")
			p.want(t, e.alice, "stray.example.com", typeAAAA, "NODATA")
			p.want(t, e.alice, "inside.zone.example.com", typeAAAA, via6(t, 2, siteAnswer))
			p.want(t, e.alice, "outside.zone.example.com", typeA, "203.0.113.10")
			p.want(t, e.alice, "missing.zone.example.com", typeA, defaultAnswer)
			p.want(t, e.alice, "app.alias.example.com", typeA, siteAnswer)
			if e.site.count("app.target.example.com") == 0 {
				t.Error("rewritten name was not asked upstream")
			}
			p.want(t, e.alice, "blocked.example.com", typeA, "NXDOMAIN")
			p.want(t, e.alice, "failover.example.com", typeA, siteAnswer)
			expect(t, "status opcode", summarize(udpAsk(ctx, e.alice, p.v4, statusQuery(t, "opcode.example.com"))), "NOTIMP")
			p.want(t, e.alice, "other.example.com", typeA, defaultAnswer)
			p.want(t, e.alice, "other.example.com", typeA, defaultAnswer)
			if n := e.def.count("other.example.com"); n != 1 {
				t.Errorf("default upstream asked %d times, want 1", n)
			}
		})

		step("grants", func(t *testing.T) {
			p.await(t, e.alice, "app.routed.example.com", typeAAAA, via6(t, 1, routedAnswer))
			p.want(t, e.bob, "app.routed.example.com", typeA, defaultAnswer)
			p.want(t, e.bob, "bob.example.com", typeA, "203.0.113.50")
			p.want(t, e.gateway, "bob.example.com", typeA, defaultAnswer)
		})

		step("ui access", func(t *testing.T) {
			local := func(h map[string]string) uiClient { return uiClient{ctx, hostClient, p.httpURL, h} }
			for _, c := range []struct {
				name        string
				u           uiClient
				view, audit int
			}{
				{"auditor", p.ui(e.alice, nil), 200, 200},
				{"viewer", p.ui(e.bob, nil), 200, 403},
				{"viewer with forged headers", p.ui(e.bob, forwarded("auditors")), 200, 403},
				{"no capability", p.ui(e.carol, nil), 403, 403},
				{"no capability with forged headers", p.ui(e.carol, forwarded("auditors")), 403, 403},
				{"tag proxy, auditor group", p.ui(e.gateway, forwarded("auditors")), 200, 200},
				{"tag proxy, viewer group", p.ui(e.gateway, forwarded("viewers")), 200, 403},
				{"tag proxy, other group", p.ui(e.gateway, forwarded("others")), 403, 403},
				{"tag proxy, no headers", p.ui(e.gateway, nil), 403, 403},
				{"cidr proxy, auditor group", local(forwarded("auditors")), 200, 200},
				{"cidr proxy, viewer group", local(forwarded("viewers")), 200, 403},
				{"cidr proxy, no headers", local(nil), 403, 403},
			} {
				t.Run(c.name, func(t *testing.T) {
					c.u.get(t, "/api/config", c.view)
					c.u.get(t, "/api/blocked", c.view)
					c.u.get(t, "/api/queries", c.audit)
					c.u.get(t, "/api/unmatched", c.audit)
				})
			}
			p.ui(e.bob, nil).get(t, "/api/lookup?name=kept.example.com&peer="+e.alice.ip.String(), http.StatusForbidden)
			local(nil).get(t, "/healthz", http.StatusOK)
		})

		step("ui content", func(t *testing.T) {
			auditor, viewer := p.ui(e.alice, nil), p.ui(e.bob, nil)
			snap := getJSON[ui.Snapshot](t, auditor, "/api/config")
			if snap.CapName != e2eCap || snap.RefuseUnmatched || snap.HistoryLimit != 200 || len(snap.Listeners) != 4 ||
				snap.Viewer.Node != nodeName(e.alice) || snap.Viewer.Login != nodeLogin(e.alice) || snap.Viewer.Name == "" ||
				snap.Viewer.GrantedCap != e2eAuditCap {
				t.Errorf("config = %+v", snap)
			}
			v := getJSON[ui.Snapshot](t, p.ui(e.gateway, forwarded("viewers")), "/api/config").Viewer
			if !v.ViaProxy || v.Login != "user@example.com" || v.Name != "Example User" || v.Node != nodeName(e.gateway) {
				t.Errorf("proxied viewer = %+v", v)
			}

			blocked := getJSON[struct{ Domains []ui.BlockedDomain }](t, viewer, "/api/blocked").Domains
			if len(blocked) != 1 || blocked[0].Domain != "blocked.example.com" || blocked[0].Reason != "example reason" {
				t.Errorf("blocked = %+v", blocked)
			}

			look := getJSON[ui.Lookup](t, auditor, "/api/lookup?name=bob.example.com&peer="+e.bob.ip.String())
			if !look.Matched || look.Scope != "any" || look.Node != nodeName(e.bob) {
				t.Errorf("lookup = %+v", look)
			}

			poll(t, ctx, "query log and unmatched names", func() error {
				rows := getJSON[struct{ Queries []ui.Query }](t, auditor, "/api/queries").Queries
				has := func(ok func(ui.Query) bool) bool { return slices.ContainsFunc(rows, ok) }
				if !has(func(q ui.Query) bool {
					return q.Name == "app.routed.example.com" && q.PeerIP == e.alice.ip.String() && q.Node == nodeName(e.alice) &&
						q.User == nodeLogin(e.alice) && q.Source == "grant" && q.Action == "4via6"
				}) {
					return fmt.Errorf("no row for alice in %+v", rows)
				}
				if !has(func(q ui.Query) bool {
					return q.Node == nodeName(e.gateway) && slices.Equal(q.Tags, []string{e2eProxyTag})
				}) {
					return fmt.Errorf("no tagged row in %+v", rows)
				}
				names := getJSON[ui.UnmatchedReport](t, auditor, "/api/unmatched").Names
				if !slices.ContainsFunc(names, func(s ui.UnmatchedStat) bool { return s.Name == "other.example.com" }) {
					return fmt.Errorf("unmatched = %+v", names)
				}
				return nil
			})

			type peers struct {
				Scope string
				Peers []ui.Peer
			}
			all := getJSON[peers](t, auditor, "/api/peers")
			if all.Scope != "any" || !slices.ContainsFunc(all.Peers, func(p ui.Peer) bool {
				return p.Node == nodeName(e.bob) && len(p.Caps) == 1 && strings.Contains(p.Caps[0], "bob.example.com")
			}) {
				t.Errorf("auditor peers = %+v", all)
			}
			own := getJSON[peers](t, viewer, "/api/peers")
			if own.Scope != "self" || len(own.Peers) != 1 || own.Peers[0].Node != nodeName(e.bob) || len(own.Peers[0].Caps) != 0 ||
				!slices.ContainsFunc(own.Peers[0].Rules, func(r ui.Rule) bool { return r.Domain == "bob.example.com" }) {
				t.Errorf("viewer peers = %+v", own)
			}
		})

		step("metrics", func(t *testing.T) {
			for _, m := range []string{"tsdnsproxy_queries_total{", "tsdnsproxy_query_duration_seconds_count{",
				"tsdnsproxy_translations_total", "tsdnsproxy_cache_hits_total", "tsdnsproxy_cache_misses_total",
				"tsdnsproxy_upstream_requests_total{", "tsdnsproxy_rule_hits_total{"} {
				p.awaitMetric(t, m)
			}
		})

		step("grant updates", func(t *testing.T) {
			lastGoodUpdate(t, p, e.alice, setGrant)
			p.want(t, e.alice, "dropped.example.com", typeA, defaultAnswer)
			h := p.awaitHealth(t, "grant error", func(h e2eHealth) bool { return h.Rules.GrantErrorPeers == 1 })
			if !strings.Contains(h.Rules.GrantError, "kept.example.com") {
				t.Errorf("grant_error = %q", h.Rules.GrantError)
			}
			p.wantMetric(t, `tsdnsproxy_rules_last_good{source="grant"}`, 1)
			p.awaitMetric(t, `tsdnsproxy_rules_parse_errors_total{source="grant"}`)

			setGrant(ruleSet(staticRule("kept.example.com", "203.0.113.33")))
			p.await(t, e.alice, "kept.example.com", typeA, "203.0.113.33")
			p.want(t, e.alice, "marker.example.com", typeA, defaultAnswer)
			p.awaitHealth(t, "grant error cleared", func(h e2eHealth) bool { return h.Rules.GrantErrorPeers == 0 })
		})

		step("reload", func(t *testing.T) {
			writeRules(t, path, `{"static.example.com": {`)
			p.signal(t, syscall.SIGHUP)
			p.awaitHealth(t, "file error", func(h e2eHealth) bool { return h.Rules.FileError != "" })
			p.want(t, e.alice, "static.example.com", typeA, "203.0.113.40")
			p.awaitMetric(t, `tsdnsproxy_rules_parse_errors_total{source="file"}`)
			p.awaitLog(t, "SIGHUP: rules reload failed")

			writeRules(t, path, fileRules("203.0.113.41"))
			p.signal(t, syscall.SIGHUP)
			p.await(t, e.alice, "static.example.com", typeA, "203.0.113.41")
			p.awaitHealth(t, "file error cleared", func(h e2eHealth) bool { return h.Rules.FileError == "" })
		})
	}
}

// startRefuse covers refuse mode and the opposite setting of each flag
// that startForward checks.
func (e *e2eEnv) startRefuse(t *testing.T, ctx context.Context) (*e2eProxy, func(*testing.T)) {
	const host = "refuse"
	path := filepath.Join(t.TempDir(), "rules.json")
	writeRules(t, path, ruleSet(e.sharedRules()...))
	setGrant := func(rules string) { e.tn.setFilter(host, e.filter(grantTo(e.alice, map[string]string{e2eCap: rules}))) }
	setGrant(ruleSet(lastGoodStart...))

	// One setting comes from the environment to cover that path too.
	flags := slices.DeleteFunc(pinnedFlags("-rules-file="+path, "-refuse-default-upstream=true", "-last-good-per-rule=false",
		"-peerapi-acl=log", "-unknown-env=warn", "-upstream-budget=0", "-failover-on-rcode=false", "-translate-soa=false",
		"-validate-replies=false", "-require-whois=false", "-normalize-queries=false"),
		func(f string) bool { return strings.HasPrefix(f, "-unmatched=") })
	p := spawnProxy(t, ctx, e.tn, host, e.def.addr, []string{"TSDNSPROXY_UNMATCHED=refuse", "TSDNSPROXY_NO_SUCH_SETTING=1"}, flags...)

	return p, func(t *testing.T) {
		p.waitReady(t, e.tn, host, e.alice, e.bob, e.carol)
		p.connect(t, e.alice, e.bob)
		p.want(t, e.alice, "kept.example.com", typeA, "203.0.113.31")
		p.want(t, e.alice, "unlisted.example.com", typeA, "REFUSED")
		p.want(t, e.bob, "kept.example.com", typeA, "REFUSED")
		p.want(t, e.alice, "app.bare.example.com", typeA, "REFUSED")
		if n := e.def.count("unlisted.example.com") + e.def.count("app.target.example.com"); n != 0 {
			t.Errorf("default upstream asked %d times", n)
		}
		p.want(t, e.alice, "app.site.example.com", typeAAAA, via6(t, 1, siteAnswer))
		p.want(t, e.alice, "app.site.example.com", typeA, "NODATA")
		p.want(t, e.alice, "stray.example.com", typeAAAA, via6(t, 1, siteAnswer))
		p.want(t, e.alice, "failover.example.com", typeA, "SERVFAIL")
		expect(t, "status opcode", summarize(udpAsk(ctx, e.alice, p.v4, statusQuery(t, "kept.example.com"))), "203.0.113.31")
		expect(t, "peerapi in log mode", p.peerAPI(t, e.carol, "app.site.example.com"), "NODATA")
		p.wantMetric(t, `tsdnsproxy_peerapi_acl_checks_total{mode="log",result="denied"}`, 1)
		p.wantMetric(t, `tsdnsproxy_config_info{grants_enabled="true",refuse_unmatched="true"}`, 1)

		// With both lists empty anyone may view and nobody may audit.
		p.ui(e.carol, nil).get(t, "/api/config", http.StatusOK)
		p.ui(e.carol, nil).get(t, "/api/queries", http.StatusForbidden)

		lastGoodUpdate(t, p, e.alice, setGrant)
		p.want(t, e.alice, "dropped.example.com", typeA, "203.0.113.32")
	}
}

// startDefaults starts a process with no optional settings and checks the
// behavior a user gets out of the box.
func (e *e2eEnv) startDefaults(t *testing.T, ctx context.Context) (*e2eProxy, func(*testing.T)) {
	const host = "defaults"
	grant := map[string]string{grants.DefaultCapName: ruleSet(append(e.sharedRules(), staticRule("granted.example.com", "203.0.113.60"))...)}
	// bob may reach only port 80 here but holds a grant.
	e.tn.setFilter(host, []tailcfg.FilterRule{allowPorts(e.alice, 53, 80), allowPorts(e.bob, 80), allowPorts(e.carol, 80),
		grantTo(e.alice, grant), grantTo(e.bob, grant)})
	p := spawnProxy(t, ctx, e.tn, host, e.def.addr, nil)
	rejected := spawnProxy(t, ctx, e.tn, "rejected", e.def.addr, []string{"TSDNSPROXY_NO_SUCH_SETTING=1"})

	return p, func(t *testing.T) {
		if code := rejected.wait(t); code != 1 || !strings.Contains(rejected.logs(), "TSDNSPROXY_NO_SUCH_SETTING") {
			t.Errorf("unknown env: exit code %d, want 1 naming the variable", code)
		}
		p.waitReady(t, e.tn, host, e.alice, e.bob, e.carol)
		p.connect(t, e.alice)
		p.want(t, e.alice, "granted.example.com", typeA, "203.0.113.60")
		p.want(t, e.alice, "default.example.com", typeA, defaultAnswer)
		p.want(t, e.alice, "failover.example.com", typeA, siteAnswer)
		p.want(t, e.alice, "app.site.example.com", typeA, "NODATA+SOA")
		p.want(t, e.alice, "stray.example.com", typeAAAA, "NODATA")
		expect(t, "status opcode", summarize(udpAsk(ctx, e.alice, p.v4, statusQuery(t, "granted.example.com"))), "NOTIMP")
		expect(t, "peerapi without port 53", p.peerAPI(t, e.carol, "granted.example.com"), "REFUSED")
		expect(t, "peerapi with only a grant", p.peerAPI(t, e.bob, "granted.example.com"), "203.0.113.60")
		p.wantMetric(t, `tsdnsproxy_peerapi_acl_checks_total{mode="enforce",result="denied"}`, 1)

		snap := getJSON[ui.Snapshot](t, p.ui(e.carol, nil), "/api/config")
		if snap.RefuseUnmatched || snap.Caches.Grants.TTLSec != 60 {
			t.Errorf("refuse_unmatched = %v, grant cache ttl = %ds", snap.RefuseUnmatched, snap.Caches.Grants.TTLSec)
		}
		p.ui(e.carol, nil).get(t, "/api/queries", http.StatusForbidden)
	}
}

// stepper runs dependent subtests in order and stops at the first failure.
func stepper(t *testing.T) func(string, func(*testing.T)) {
	return func(name string, f func(*testing.T)) {
		if !t.Run(name, f) {
			t.FailNow()
		}
	}
}
