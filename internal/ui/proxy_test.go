package ui

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProxyIdentity(t *testing.T) {
	const (
		proxyIP  = "192.0.2.10"
		directIP = "192.0.2.1"
		otherIP  = "192.0.2.2"
		plainIP  = "192.0.2.3"
	)
	var logs []string
	srv := &Server{
		Viewers:          []string{"example.com/cap/dns", "dns-admins"},
		Auditors:         []string{"example.com/cap/dns/audit", "dns-auditors"},
		TrustedProxyTags: []string{"tag:proxy"},
		WhoIs: func(_ context.Context, ip string) (*Caller, error) {
			switch ip {
			case proxyIP:
				return &Caller{Tags: []string{"tag:proxy"}, Node: "proxy.example.ts.net"}, nil
			case directIP:
				return &Caller{Caps: []string{"example.com/cap/dns", "example.com/cap/dns/audit"}, Login: "alice@example.com", Node: "alice.example.ts.net"}, nil
			case otherIP:
				return &Caller{Caps: []string{"example.com/cap/dns"}, Login: "bob@example.com", Node: "bob.example.ts.net"}, nil
			case plainIP:
				return &Caller{Node: "plain.example.ts.net"}, nil
			default:
				return nil, errDenied
			}
		},
		Logf: func(format string, args ...any) {
			logs = append(logs, strings.TrimSpace(strings.ReplaceAll(fmt.Sprintf(format, args...), "\n", " ")))
		},
	}
	h := srv.Handler()

	spoof := callHeaders(h, otherIP+":9", "/api/queries", map[string]string{
		"Tailscale-User-Login": "mallory@example.com",
		"Tailscale-User-Name":  "Mallory",
		"X-Tailscale-Groups":   "dns-admins,dns-auditors",
	})
	if spoof.Code != http.StatusForbidden {
		t.Fatalf("spoofed audit status %d body %s", spoof.Code, spoof.Body.String())
	}
	if strings.Contains(spoof.Body.String(), "mallory") {
		t.Fatalf("spoofed header leaked: %s", spoof.Body.String())
	}
	spoofView := callHeaders(h, otherIP+":9", "/api/config", map[string]string{
		"Tailscale-User-Login": "mallory@example.com",
		"X-Tailscale-Groups":   "dns-admins",
	})
	if spoofView.Code != 200 || strings.Contains(spoofView.Body.String(), "mallory") {
		t.Fatalf("direct viewer followed a spoofed header: %d %s", spoofView.Code, spoofView.Body.String())
	}

	missing := callHeaders(h, proxyIP+":9", "/api/config", nil)
	if missing.Code != http.StatusForbidden {
		t.Fatalf("missing user header %d", missing.Code)
	}

	noGroup := callHeaders(h, proxyIP+":9", "/api/config", map[string]string{
		"Tailscale-User-Login": "alice@example.com",
		"Tailscale-User-Name":  "Alice",
		"X-Tailscale-Groups":   "dns-readers",
	})
	if noGroup.Code != http.StatusForbidden {
		t.Fatalf("group miss %d %s", noGroup.Code, noGroup.Body.String())
	}

	match := callHeaders(h, proxyIP+":9", "/api/config", map[string]string{
		"Tailscale-User-Login": "alice@example.com",
		"Tailscale-User-Name":  "Alice",
		"X-Tailscale-Groups":   "dns-admins",
	})
	if match.Code != 200 || !strings.Contains(match.Body.String(), `"via_proxy":true`) || !strings.Contains(match.Body.String(), "alice@example.com") {
		t.Fatalf("group match %d %s", match.Code, match.Body.String())
	}
	if strings.Contains(match.Body.String(), "mallory") {
		t.Fatal(match.Body.String())
	}

	auditMiss := callHeaders(h, proxyIP+":9", "/api/queries", map[string]string{
		"Tailscale-User-Login": "alice@example.com",
		"X-Tailscale-Groups":   "dns-admins",
	})
	if auditMiss.Code != http.StatusForbidden {
		t.Fatalf("audit group miss %d", auditMiss.Code)
	}
	auditHit := callHeaders(h, proxyIP+":9", "/api/queries", map[string]string{
		"Tailscale-User-Login": "auditor@example.com",
		"Tailscale-User-Name":  "Auditor",
		"X-Tailscale-Groups":   "dns-auditors",
	})
	if auditHit.Code != 200 || !strings.Contains(auditHit.Body.String(), `"via_proxy":true`) || !strings.Contains(auditHit.Body.String(), "auditor@example.com") {
		t.Fatalf("audit group hit %d %s", auditHit.Code, auditHit.Body.String())
	}
	auditorConfig := callHeaders(h, proxyIP+":9", "/api/config", map[string]string{
		"Tailscale-User-Login": "auditor@example.com",
		"X-Tailscale-Groups":   "dns-auditors",
	})
	if auditorConfig.Code != 200 {
		t.Fatalf("audit group could not open the site %d", auditorConfig.Code)
	}

	directCap := call(h, directIP+":9", "/api/config")
	if directCap.Code != 200 {
		t.Fatalf("direct cap %d", directCap.Code)
	}
	directAudit := call(h, directIP+":9", "/api/queries")
	if directAudit.Code != 200 || strings.Contains(directAudit.Body.String(), `"via_proxy":true`) {
		t.Fatalf("direct audit cap %d %s", directAudit.Code, directAudit.Body.String())
	}
	if strings.Contains(directCap.Body.String(), `"via_proxy":true`) {
		t.Fatalf("direct viewer marked via proxy: %s", directCap.Body.String())
	}
	directNoCap := call(h, plainIP+":9", "/api/config")
	if directNoCap.Code != http.StatusForbidden {
		t.Fatalf("direct without cap %d", directNoCap.Code)
	}

	logged := strings.Join(logs, "\n")
	if !strings.Contains(logged, "login=alice@example.com") || !strings.Contains(logged, "via proxy allowed") {
		t.Fatalf("log %q", logged)
	}
	if strings.Contains(logged, "mallory") {
		t.Fatalf("log recorded a spoofed user: %s", logged)
	}
}

func TestTrustedProxyRequiresUserHeader(t *testing.T) {
	const proxyIP = "192.0.2.10"
	srv := &Server{
		TrustedProxyTags: []string{"tag:proxy"},
		WhoIs: func(_ context.Context, ip string) (*Caller, error) {
			switch ip {
			case proxyIP:
				return &Caller{Tags: []string{"tag:proxy"}, Node: "proxy"}, nil
			case "192.0.2.1":
				return &Caller{Login: "alice@example.com", Node: "alice"}, nil
			default:
				return nil, errDenied
			}
		},
	}
	h := srv.Handler()
	if call(h, proxyIP+":9", "/api/config").Code != http.StatusForbidden {
		t.Fatal("proxy without a user header was allowed")
	}
	if callHeaders(h, proxyIP+":9", "/api/config", map[string]string{"X-User": "alice@example.com"}).Code != http.StatusForbidden {
		t.Fatal("a custom user header was read")
	}
	ok := callHeaders(h, proxyIP+":9", "/api/config", map[string]string{
		"Tailscale-User-Login": "alice@example.com",
		"Tailscale-User-Name":  "Alice",
		"X-Tailscale-Groups":   "dns-admins",
	})
	if ok.Code != 200 || !strings.Contains(ok.Body.String(), `"via_proxy":true`) || !strings.Contains(ok.Body.String(), "alice@example.com") {
		t.Fatalf("proxy headers %d %s", ok.Code, ok.Body.String())
	}
	direct := callHeaders(h, "192.0.2.1:9", "/api/config", map[string]string{
		"Tailscale-User-Login": "mallory@example.com",
	})
	if direct.Code != 200 || strings.Contains(direct.Body.String(), "mallory") || !strings.Contains(direct.Body.String(), "alice@example.com") {
		t.Fatalf("direct %d %s", direct.Code, direct.Body.String())
	}
}

func TestGroupsWithoutProxyDenyDirectViewers(t *testing.T) {
	srv := &Server{
		Viewers: []string{"dns-admins"},
		WhoIs: func(_ context.Context, ip string) (*Caller, error) {
			if ip == "192.0.2.3" {
				return &Caller{Node: "plain.example.ts.net", Login: "plain@example.com"}, nil
			}
			return nil, errDenied
		},
	}
	if code := callHeaders(srv.Handler(), "192.0.2.3:9", "/api/config", map[string]string{
		"Tailscale-User-Login": "alice@example.com",
		"X-Tailscale-Groups":   "dns-admins",
	}).Code; code != http.StatusForbidden {
		t.Fatalf("direct group check %d", code)
	}
}

func TestUnsetProxyFlagsKeepCapChecks(t *testing.T) {
	srv := &Server{
		Viewers:  []string{"example.com/cap/dns"},
		Auditors: []string{"example.com/cap/dns/audit"},
		WhoIs: func(_ context.Context, ip string) (*Caller, error) {
			switch ip {
			case "192.0.2.1":
				return &Caller{Caps: []string{"example.com/cap/dns", "example.com/cap/dns/audit"}, Tags: []string{"tag:proxy"}}, nil
			case "192.0.2.2":
				return &Caller{Caps: []string{"example.com/cap/dns"}}, nil
			default:
				return nil, errDenied
			}
		},
	}
	h := srv.Handler()
	headers := map[string]string{
		"Tailscale-User-Login": "mallory@example.com",
		"X-Tailscale-Groups":   "dns-admins,dns-auditors",
	}
	if callHeaders(h, "192.0.2.2:9", "/api/queries", headers).Code != http.StatusForbidden {
		t.Fatal("audit cap changed")
	}
	cfg := callHeaders(h, "192.0.2.2:9", "/api/config", headers)
	if cfg.Code != 200 || strings.Contains(cfg.Body.String(), "mallory") {
		t.Fatalf("view cap %d %s", cfg.Code, cfg.Body.String())
	}
	peers := callHeaders(h, "192.0.2.1:9", "/api/queries", headers)
	if peers.Code != 200 || strings.Contains(peers.Body.String(), `"via_proxy":true`) || strings.Contains(peers.Body.String(), "mallory") {
		t.Fatalf("tags ignored until configured: %d %s", peers.Code, peers.Body.String())
	}
}

func callHeaders(h http.Handler, remote, path string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = remote
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAccessListsAreOR(t *testing.T) {
	const (
		capProxy = "192.0.2.10"
		proxy    = "192.0.2.11"
		holder   = "192.0.2.1"
		plain    = "192.0.2.2"
	)
	srv := &Server{
		Viewers:          []string{"example.com/cap/dns", "dns-admins"},
		Auditors:         []string{"example.com/cap/dns/audit", "dns-auditors"},
		TrustedProxyTags: []string{"tag:proxy"},
		WhoIs: func(_ context.Context, ip string) (*Caller, error) {
			switch ip {
			case capProxy:
				return &Caller{Caps: []string{"example.com/cap/dns"}, Tags: []string{"tag:proxy"}, Node: "edge-a"}, nil
			case proxy:
				return &Caller{Tags: []string{"tag:proxy"}, Node: "edge-b"}, nil
			case holder:
				return &Caller{Caps: []string{"example.com/cap/dns"}, Login: "alice@example.com", Node: "alice"}, nil
			case plain:
				return &Caller{Login: "bob@example.com", Node: "bob"}, nil
			}
			return nil, errDenied
		},
	}
	h := srv.Handler()
	outsider := map[string]string{"Tailscale-User-Login": "carol@example.com", "X-Tailscale-Groups": "dns-readers"}
	member := map[string]string{"Tailscale-User-Login": "carol@example.com", "X-Tailscale-Groups": "dns-admins"}
	for _, tc := range []struct {
		name    string
		remote  string
		headers map[string]string
		path    string
		want    int
	}{
		{"direct viewer with the capability", holder, nil, "/api/config", 200},
		{"direct viewer without it", plain, nil, "/api/config", 403},
		{"proxy node holds the capability, user outside the group", capProxy, outsider, "/api/config", 403},
		{"proxy node holds the capability, user in the group", capProxy, member, "/api/config", 200},
		{"proxy node without the capability, user in the group", proxy, member, "/api/config", 200},
		{"proxy node without the capability, user outside the group", proxy, outsider, "/api/config", 403},
		{"proxy node lacks the audit capability, user outside the audit group", capProxy, member, "/api/queries", 403},
	} {
		if got := callHeaders(h, tc.remote+":9", tc.path, tc.headers).Code; got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
}
