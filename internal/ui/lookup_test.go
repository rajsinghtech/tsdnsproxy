package ui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"sync"
	"testing"
)

const (
	viewCap  = "example.com/cap/dns/ui"
	auditCap = "example.com/cap/dns/audit"
)

// lookupServer records the peer each Lookup call was asked about.
func lookupServer(srv *Server) (*Server, func() []LookupRequest) {
	var mu sync.Mutex
	var seen []LookupRequest
	srv.Lookup = func(_ context.Context, req LookupRequest) (Lookup, error) {
		mu.Lock()
		seen = append(seen, req)
		mu.Unlock()
		return Lookup{Name: req.Name, Peer: req.Peer, Node: "other.example.ts.net", User: "bob@example.com", Matched: true, Rule: &Rule{Domain: "example.internal", Source: "grant"}}, nil
	}
	return srv, func() []LookupRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]LookupRequest(nil), seen...)
	}
}

func tailnetWhoIs(m map[string]*Caller) WhoIs {
	return func(_ context.Context, ip string) (*Caller, error) {
		if c, ok := m[ip]; ok {
			return c, nil
		}
		return nil, errDenied
	}
}

func lookupScope(t *testing.T, code int, body []byte) string {
	t.Helper()
	if code != http.StatusOK {
		return ""
	}
	var got Lookup
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	return got.Scope
}

func TestLookupWithoutAuditRuleIsSelfOnly(t *testing.T) {
	srv, seen := lookupServer(&Server{
		WhoIs: tailnetWhoIs(map[string]*Caller{
			"100.64.0.2": {Login: "alice@example.com", Node: "laptop"},
		}),
	})
	h := srv.Handler()

	own := call(h, "100.64.0.2:9", "/api/lookup?name=app.example.internal")
	if own.Code != 200 || lookupScope(t, own.Code, own.Body.Bytes()) != "self" {
		t.Fatalf("own %d %s", own.Code, own.Body.String())
	}
	explicit := call(h, "100.64.0.2:9", "/api/lookup?name=app.example.internal&peer=100.64.0.2")
	if explicit.Code != 200 {
		t.Fatalf("explicit own %d", explicit.Code)
	}
	for _, path := range []string{
		"/api/lookup?name=app.example.internal&peer=100.64.0.3",
		"/api/lookup?name=app.example.internal&peer=100.64.0.3&forward=1",
		"/api/lookup?name=app.example.internal&peer=laptop",
	} {
		res := call(h, "100.64.0.2:9", path)
		if res.Code != http.StatusForbidden {
			t.Fatalf("%s: %d %s", path, res.Code, res.Body.String())
		}
	}
	got := seen()
	if len(got) != 2 || got[0].Peer != "100.64.0.2" || got[1].Peer != "100.64.0.2" {
		t.Fatalf("lookup calls %+v", got)
	}
}

func TestLookupViewCapFallbackIsNotAudit(t *testing.T) {
	// An empty audit capability lets view holders open Peers, but it must not
	// let them explain another caller's rules.
	srv, seen := lookupServer(&Server{
		ViewCap: viewCap,
		WhoIs: tailnetWhoIs(map[string]*Caller{
			"100.64.0.2": {Caps: []string{viewCap}, Login: "alice@example.com"},
		}),
	})
	h := srv.Handler()
	if res := call(h, "100.64.0.2:9", "/api/peers"); res.Code != 200 {
		t.Fatalf("peers %d", res.Code)
	}
	if res := call(h, "100.64.0.2:9", "/api/lookup?name=a.example.internal&peer=100.64.0.3"); res.Code != http.StatusForbidden {
		t.Fatalf("other %d", res.Code)
	}
	if len(seen()) != 0 {
		t.Fatalf("lookup ran %+v", seen())
	}
}

func TestLookupAuditCapExplainsAnyPeer(t *testing.T) {
	srv, seen := lookupServer(&Server{
		ViewCap:  viewCap,
		AuditCap: auditCap,
		WhoIs: tailnetWhoIs(map[string]*Caller{
			"100.64.0.2": {Caps: []string{viewCap}, Login: "alice@example.com"},
			"100.64.0.9": {Caps: []string{viewCap, auditCap}, Login: "admin@example.com"},
		}),
	})
	h := srv.Handler()
	if res := call(h, "100.64.0.2:9", "/api/lookup?name=a.example.internal&peer=100.64.0.3"); res.Code != http.StatusForbidden {
		t.Fatalf("viewer %d", res.Code)
	}
	admin := call(h, "100.64.0.9:9", "/api/lookup?name=a.example.internal&peer=100.64.0.3&forward=1")
	if admin.Code != 200 || lookupScope(t, admin.Code, admin.Body.Bytes()) != "any" {
		t.Fatalf("admin %d %s", admin.Code, admin.Body.String())
	}
	blank := call(h, "100.64.0.9:9", "/api/lookup?name=a.example.internal")
	if blank.Code != 200 {
		t.Fatalf("admin blank %d", blank.Code)
	}
	got := seen()
	if len(got) != 2 || got[0].Peer != "100.64.0.3" || !got[0].Forward || got[1].Peer != "" {
		t.Fatalf("lookup calls %+v", got)
	}
}

func TestLookupMappedAddressIsSelf(t *testing.T) {
	srv, seen := lookupServer(&Server{
		WhoIs: tailnetWhoIs(map[string]*Caller{
			"::ffff:100.64.0.2": {Login: "alice@example.com"},
		}),
	})
	res := call(srv.Handler(), "[::ffff:100.64.0.2]:9", "/api/lookup?name=a.example.internal&peer=100.64.0.2")
	if res.Code != 200 || len(seen()) != 1 {
		t.Fatalf("mapped %d %s", res.Code, res.Body.String())
	}
}

func TestLookupTrustedTagProxy(t *testing.T) {
	proxy := map[string]*Caller{"100.64.0.50": {Tags: []string{"tag:proxy"}, Node: "proxy"}}
	user := map[string]string{"Tailscale-User-Login": "alice@example.com", "X-Tailscale-Groups": "dns-readers"}
	auditor := map[string]string{"Tailscale-User-Login": "admin@example.com", "X-Tailscale-Groups": "dns-auditors"}

	// Without audit groups nobody behind the proxy can name a peer, and the
	// proxy node's own address is not treated as the user's.
	open, openSeen := lookupServer(&Server{TrustedProxyTags: []string{"tag:proxy"}, WhoIs: tailnetWhoIs(proxy)})
	h := open.Handler()
	for _, peer := range []string{"100.64.0.3", "100.64.0.50"} {
		if res := callHeaders(h, "100.64.0.50:9", "/api/lookup?name=a.example.internal&peer="+peer, user); res.Code != http.StatusForbidden {
			t.Fatalf("peer %s %d", peer, res.Code)
		}
	}
	blank := callHeaders(h, "100.64.0.50:9", "/api/lookup?name=a.example.internal", user)
	if blank.Code != 200 || lookupScope(t, blank.Code, blank.Body.Bytes()) != "self" {
		t.Fatalf("blank %d %s", blank.Code, blank.Body.String())
	}
	if got := openSeen(); len(got) != 1 || got[0].Peer != "" {
		t.Fatalf("lookup calls %+v", got)
	}

	var logs []string
	gated, gatedSeen := lookupServer(&Server{
		TrustedProxyTags: []string{"tag:proxy"},
		ViewGroups:       []string{"dns-readers", "dns-auditors"},
		AuditGroups:      []string{"dns-auditors"},
		WhoIs:            tailnetWhoIs(proxy),
		Logf:             func(format string, args ...any) { logs = append(logs, format) },
	})
	h = gated.Handler()
	if res := callHeaders(h, "100.64.0.50:9", "/api/lookup?name=a.example.internal&peer=100.64.0.3", user); res.Code != http.StatusForbidden {
		t.Fatalf("reader %d", res.Code)
	}
	ok := callHeaders(h, "100.64.0.50:9", "/api/lookup?name=a.example.internal&peer=100.64.0.3", auditor)
	if ok.Code != 200 || lookupScope(t, ok.Code, ok.Body.Bytes()) != "any" {
		t.Fatalf("auditor %d %s", ok.Code, ok.Body.String())
	}
	if len(gatedSeen()) != 1 {
		t.Fatalf("lookup calls %+v", gatedSeen())
	}
	if len(logs) != 2 {
		t.Fatalf("proxy log lines %d, want one per request", len(logs))
	}
}

func TestLookupTrustedCIDR(t *testing.T) {
	cidrs := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	alice := map[string]string{"Tailscale-User-Login": "alice@example.com", "X-Tailscale-Groups": "dns-readers"}

	// The operator put this proxy in front of the local listener; with no
	// audit groups its users are admins, as on Peers and Queries.
	open, _ := lookupServer(&Server{TrustedProxyCIDRs: cidrs})
	res := callLocal(open.Handler(), "10.0.0.5:9", "/api/lookup?name=a.example.internal&peer=100.64.0.3", alice)
	if res.Code != 200 || lookupScope(t, res.Code, res.Body.Bytes()) != "any" {
		t.Fatalf("cidr %d %s", res.Code, res.Body.String())
	}

	gated, seen := lookupServer(&Server{
		TrustedProxyCIDRs: cidrs,
		ViewGroups:        []string{"dns-readers"},
		AuditGroups:       []string{"dns-auditors"},
	})
	h := gated.Handler()
	if res := callLocal(h, "10.0.0.5:9", "/api/lookup?name=a.example.internal&peer=100.64.0.3", alice); res.Code != http.StatusForbidden {
		t.Fatalf("reader %d", res.Code)
	}
	if res := callLocal(h, "10.0.0.5:9", "/api/lookup?name=a.example.internal&peer=10.0.0.5", alice); res.Code != http.StatusForbidden {
		t.Fatalf("proxy address as self %d", res.Code)
	}
	if res := callLocal(h, "192.0.2.7:9", "/api/lookup?name=a.example.internal", alice); res.Code != http.StatusForbidden {
		t.Fatalf("outside cidr %d", res.Code)
	}
	if len(seen()) != 0 {
		t.Fatalf("lookup ran %+v", seen())
	}
}
