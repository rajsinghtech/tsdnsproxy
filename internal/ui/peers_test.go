package ui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

func examplePeers() []Peer {
	return []Peer{
		{
			Node: "alice.example.ts.net", User: "alice@example.com", IPs: []string{"100.64.0.2"}, Origin: "grant",
			Rules: []Rule{{Domain: "example.internal", Kind: "rewrite", Source: "grant", From: "grant 1 to alice.example.ts.net", Rewrite: "svc.example", Backends: []string{"10.0.0.53:53"}, Priority: 2}},
			Caps:  []string{`{"example.internal":{"dns":["10.0.0.53:53"],"rewrite":"svc.example"},"token":"tskey-auth-secret"}`},
		},
		{
			Node: "server.example.ts.net", Tags: []string{"tag:server"}, IPs: []string{"100.64.0.3"}, Origin: "grant",
			Rules: []Rule{{Domain: "db.example.internal", Kind: "static", Source: "grant", From: "grant 1 to server.example.ts.net"}},
			Caps:  []string{`{"db.example.internal":{"static":{"a":["192.0.2.10"]}}}`},
		},
	}
}

type peersBody struct {
	Peers []Peer `json:"peers"`
	Scope string `json:"scope"`
}

func getPeers(t *testing.T, h http.Handler, remote string, headers map[string]string) (int, peersBody, string) {
	t.Helper()
	rec := callHeaders(h, remote+":9", "/api/peers", headers)
	var body peersBody
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
	}
	return rec.Code, body, rec.Body.String()
}

func TestPeersAccessTiers(t *testing.T) {
	srv := &Server{
		Viewers:           []string{"example.com/cap/dns-ui", "dns-readers"},
		Auditors:          []string{"example.com/cap/dns-audit", "dns-auditors"},
		TrustedProxyTags:  []string{"tag:proxy"},
		TrustedProxyCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		Peers:             examplePeers,
		WhoIs: func(_ context.Context, ip string) (*Caller, error) {
			switch ip {
			case "100.64.0.2":
				return &Caller{Caps: []string{"example.com/cap/dns-ui"}, Login: "alice@example.com", Node: "alice.example.ts.net"}, nil
			case "100.64.0.9":
				return &Caller{Caps: []string{"example.com/cap/dns-ui", "example.com/cap/dns-audit"}, Login: "auditor@example.com", Node: "admin.example.ts.net"}, nil
			case "100.64.0.50":
				return &Caller{Tags: []string{"tag:proxy"}, Node: "proxy.example.ts.net"}, nil
			case "100.64.0.7":
				return &Caller{Login: "mallory@example.com", Node: "other.example.ts.net"}, nil
			}
			return nil, errDenied
		},
	}
	h := srv.Handler()

	if code, _, _ := getPeers(t, h, "100.64.0.7", nil); code != http.StatusForbidden {
		t.Fatalf("non-viewer: %d", code)
	}

	// A viewer sees only its own peer, with rule keys and kinds, and no raw values.
	code, self, raw := getPeers(t, h, "100.64.0.2", nil)
	if code != 200 || self.Scope != "self" || len(self.Peers) != 1 || self.Peers[0].Node != "alice.example.ts.net" {
		t.Fatalf("viewer: %d %s", code, raw)
	}
	r := self.Peers[0].Rules[0]
	if r.Domain != "example.internal" || r.Kind != "rewrite" || r.From != "grant 1 to alice.example.ts.net" || r.Priority != 2 || r.Rewrite != "" || len(r.Backends) != 0 {
		t.Fatalf("viewer rule %+v", r)
	}
	if len(self.Peers[0].Caps) != 0 || strings.Contains(raw, "server.example.ts.net") || strings.Contains(raw, "svc.example") {
		t.Fatalf("viewer saw raw values or another peer: %s", raw)
	}

	// A proxied viewer that is not an auditor has no address of its own.
	code, proxied, raw := getPeers(t, h, "100.64.0.50", map[string]string{"Tailscale-User-Login": "alice@example.com", "X-Tailscale-Groups": "dns-readers"})
	if code != 200 || len(proxied.Peers) != 0 {
		t.Fatalf("proxied viewer: %d %s", code, raw)
	}

	// Auditors see every peer, the full rules, and the redacted raw values.
	for _, tc := range []struct {
		name    string
		remote  string
		headers map[string]string
	}{
		{"direct auditor", "100.64.0.9", nil},
		{"proxied auditor", "100.64.0.50", map[string]string{"Tailscale-User-Login": "auditor@example.com", "X-Tailscale-Groups": "dns-readers,dns-auditors"}},
		{"cidr auditor", "10.0.0.5", map[string]string{"Tailscale-User-Login": "auditor@example.com", "X-Tailscale-Groups": "dns-readers,dns-auditors"}},
	} {
		h := srv.Handler()
		if tc.name == "cidr auditor" {
			h = srv.LocalHandler()
		}
		code, all, raw := getPeers(t, h, tc.remote, tc.headers)
		if code != 200 || all.Scope != "any" || len(all.Peers) != 2 {
			t.Fatalf("%s: %d %s", tc.name, code, raw)
		}
		if len(all.Peers[0].Caps) != 1 || !strings.Contains(raw, "svc.example") || all.Peers[1].Tags[0] != "tag:server" {
			t.Fatalf("%s: %s", tc.name, raw)
		}
		if strings.Contains(raw, "tskey-auth-secret") || !strings.Contains(raw, "tskey-redacted") {
			t.Fatalf("%s: raw value not redacted: %s", tc.name, raw)
		}
	}
}

func TestQueriesCarryCallerIdentityForAuditorsOnly(t *testing.T) {
	ring := NewRing(4)
	ring.Add(Query{PeerIP: "100.64.0.3", Node: "server.example.ts.net", Tags: []string{"tag:server"}, Name: "db.example.internal.", RCode: "NOERROR"})
	ring.Add(Query{PeerIP: "100.64.0.2", Node: "alice.example.ts.net", User: "alice@example.com", Name: "app.example.internal.", RCode: "NOERROR"})
	srv := &Server{
		Viewers:  []string{"example.com/cap/dns-ui"},
		Auditors: []string{"example.com/cap/dns-audit"},
		History:  ring,
		WhoIs: func(_ context.Context, ip string) (*Caller, error) {
			if ip == "100.64.0.9" {
				return &Caller{Caps: []string{"example.com/cap/dns-ui", "example.com/cap/dns-audit"}, Node: "admin.example.ts.net"}, nil
			}
			return &Caller{Caps: []string{"example.com/cap/dns-ui"}, Login: "alice@example.com", Node: "alice.example.ts.net"}, nil
		},
	}
	h := srv.Handler()
	if code := call(h, "100.64.0.2:9", "/api/queries").Code; code != http.StatusForbidden {
		t.Fatalf("viewer saw queries: %d", code)
	}
	rec := call(h, "100.64.0.9:9", "/api/queries")
	var body struct{ Queries []Query }
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Queries) != 2 || body.Queries[0].User != "alice@example.com" || body.Queries[0].PeerIP != "100.64.0.2" || body.Queries[1].Tags[0] != "tag:server" {
		t.Fatalf("queries %+v", body.Queries)
	}
}
