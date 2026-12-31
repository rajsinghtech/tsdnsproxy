package ui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type blockedBody struct {
	Domains       []BlockedDomain `json:"domains"`
	DefaultReason string          `json:"default_reason"`
	Viewer        Viewer          `json:"viewer"`
}

func blockedServer(rules []Rule) *Server {
	return &Server{
		Viewers:  []string{"example.com/cap/dns"},
		Auditors: []string{"example.com/cap/dns/audit"},
		Snapshot: func() Snapshot { return Snapshot{Rules: rules} },
		WhoIs: func(_ context.Context, ip string) (*Caller, error) {
			switch ip {
			case "192.0.2.1":
				return &Caller{Caps: []string{"example.com/cap/dns/audit"}, Login: "alice@example.com"}, nil
			case "192.0.2.2":
				return &Caller{Caps: []string{"example.com/cap/dns"}, Login: "bob@example.com"}, nil
			case "192.0.2.3":
				return &Caller{Caps: []string{"example.com/cap/other"}, Login: "eve@example.com"}, nil
			default:
				return nil, errDenied
			}
		},
	}
}

func getBlocked(t *testing.T, h http.Handler, remote string) blockedBody {
	t.Helper()
	res := call(h, remote, "/api/blocked")
	if res.Code != http.StatusOK {
		t.Fatalf("%s: %d %s", remote, res.Code, res.Body.String())
	}
	if ct := res.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content type %q", ct)
	}
	if !strings.Contains(res.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatal("missing security header")
	}
	var body blockedBody
	if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body
}

func TestBlockedAPIListsNXDomainRules(t *testing.T) {
	srv := blockedServer([]Rule{
		{Domain: "ads.example.com", Source: "rules", Kind: "nxdomain", NXDomain: true, From: "/etc/tsdnsproxy/rules.hujson", Reason: "Ads are blocked; see https://wiki.example.com/dns"},
		{Domain: "example.com", Source: "rules", Kind: "forward", Backends: []string{"198.51.100.5:53"}},
		{Domain: "tracker.example.com", Source: "grant", Kind: "nxdomain", NXDomain: true, From: "grant 1 to this node", Priority: 3},
	})
	h := srv.Handler()

	// Any viewer may read it, like /api/config; auditing is not needed.
	for _, remote := range []string{"192.0.2.1:9", "192.0.2.2:9"} {
		body := getBlocked(t, h, remote)
		if body.DefaultReason != "Blocked by DNS policy" {
			t.Fatalf("default reason %q", body.DefaultReason)
		}
		want := []BlockedDomain{
			{Domain: "ads.example.com", Reason: "Ads are blocked; see https://wiki.example.com/dns", Source: "rules", From: "/etc/tsdnsproxy/rules.hujson"},
			{Domain: "tracker.example.com", Source: "grant", From: "grant 1 to this node", Priority: 3},
		}
		if len(body.Domains) != len(want) {
			t.Fatalf("domains %+v", body.Domains)
		}
		for i := range want {
			if body.Domains[i] != want[i] {
				t.Errorf("domain %d = %+v, want %+v", i, body.Domains[i], want[i])
			}
		}
	}
	if body := getBlocked(t, h, "192.0.2.2:9"); body.Viewer.Login != "bob@example.com" {
		t.Fatalf("viewer %+v", body.Viewer)
	}
	for _, remote := range []string{"192.0.2.3:9", "192.0.2.9:9"} {
		if res := call(h, remote, "/api/blocked"); res.Code != http.StatusForbidden {
			t.Fatalf("%s: %d, want 403", remote, res.Code)
		}
	}
	req, _ := http.NewRequest(http.MethodPost, "/api/blocked", nil)
	req.RemoteAddr = "192.0.2.1:9"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST %d", rec.Code)
	}
}

func TestBlockedAPIEmpty(t *testing.T) {
	for name, srv := range map[string]*Server{
		"no nxdomain rules": blockedServer([]Rule{{Domain: "example.com", Source: "rules", Kind: "forward"}}),
		"no rules":          blockedServer(nil),
		"no snapshot": func() *Server {
			s := blockedServer(nil)
			s.Snapshot = nil
			return s
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			res := call(srv.Handler(), "192.0.2.2:9", "/api/blocked")
			if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"domains":[]`) || !strings.Contains(res.Body.String(), `"default_reason":"Blocked by DNS policy"`) {
				t.Fatalf("%d %s", res.Code, res.Body.String())
			}
		})
	}
}

func TestBlockedAPIRedactsReason(t *testing.T) {
	srv := blockedServer([]Rule{{Domain: "x.example.com", Source: "rules", Kind: "nxdomain", NXDomain: true, Reason: "ask tskey-auth-secretvalue"}})
	res := call(srv.Handler(), "192.0.2.2:9", "/api/blocked")
	if res.Code != http.StatusOK || strings.Contains(res.Body.String(), "tskey-auth-secretvalue") {
		t.Fatalf("%d %s", res.Code, res.Body.String())
	}
}

// The page a viewer loads has the blocked-domains section, and its script
// fills it from /api/blocked.
func TestBlockedSectionIsServed(t *testing.T) {
	h := blockedServer(nil).Handler()
	page := call(h, "192.0.2.2:9", "/")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `<section id="blocked">`) || !strings.Contains(page.Body.String(), "<h2>Blocked domains</h2>") {
		t.Fatalf("page %d %s", page.Code, page.Body.String())
	}
	js := call(h, "192.0.2.2:9", "/assets/app.js")
	if js.Code != http.StatusOK {
		t.Fatalf("app.js %d", js.Code)
	}
	for _, want := range []string{`$("#blocked .body")`, `getJSON("/api/blocked")`, "No domains are blocked.", "extended DNS error 15 (Blocked)", `a.rel = "noopener noreferrer"`} {
		if !strings.Contains(js.Body.String(), want) {
			t.Errorf("app.js is missing %s", want)
		}
	}
	if res := call(h, "192.0.2.9:9", "/"); res.Code != http.StatusForbidden {
		t.Fatalf("unknown peer %d", res.Code)
	}
}
