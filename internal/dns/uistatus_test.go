package dns

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"github.com/rajsinghtech/tsdnsproxy/internal/ui"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

func TestUISnapshotRulesIncludeOwnGrants(t *testing.T) {
	path := writeExampleRules(t, `{
	  "example.internal": {"dns": ["10.0.0.53:53"], "rewrite": "svc.example"},
	  "shared.example.internal": {"dns": ["10.0.0.53:53"]}
	}`)
	rules, err := grants.OpenRulesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Rules: rules, GrantParser: grants.NewParser()}
	s.serverGrants = []grants.GrantConfig{{
		"site.example.internal":   {DNS: []string{"10.0.0.54:53"}, TranslateID: pint(7)},
		"shared.example.internal": {DNS: []string{"10.0.0.55:53"}},
	}}
	got := map[string]string{}
	for _, r := range s.UISnapshot().Rules {
		got[r.Domain] = r.Source + " " + r.Kind
		if r.Source == "grant" && r.From != "grant 1 to this node" {
			t.Errorf("%s from %q", r.Domain, r.From)
		}
		if r.Source == "rules" && r.From != path {
			t.Errorf("%s from %q", r.Domain, r.From)
		}
	}
	want := map[string]string{
		"example.internal":        "rules rewrite",
		"site.example.internal":   "grant 4via6",
		"shared.example.internal": "grant forward",
	}
	if len(got) != len(want) {
		t.Fatalf("rules %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}

	s.RulesOnly = true
	for _, r := range s.UISnapshot().Rules {
		if r.Source != "rules" {
			t.Fatalf("grants off still shows %s from %s", r.Domain, r.Source)
		}
	}
}

func TestUIPeersCarryRulesAndCaps(t *testing.T) {
	path := writeExampleRules(t, `{"example.internal": {"dns": ["10.0.0.53:53"]}}`)
	rules, err := grants.OpenRulesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Rules: rules, GrantParser: grants.NewParser()}
	whois := &apitype.WhoIsResponse{
		Node: &tailcfg.Node{Name: "server.example.ts.net.", Tags: []string{"tag:server"}, Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")}},
		CapMap: tailcfg.PeerCapMap{
			grants.DefaultCapName:         {`{"db.example.internal":{"static":{"a":["192.0.2.10"]}}}`, `{"app.example.internal":{"dns":["10.0.0.54:53"],"translateid":7}}`},
			"example.com/cap/other-thing": {`{"secret":"not for the proxy"}`},
		},
	}
	acl, _ := s.GrantParser.ParseGrants(whois.CapMap)
	s.notePeer("100.64.0.3", whois, acl, "grant", false)

	peers := s.UIPeers()
	if len(peers) != 1 {
		t.Fatalf("peers %+v", peers)
	}
	p := peers[0]
	if p.Node != "server.example.ts.net" || p.Tags[0] != "tag:server" || p.IPs[0] != "100.64.0.3" || p.Origin != "grant" {
		t.Fatalf("identity %+v", p)
	}
	if len(p.Caps) != 2 || strings.Contains(strings.Join(p.Caps, ""), "not for the proxy") {
		t.Fatalf("caps %v", p.Caps)
	}
	from := map[string]string{}
	for _, r := range p.Rules {
		from[r.Domain] = r.Source + ": " + r.From
	}
	want := map[string]string{
		"example.internal":     "rules: " + path,
		"db.example.internal":  "grant: grant 1 to server.example.ts.net",
		"app.example.internal": "grant: grant 2 to server.example.ts.net",
	}
	for k, v := range want {
		if from[k] != v {
			t.Errorf("%s = %q, want %q", k, from[k], v)
		}
	}
}

func TestUIBlockedFromRulesAndGrants(t *testing.T) {
	path := writeExampleRules(t, `{
	  "ads.example.com": {"nxdomain": true, "reason": "Ads are blocked; see https://wiki.example.com/dns"},
	  "example.com": {"dns": ["198.51.100.5:53"]}
	}`)
	rules, err := grants.OpenRulesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Rules: rules, GrantParser: grants.NewParser()}
	s.serverGrants = []grants.GrantConfig{{"tracker.example.com": {NXDomain: true}}}
	srv := &ui.Server{
		Snapshot: s.UISnapshot,
		WhoIs: func(context.Context, string) (*ui.Caller, error) {
			return &ui.Caller{Login: "alice@example.com"}, nil
		},
	}
	req := httptest.NewRequest(http.MethodGet, "/api/blocked", nil)
	req.RemoteAddr = "192.0.2.1:9"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Domains []ui.BlockedDomain `json:"domains"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	want := []ui.BlockedDomain{
		{Domain: "ads.example.com", Reason: "Ads are blocked; see https://wiki.example.com/dns", Source: "rules", From: path},
		{Domain: "tracker.example.com", Source: "grant", From: "grant 1 to this node"},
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
