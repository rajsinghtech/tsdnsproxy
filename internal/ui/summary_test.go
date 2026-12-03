package ui

import (
	"context"
	"testing"
)

func TestRuleSummaryCountsBySource(t *testing.T) {
	r := func(src string) Rule { return Rule{Domain: "example.ts.net", Source: src} }
	for _, tc := range []struct {
		rules []Rule
		want  string
	}{
		{nil, "no rules"},
		{[]Rule{r("grant")}, "1 rule from grant"},
		{[]Rule{r("grant"), r("grant")}, "2 rules from grant"},
		{[]Rule{r("rules"), r("rules"), r("rules")}, "3 rules from rules file"},
		{[]Rule{r("rules"), r("grant")}, "2 rules: 1 from grant, 1 from rules file"},
		{[]Rule{r("grant"), r("rules"), r("rules")}, "3 rules: 1 from grant, 2 from rules file"},
		{[]Rule{r("default")}, "1 rule from default grant"},
	} {
		if got := ruleSummary(tc.rules); got != tc.want {
			t.Errorf("ruleSummary(%v) = %q, want %q", tc.rules, got, tc.want)
		}
	}
}

// The Peers header counts each rule by its own source, not the peer's origin.
func TestPeersSummaryCountsMixedSources(t *testing.T) {
	srv := &Server{
		Viewers:  []string{"example.com/cap/dns-ui"},
		Auditors: []string{"example.com/cap/dns-audit"},
		Peers: func() []Peer {
			return []Peer{{
				Node: "alice.example.ts.net", IPs: []string{"100.64.0.2"}, Origin: "grant",
				Rules: []Rule{
					{Domain: "example.internal", Kind: "forward", Source: "grant", From: "grant 1 to alice.example.ts.net"},
					{Domain: "corp.example.internal", Kind: "forward", Source: "rules", From: "/etc/tsdnsproxy/rules.json"},
				},
			}}
		},
		WhoIs: func(_ context.Context, ip string) (*Caller, error) {
			switch ip {
			case "100.64.0.2":
				return &Caller{Caps: []string{"example.com/cap/dns-ui"}, Login: "alice@example.com", Node: "alice.example.ts.net"}, nil
			case "100.64.0.9":
				return &Caller{Caps: []string{"example.com/cap/dns-ui", "example.com/cap/dns-audit"}, Login: "auditor@example.com", Node: "admin.example.ts.net"}, nil
			}
			return nil, errDenied
		},
	}
	for _, remote := range []string{"100.64.0.2", "100.64.0.9"} {
		code, body, raw := getPeers(t, srv.Handler(), remote, nil)
		if code != 200 || len(body.Peers) != 1 || body.Peers[0].Summary != "2 rules: 1 from grant, 1 from rules file" {
			t.Fatalf("%s: %d %s", remote, code, raw)
		}
	}
}
