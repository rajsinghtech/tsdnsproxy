package grants

import (
	"net/netip"
	"testing"

	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
)

func filterRule(capMap tailcfg.PeerCapMap, caps ...peercap.Cap) tailcfg.FilterRule {
	return tailcfg.FilterRule{
		SrcIPs: []string{"100.64.0.0/10"},
		CapGrant: []tailcfg.CapGrant{{
			Dsts:   []netip.Prefix{netip.MustParsePrefix("100.64.0.5/32")},
			CapMap: capMap,
			Caps:   caps,
		}},
	}
}

func TestFilterGrants(t *testing.T) {
	const custom = "example.com/cap/dns"
	p, err := NewParserWithName(custom)
	if err != nil {
		t.Fatal(err)
	}
	other := filterRule(tailcfg.PeerCapMap{"example.com/cap/other": {`{"other.example":{"dns":["10.0.0.1:53"]}}`}})

	tests := []struct {
		name      string
		rules     []tailcfg.FilterRule
		wantFound bool
		wantRules int
	}{
		{name: "empty"},
		{name: "plain packet rule", rules: []tailcfg.FilterRule{{SrcIPs: []string{"*"}}}},
		{name: "other cap only", rules: []tailcfg.FilterRule{other}},
		{
			name: "distinct rules across grants",
			rules: []tailcfg.FilterRule{
				other,
				filterRule(tailcfg.PeerCapMap{custom: {
					`{"example.internal":{"dns":["10.0.0.53:53"]},"10.0.0.0/8":{"dns":["10.0.0.53:53"]}}`,
				}}),
				filterRule(tailcfg.PeerCapMap{custom: {`{"Example.Internal.":{"dns":["10.0.0.54:53"]},"lab.example.com":{"dns":["192.0.2.53:53"]}}`}}),
			},
			wantFound: true,
			wantRules: 3,
		},
		{
			name:      "bad value still counts as found",
			rules:     []tailcfg.FilterRule{filterRule(tailcfg.PeerCapMap{custom: {`not json`}})},
			wantFound: true,
		},
		{
			name:      "legacy caps list",
			rules:     []tailcfg.FilterRule{filterRule(nil, custom)},
			wantFound: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			found, n := p.FilterGrants(tt.rules)
			if found != tt.wantFound || n != tt.wantRules {
				t.Fatalf("FilterGrants = (%v, %d), want (%v, %d)", found, n, tt.wantFound, tt.wantRules)
			}
		})
	}
}

func TestFilterGrantsDefaultCap(t *testing.T) {
	var p *Parser
	found, n := p.FilterGrants([]tailcfg.FilterRule{filterRule(tailcfg.PeerCapMap{DefaultCapName: {`{"example.internal":{"dns":["10.0.0.53:53"]}}`}})})
	if !found || n != 1 {
		t.Fatalf("FilterGrants = (%v, %d), want (true, 1)", found, n)
	}
}
