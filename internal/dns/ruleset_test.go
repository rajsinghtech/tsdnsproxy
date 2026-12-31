package dns

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"testing"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

func TestPreparedRuleSet(t *testing.T) {
	s := serverWithGrants(t, nil, ipv4Backend([4]byte{198, 51, 100, 1}))
	withRules(t, s, `{"example.com": {"dns": ["192.0.2.53"], "translateid": 1}, "198.51.100.0/24": {"translateid": 2}}`)
	get := func() []grants.GrantConfig {
		cfgs, err := s.getGrantsForSource(context.Background(), "100.64.0.2:53")
		if err != nil {
			t.Fatal(err)
		}
		return cfgs
	}
	cfgs := get()
	set := s.ruleSets.lookup(cfgs)
	if set == nil || set.hash != policyHash(cfgs) {
		t.Fatal("rule set not prepared")
	}
	if s.ruleSets.lookup(get()) != set {
		t.Fatal("rule set prepared twice")
	}
	wantAddrs(t, askFrom(t, s, "100.64.0.2", "a.example.com.", dnsmessage.TypeAAAA), mustVia6(t, 2, "198.51.100.1"))

	if err := os.WriteFile(s.Rules.Path(), []byte(`{"example.com": {"dns": ["192.0.2.53"], "translateid": 2}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rules.Reload(); err != nil {
		t.Fatal(err)
	}
	wantAddrs(t, askFrom(t, s, "100.64.0.2", "a.example.com.", dnsmessage.TypeAAAA), mustVia6(t, 2, "198.51.100.1"))

	// A slice the registry never saw is evaluated directly.
	other := []grants.GrantConfig{{"example.org": {DNS: []string{"192.0.2.53"}}}}
	if _, _, ok := s.findRule("example.org", other); !ok {
		t.Fatal("unprepared rules not matched")
	}
}

func TestPeerLookupByAddress(t *testing.T) {
	s := &Server{GrantParser: grants.NewParser()}
	who := &apitype.WhoIsResponse{Node: &tailcfg.Node{Name: "a.example.ts.net.", Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}}}
	acl := []grants.GrantConfig{{"example.com": {}}}
	s.notePeer("100.64.0.2", who, acl, "grant", false)
	if !s.peers().refresh("100.64.0.2", who, acl, "grant", false) {
		t.Fatal("unchanged peer rebuilt")
	}
	if s.peers().refresh("100.64.0.2", who, []grants.GrantConfig{{}}, "grant", false) {
		t.Fatal("changed rules not recorded")
	}
	for _, k := range []string{"100.64.0.2", "a.example.ts.net", "100.64.0.2/32"} {
		if s.peerBrief(k).id != "a.example.ts.net" {
			t.Errorf("%s not found", k)
		}
	}
	for i := range learnedPeerLimit {
		s.notePeer(fmt.Sprintf("2001:db8::%x:%x", i/256, i%256), nil, nil, "default", false)
	}
	b := s.peers()
	if s.peerBrief("100.64.0.2").id != "" || len(b.byKey) != learnedPeerLimit || len(b.byHost) != learnedPeerLimit {
		t.Fatalf("eviction left %d keys, %d hosts", len(b.byKey), len(b.byHost))
	}
}

func TestRuleSourceMatchesDisplayRules(t *testing.T) {
	file := grants.GrantConfig{"f.example.com": {}, "both.example.com": {}}
	acl := []grants.GrantConfig{{"G.example.com": {}, "both.example.com": {}}}
	for _, origin := range []string{"grant", "rules", "default", ""} {
		for _, only := range []bool{false, true} {
			shown := map[string]string{}
			for _, r := range displayRules(file, acl, origin, only, ruleOrigin{}) {
				shown[r.Domain] = r.Source
			}
			for _, k := range []string{"f.example.com", "g.example.com", "both.example.com", "none.example.com"} {
				want := shown[k]
				if want == "" {
					want = "fallback"
				}
				if got := ruleSource(file, acl, origin, only, k, "fallback"); got != want {
					t.Errorf("%s only=%v %s: %s, want %s", origin, only, k, got, want)
				}
			}
		}
	}
}
