package grants

import (
	"net/netip"
	"testing"

	"tailscale.com/tailcfg"
)

const (
	blockRule = `{"example.com": {"dns": ["direct://127.0.0.1:9"]}}`
	allowRule = `{"example.com": {"dns": ["192.0.2.53"], "priority": 1}}`
)

func parseCaps(t *testing.T, raws ...string) []GrantConfig {
	t.Helper()
	var values []tailcfg.RawMessage
	for _, raw := range raws {
		values = append(values, tailcfg.RawMessage(raw))
	}
	cfgs, failures := NewParser().ParseGrantsChecked(tailcfg.PeerCapMap{DefaultCapName: values})
	if len(failures) > 0 {
		t.Fatalf("parse failures: %v", failures)
	}
	return cfgs
}

func TestFindBestMatchPriorityWinsInEitherOrder(t *testing.T) {
	logs := captureWarnings(t)
	orders := map[string][]string{
		"block first": {blockRule, allowRule},
		"allow first": {allowRule, blockRule},
	}
	for name, order := range orders {
		cfgs := parseCaps(t, order...)
		for _, q := range []string{"example.com", "files.example.com", "a.b.example.com"} {
			domain, grant, ok := NewParser().FindBestMatch(q, cfgs)
			if !ok || domain != "example.com" || len(grant.DNS) != 1 || grant.DNS[0] != "192.0.2.53" {
				t.Errorf("%s: %s matched %q %v, want the priority 1 rule", name, q, domain, grant.DNS)
			}
		}
	}
	if logs.Len() > 0 {
		t.Errorf("priority was not accepted cleanly: %s", logs.String())
	}
}

func TestFindBestMatchEqualPriorityKeepsFirst(t *testing.T) {
	first := `{"example.com": {"dns": ["192.0.2.1"]}}`
	second := `{"example.com": {"dns": ["192.0.2.2"]}}`
	_, grant, _ := NewParser().FindBestMatch("example.com", parseCaps(t, first, second))
	if grant.DNS[0] != "192.0.2.1" {
		t.Errorf("got %v, want the first rule", grant.DNS)
	}
}

func TestFindBestMatchPriorityNeverBeatsMoreSpecific(t *testing.T) {
	broad := `{"example.com": {"dns": ["192.0.2.1"], "priority": 100}}`
	narrow := `{"api.example.com": {"dns": ["192.0.2.2"]}}`
	domain, _, _ := NewParser().FindBestMatch("v1.api.example.com", parseCaps(t, broad, narrow))
	if domain != "api.example.com" {
		t.Errorf("matched %q, want api.example.com", domain)
	}
	domain, _, _ = NewParser().FindBestMatch("www.example.com", parseCaps(t, broad, narrow))
	if domain != "example.com" {
		t.Errorf("matched %q, want example.com", domain)
	}
}

func TestMatchPrefixPriorityWinsInEitherOrder(t *testing.T) {
	low := `{"10.1.0.0/16": {"translateid": 2}}`
	high := `{"10.1.0.0/16": {"translateid": 3, "priority": 1}}`
	ip := netip.MustParseAddr("10.1.2.3")
	for _, order := range [][]string{{low, high}, {high, low}} {
		_, grant, ok := NewParser().MatchPrefix(ip, parseCaps(t, order...))
		if id, _ := grant.ExplicitTranslateID(); !ok || id != 3 {
			t.Errorf("order %v: got translateid %d, want 3", order, id)
		}
	}
}

func TestFindBestMatchNegativePriorityLoses(t *testing.T) {
	low := `{"example.com": {"dns": ["192.0.2.1"], "priority": -1}}`
	plain := `{"example.com": {"dns": ["192.0.2.2"]}}`
	_, grant, _ := NewParser().FindBestMatch("example.com", parseCaps(t, low, plain))
	if grant.DNS[0] != "192.0.2.2" {
		t.Errorf("got %v, want the priority 0 rule", grant.DNS)
	}
}

func TestNXDomainAcceptsPriority(t *testing.T) {
	block := `{"example.com": {"nxdomain": true, "priority": 2}}`
	allow := `{"example.com": {"dns": ["192.0.2.53"], "priority": 1}}`
	_, grant, ok := NewParser().FindBestMatch("files.example.com", parseCaps(t, allow, block))
	if !ok || !grant.NXDomain {
		t.Errorf("got %+v, want the priority 2 nxdomain rule", grant)
	}
}
