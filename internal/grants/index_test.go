package grants

import (
	"reflect"
	"testing"
)

func TestIndexMatchesLinearScan(t *testing.T) {
	parse := func(doc string) GrantConfig {
		cfg, err := ParseRules([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	cfgs := []GrantConfig{
		parse(`{"example.com": {"dns": ["192.0.2.1"]}, "*.apps.example.com": {"static": {"a": ["192.0.2.2"], "apex": true}},
			"svc.example.com": {"service": "svc:a"}, "one.example.com": {"dns": ["192.0.2.3"], "exact": true}, "198.51.100.0/24": {"translateid": 1}}`),
		parse(`{"example.com": {"dns": ["192.0.2.4"]}, "svc.example.com": {"dns": ["192.0.2.5"], "priority": 5},
			"apps.example.com": {"dns": ["192.0.2.6"]}, "x.apps.example.com": {"static": {"a": ["192.0.2.7"]}}}`),
		{"Tie.Example.NET.": {DNS: []string{"192.0.2.8"}}, "bad key": {DNS: []string{"192.0.2.9"}}},
		parse(`{"tie.example.net": {"dns": ["192.0.2.10"]}, "one.example.com": {"nxdomain": true, "priority": -1}}`),
	}
	ix := NewIndex(cfgs)
	p := NewParser()
	for _, q := range []string{"example.com", "A.Example.COM.", "apps.example.com", "x.apps.example.com", "y.apps.example.com",
		"z.y.apps.example.com", "svc.example.com", "a.svc.example.com", "one.example.com", "a.one.example.com",
		"tie.example.net", "a.tie.example.net", "com", "example.org", "", "notapps.example.com"} {
		wk, wg, wok := p.FindBestMatch(q, cfgs)
		gk, gg, gok := ix.FindBestMatch(q)
		if wk != gk || wok != gok || !reflect.DeepEqual(wg, gg) {
			t.Errorf("%q: index %q %v, scan %q %v", q, gk, gg, wk, wg)
		}
	}
	if len(ix.Prefixes()) != 1 {
		t.Errorf("prefixes = %v", ix.Prefixes())
	}
}
