package dns

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/cache"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"github.com/rajsinghtech/tsdnsproxy/internal/metrics"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

func TestLastGoodGrantsApply(t *testing.T) {
	var l lastGoodGrants
	good := []grants.GrantConfig{{
		"a.example.internal": {DNS: []string{"10.0.0.1:53"}},
		"b.example.internal": {DNS: []string{"10.0.0.2:53"}},
	}}
	if out, carried := l.apply("peer", good, nil); carried != 0 || len(out) != 1 {
		t.Fatalf("good: %v %d", out, carried)
	}

	// b fails to parse: a is fresh, b is carried from the last good set.
	partial := []grants.GrantConfig{{"a.example.internal": {DNS: []string{"10.0.0.9:53"}}}}
	fail := []grants.ParseFailure{{Index: 0, Rule: "b.example.internal", Err: errTest}}
	out, carried := l.apply("peer", partial, fail)
	if carried != 1 || len(out) != 2 || out[0]["b.example.internal"].DNS[0] != "10.0.0.2:53" || out[1]["a.example.internal"].DNS[0] != "10.0.0.9:53" {
		t.Fatalf("partial: %v %d", out, carried)
	}
	if n, msg := l.staleCount(); n != 1 || !strings.Contains(msg, "b.example.internal") {
		t.Fatalf("stale = %d %q", n, msg)
	}

	// The whole value fails: every last good rule is carried.
	out, carried = l.apply("peer", nil, []grants.ParseFailure{{Index: 0, Err: errTest}})
	if carried != 2 || len(out) != 1 || len(out[0]) != 2 || out[0]["a.example.internal"].DNS[0] != "10.0.0.9:53" {
		t.Fatalf("whole value: %v %d", out, carried)
	}

	// A clean update replaces the set, so a removed rule goes away.
	out, carried = l.apply("peer", partial, nil)
	if carried != 0 || len(out) != 1 || len(out[0]) != 1 {
		t.Fatalf("recovery: %v %d", out, carried)
	}
	if n, _ := l.staleCount(); n != 0 {
		t.Fatalf("stale after recovery = %d", n)
	}
	if _, carried = l.apply("peer", nil, fail); carried != 1 {
		t.Fatalf("a removed rule should not come back, but a kept one should: %d", carried)
	}
}

var errTest = &testErr{}

type testErr struct{}

func (*testErr) Error() string { return "bad rule" }

func TestBadGrantUpdateKeepsLastGoodRules(t *testing.T) {
	var mu sync.Mutex
	grant := `{"app.example.internal":{"static":{"a":["192.0.2.10"]}},"db.example.internal":{"static":{"a":["192.0.2.20"]}}}`
	whois := func(ctx context.Context, addr string) (*apitype.WhoIsResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		return &apitype.WhoIsResponse{
			Node:   &tailcfg.Node{Name: "client.example.ts.net"},
			CapMap: tailcfg.PeerCapMap{grants.DefaultCapName: {tailcfg.RawMessage(grant)}},
		}, nil
	}
	m := metrics.New(metrics.Options{})
	server := &Server{
		LocalClient: &mockLocalClient{whoisFunc: whois},
		WhoisCache:  cache.NewWhoisCache(time.Nanosecond),
		GrantCache:  cache.NewGrantCache(time.Nanosecond),
		GrantParser: grants.NewParser(),
		Metrics:     m,
		Logf:        t.Logf,
	}
	t.Cleanup(func() {
		server.WhoisCache.Close()
		server.GrantCache.Close()
	})
	lookup := func(name string) bool {
		t.Helper()
		time.Sleep(time.Millisecond)
		cfgs, err := server.getGrantsForSource(context.Background(), "100.64.0.2:5353")
		if err != nil {
			t.Fatal(err)
		}
		_, _, ok := server.GrantParser.FindBestMatch(name, cfgs)
		return ok
	}
	if !lookup("db.example.internal") {
		t.Fatal("good grant: db has no rule")
	}

	mu.Lock()
	grant = `{"app.example.internal":{"static":{"a":["192.0.2.10"]}},"db.example.internal":{"static":{"a":["not an address"]}}}`
	mu.Unlock()
	if !lookup("db.example.internal") {
		t.Fatal("bad rule update dropped db")
	}
	if n, msg := server.GrantParseErrors(); n != 1 || !strings.Contains(msg, "db.example.internal") {
		t.Fatalf("GrantParseErrors = %d %q", n, msg)
	}

	mu.Lock()
	grant = `not json`
	mu.Unlock()
	if !lookup("app.example.internal") || !lookup("db.example.internal") {
		t.Fatal("unparseable grant dropped the last good rules")
	}

	mu.Lock()
	grant = `{"app.example.internal":{"static":{"a":["192.0.2.10"]}}}`
	mu.Unlock()
	if lookup("db.example.internal") {
		t.Fatal("a good update did not remove db")
	}
	if n, _ := server.GrantParseErrors(); n != 0 {
		t.Fatalf("GrantParseErrors after recovery = %d", n)
	}
	if body := metricText(t, m); !strings.Contains(body, `tsdnsproxy_rules_parse_errors_total{source="grant"}`) {
		t.Fatalf("parse errors were not counted\n%s", body)
	}
}

func TestLastGoodGrantsKeepsHigherPriorityOnSharedKey(t *testing.T) {
	var l lastGoodGrants
	block := grants.GrantConfig{"example.com": {DNS: []string{"direct://127.0.0.1:9"}}}
	allow := grants.GrantConfig{"example.com": {DNS: []string{"192.0.2.53"}, Priority: 1}}
	for _, order := range [][]grants.GrantConfig{{allow, block}, {block, allow}} {
		l.apply("peer", order, nil)
		out, carried := l.apply("peer", nil, []grants.ParseFailure{{Index: 0, Err: errTest}})
		if carried != 1 || out[0]["example.com"].Priority != 1 {
			t.Fatalf("order %v: carried %v %d, want the priority 1 rule", order, out, carried)
		}
	}
}

func TestLastGoodGrantsCarriesOutrankingRuleWhenItsGrantFails(t *testing.T) {
	block := grants.GrantConfig{"example.com": {NXDomain: true, Priority: 2}}
	allow := grants.GrantConfig{"example.com": {DNS: []string{"192.0.2.53"}, Priority: 1}}
	other := []grants.ParseFailure{{Index: 0, Rule: "other.example", Err: errTest}}
	hit := []grants.ParseFailure{{Index: 0, Rule: "example.com", Err: errTest}}

	var l lastGoodGrants
	l.apply("peer", []grants.GrantConfig{block, allow}, nil)
	if _, carried := l.apply("peer", []grants.GrantConfig{allow}, other); carried != 0 {
		t.Fatalf("a failure on another key carried %d rules", carried)
	}

	l.apply("peer", []grants.GrantConfig{block, allow}, nil)
	out, carried := l.apply("peer", []grants.GrantConfig{allow}, hit)
	_, grant, _ := grants.NewParser().FindBestMatch("files.example.com", out)
	if carried != 1 || !grant.NXDomain {
		t.Fatalf("carried %d, matched %+v; want the priority 2 block kept", carried, grant)
	}
}

func TestLastGoodGrantsPerRule(t *testing.T) {
	var l lastGoodGrants
	l.setPerRule(true)
	rule := grants.DNSGrant{DNS: []string{"192.0.2.53"}}
	l.apply("peer", []grants.GrantConfig{{"a.example.com": rule, "b.example.com": rule, "c.example.com": rule}}, nil)

	// b fails and c is removed in the same update.
	fail := []grants.ParseFailure{{Rule: "b.example.com", Err: errTest}}
	out, carried := l.apply("peer", []grants.GrantConfig{{"a.example.com": rule}}, fail)
	if carried != 1 || len(out[0]) != 1 {
		t.Fatalf("carried %d: %v", carried, out)
	}
	if _, ok := out[0]["b.example.com"]; !ok {
		t.Fatalf("failed rule not carried: %v", out)
	}

	// An unreadable value still keeps everything.
	if _, carried := l.apply("peer", nil, []grants.ParseFailure{{Err: errTest}}); carried != 2 {
		t.Fatalf("whole value carried %d, want 2", carried)
	}

	// Nothing left: removed rules must not return later.
	if _, carried := l.apply("peer", nil, []grants.ParseFailure{{Rule: "new.example.com", Err: errTest}}); carried != 0 {
		t.Fatalf("carried %d removed rules", carried)
	}
	if _, carried := l.apply("peer", nil, fail); carried != 0 {
		t.Fatalf("removed rule came back")
	}
}
