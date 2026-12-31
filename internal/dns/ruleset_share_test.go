package dns

import (
	"context"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/cache"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"github.com/rajsinghtech/tsdnsproxy/internal/ui"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

// callers is a server whose callers each hold their own raw grants.
type callers struct {
	*Server
	mu   sync.Mutex
	held map[string][]tailcfg.RawMessage
}

func newCallers(t *testing.T) *callers {
	t.Helper()
	c := &callers{held: map[string][]tailcfg.RawMessage{}}
	c.Server = serverWithGrants(t, nil, ipv4Backend([4]byte{198, 51, 100, 1}))
	c.Logf = func(string, ...any) {}
	c.RefuseUnmatched = true
	c.AnswerCacheSize, c.AnswerMinTTL, c.AnswerMaxTTL = 256, time.Second, time.Hour
	c.ensureRuntime()
	c.LocalClient = &mockLocalClient{whoisFunc: func(_ context.Context, addr string) (*apitype.WhoIsResponse, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		return &apitype.WhoIsResponse{Node: &tailcfg.Node{Name: "n" + addr + ".example.ts.net."},
			CapMap: tailcfg.PeerCapMap{grants.DefaultCapName: c.held[addr]}}, nil
	}}
	return c
}

// grant sets ip's raw grants and expires its cached ones.
func (c *callers) grant(ip string, raw ...string) {
	var vals []tailcfg.RawMessage
	for _, r := range raw {
		vals = append(vals, tailcfg.RawMessage(r))
	}
	c.mu.Lock()
	c.held[ip] = vals
	c.mu.Unlock()
	c.WhoisCache.Close()
	c.GrantCache.Close()
	c.WhoisCache, c.GrantCache = cache.NewWhoisCache(time.Minute), cache.NewGrantCache(time.Minute)
}

func (c *callers) rules(t testing.TB, ip string) []grants.GrantConfig {
	t.Helper()
	cfgs, err := c.getGrantsForSource(context.Background(), ip+":53")
	if err != nil {
		t.Fatal(err)
	}
	return cfgs
}

func (c *callers) ask(t *testing.T, ip, name string, qt dnsmessage.Type) string {
	t.Helper()
	msg := unpackZone(t, askFrom(t, c.Server, ip, name, qt))
	return fmt.Sprint(msg.RCode, answerAddrs(msg))
}

const (
	grantA = `{"example.com": {"dns": ["192.0.2.53"], "translateid": 1}}`
	grantB = `{"example.com": {"dns": ["192.0.2.53"], "translateid": 2}}`
	grantX = `{"example.com": {"static": {"a": ["nope"]}}}`
)

func TestIdenticalGrantsShareOneRuleSet(t *testing.T) {
	c := newCallers(t)
	c.grant("100.64.0.2", grantA, grantB)
	c.grant("100.64.0.3", grantA, grantB)
	a, b := c.rules(t, "100.64.0.2"), c.rules(t, "100.64.0.3")
	if !sameSlice(a, b) || len(c.ruleSets.sets) != 1 {
		t.Fatalf("not shared: %d sets", len(c.ruleSets.sets))
	}
	if cap(a) != len(a) {
		t.Fatal("shared slice has spare capacity")
	}
	// A later reparse reuses the same set.
	c.grant("100.64.0.2", grantA, grantB)
	if !sameSlice(a, c.rules(t, "100.64.0.2")) {
		t.Fatal("reparse built a new set")
	}
}

func TestReorderedGrantsAreNotShared(t *testing.T) {
	c := newCallers(t)
	c.grant("100.64.0.2", grantA, grantB)
	c.grant("100.64.0.3", grantB, grantA)
	if sameSlice(c.rules(t, "100.64.0.2"), c.rules(t, "100.64.0.3")) {
		t.Fatal("reordered grants shared")
	}
	for ip, site := range map[string]int{"100.64.0.2": 1, "100.64.0.3": 2} {
		if _, g, _ := c.findRule("x.example.com", c.rules(t, ip)); *g.TranslateID != site {
			t.Errorf("%s got site %d, want %d", ip, *g.TranslateID, site)
		}
	}
	if grantsDigest([]tailcfg.RawMessage{"ab", "c"}) == grantsDigest([]tailcfg.RawMessage{"a", "bc"}) {
		t.Fatal("digest ignores value boundaries")
	}
}

func TestSharedRulesKeepCallersIsolated(t *testing.T) {
	for _, perRule := range []bool{false, true} {
		c := newCallers(t)
		c.LastGoodPerRule = perRule
		c.grant("100.64.0.2", grantA)
		c.grant("100.64.0.3", grantA)
		c.grant("100.64.0.4", grantB)
		wantA, wantB := c.ask(t, "100.64.0.2", "x.example.com.", dnsmessage.TypeAAAA), c.ask(t, "100.64.0.4", "x.example.com.", dnsmessage.TypeAAAA)
		if wantA == wantB || c.ask(t, "100.64.0.3", "x.example.com.", dnsmessage.TypeAAAA) != wantA {
			t.Fatal("unexpected answers")
		}

		// Caller 3 moves to B; caller 2 breaks and keeps A; caller 5 never had A.
		c.grant("100.64.0.3", grantB)
		if got := c.ask(t, "100.64.0.3", "x.example.com.", dnsmessage.TypeAAAA); got != wantB {
			t.Fatalf("moved caller got %s", got)
		}
		c.grant("100.64.0.2", grantX)
		c.grant("100.64.0.3", grantX)
		c.grant("100.64.0.5", grantX)
		if got := c.ask(t, "100.64.0.2", "x.example.com.", dnsmessage.TypeAAAA); got != wantA {
			t.Fatalf("carryover for 2 = %s", got)
		}
		if got := c.ask(t, "100.64.0.3", "x.example.com.", dnsmessage.TypeAAAA); got != wantB {
			t.Fatalf("carryover for 3 = %s", got)
		}
		if got := c.rules(t, "100.64.0.5"); len(got) != 0 {
			t.Fatalf("caller 5 inherited %v", got)
		}
	}
}

func TestSharedSourceBoundRules(t *testing.T) {
	c := newCallers(t)
	g := `{"app.example.com": {"static": {"a": ["192.0.2.10"], "allowsrc": ["100.64.0.2/32"]}},
		"ip.example.com": {"ipnames": {"siteid": 1, "a": "direct", "directsrc": ["100.64.0.2/32"]}}}`
	c.grant("100.64.0.2", g)
	c.grant("100.64.0.3", g)
	if !sameSlice(c.rules(t, "100.64.0.2"), c.rules(t, "100.64.0.3")) {
		t.Fatal("not shared")
	}
	for name, ip := range map[string]string{"app.example.com.": "192.0.2.10", "198-51-100-19.ip.example.com.": "198.51.100.19"} {
		for range 2 {
			wantAddrs(t, askFrom(t, c.Server, "100.64.0.2", name, dnsmessage.TypeA), ip)
			if got := answerAddrs(unpackZone(t, askFrom(t, c.Server, "100.64.0.3", name, dnsmessage.TypeA))); len(got) != 0 {
				t.Fatalf("%s leaked %v to another caller", name, got)
			}
		}
	}
}

func TestSharedRulesAreNotMutated(t *testing.T) {
	g := `{
	"via.example.com": {"dns": ["192.0.2.54", "192.0.2.53"], "translateid": 1, "allowips": ["198.51.100.144/28", "198.51.100.0/28"], "denyips": ["198.51.100.128/28", "198.51.100.112/28"], "forwardtypes": ["TXT", "SRV"], "retries": 1},
	"zone.example.com": {"dns": ["192.0.2.53"], "translateid": 1, "zone": {"fallback": ["192.0.2.55"]}},
	"strict.example.com": {"dns": ["192.0.2.53"], "allowips": ["198.51.100.0/24"], "strictfilter": true, "exact": true},
	"rw.example.com": {"dns": ["192.0.2.53"], "rewrite": "example.net"},
	"svc.example.com": {"service": "svc:app", "addrs": ["192.0.2.9", "192.0.2.8"], "ttl": 20},
	"*.st.example.com": {"static": {"a": ["192.0.2.2", "192.0.2.1"], "aaaa": ["2001:db8::1"], "ttl": 30, "apex": true, "allowsrc": ["100.64.0.9/32", "100.64.0.0/24"]}},
	"ip.example.com": {"ipnames": {"siteid": 1, "a": "direct", "ttl": 30, "negttl": 10, "allowsrc": ["100.64.0.9/32", "100.64.0.0/24"], "directsrc": ["100.64.0.9/32", "100.64.0.2/32"], "allowips": ["198.51.100.144/28", "198.51.100.0/28"]}},
	"nx.example.com": {"nxdomain": true, "reason": "no"},
	"198.51.100.0/24": {"translateid": 2}}`
	c := newCallers(t)
	ips := []string{"100.64.0.2", "100.64.0.3", "100.64.0.4"}
	for _, ip := range ips {
		c.grant(ip, g)
	}
	c.OnQuery = func(ui.Query) {}
	shared := c.rules(t, ips[0])
	fresh, failures := c.GrantParser.ParseGrantsChecked(tailcfg.PeerCapMap{grants.DefaultCapName: {tailcfg.RawMessage(g)}})
	if len(failures) > 0 {
		t.Fatal(failures)
	}
	var wg sync.WaitGroup
	for _, ip := range ips {
		wg.Go(func() {
			for _, name := range []string{"a.via.example.com.", "a.zone.example.com.", "strict.example.com.", "a.rw.example.com.", "svc.example.com.",
				"a.st.example.com.", "198-51-100-2.ip.example.com.", "nx.example.com."} {
				for _, qt := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeTXT} {
					askFrom(t, c.Server, ip, name, qt)
				}
				_, _ = c.Explain(context.Background(), ui.LookupRequest{Name: name, Peer: ip, Forward: true})
			}
			c.UIPeers()
			c.UISnapshot()
		})
	}
	wg.Wait()
	if !reflect.DeepEqual(shared, fresh) {
		t.Fatal("shared rules changed")
	}
}

func distinctGrant(i int) string {
	return fmt.Sprintf(`{"n%d.example.com": {"dns": ["192.0.2.53"], "translateid": 1}}`, i)
}

func TestRuleSetBudget(t *testing.T) {
	one := mustStaticRules(t, distinctGrant(10))
	for _, failing := range []bool{false, true} {
		c := newCallers(t)
		c.ruleSets.budget = 3*ruleSetCost(one) + 100
		for i := 10; i < 20; i++ {
			raw := []string{distinctGrant(i)}
			if failing {
				raw = append(raw, grantX)
			}
			c.grant(fmt.Sprintf("100.64.0.%d", i), raw...)
		}
		for i := 10; i < 20; i++ {
			ip := fmt.Sprintf("100.64.0.%d", i)
			cached := c.ruleSets.lookup(c.rules(t, ip)) != nil
			if cached != (i < 13) {
				t.Fatalf("failing=%v caller %d cached=%v", failing, i, cached)
			}
			// Cached and uncached callers get the same kind of answer.
			wantAddrs(t, askFrom(t, c.Server, ip, fmt.Sprintf("a.n%d.example.com.", i), dnsmessage.TypeAAAA), mustVia6(t, 1, "198.51.100.1"))
		}
		if c.ruleSets.bytes > c.ruleSets.budget || len(c.ruleSets.sets) != 3 {
			t.Fatalf("held %d bytes in %d sets", c.ruleSets.bytes, len(c.ruleSets.sets))
		}
	}
}

func TestRuleSetBudgetWithRulesFile(t *testing.T) {
	c := newCallers(t)
	withRules(t, c.Server, `{"example.org": {"dns": ["192.0.2.53"]}}`)
	c.RulesOnly = false
	c.grant("100.64.0.2", grantA)
	c.grant("100.64.0.3", grantA)
	a, b := c.rules(t, "100.64.0.2"), c.rules(t, "100.64.0.3")
	if !sameSlice(a, b) || len(a) != 2 {
		t.Fatal("merged rules not shared")
	}
	c.ruleSets.budget = c.ruleSets.bytes
	c.grant("100.64.0.4", grantB)
	got := c.rules(t, "100.64.0.4")
	if c.ruleSets.lookup(got) != nil || len(got) != 2 {
		t.Fatal("over-budget merge was cached or lost rules")
	}
}

func TestExpiredRuleSetsAreReleased(t *testing.T) {
	clk := newTestClock(time.Unix(1_700_000_000, 0))
	r := &ruleSets{now: clk.now}
	a, b := mustStaticRules(t, grantA), mustStaticRules(t, grantB)
	r.budget = 2 * ruleSetCost(a)
	r.share([]tailcfg.RawMessage{grantA}, a, time.Minute)
	r.remember(b, time.Minute)
	r.merge(a[0], [32]byte{1}, nil, true, time.Minute)
	if len(r.sets) != 2 {
		t.Fatalf("%d sets", len(r.sets))
	}
	clk.add(40 * time.Second)
	r.lookup(a)
	clk.add(40 * time.Second)
	// b has expired and makes room for a new set.
	n := mustStaticRules(t, grantB)
	r.remember(n, time.Minute)
	if r.lookup(b) != nil || r.lookup(a) == nil || r.lookup(n) == nil {
		t.Fatal("wrong entries after expiry")
	}
	clk.add(2 * time.Minute)
	r.sweepLocked(clk.now())
	if r.bytes != 0 || len(r.sets)+len(r.shared)+len(r.merged) != 0 {
		t.Fatalf("%d bytes left", r.bytes)
	}
}

func TestIdleRuleSetsAreReaped(t *testing.T) {
	r := &ruleSets{}
	r.remember(mustStaticRules(t, grantA), 10*time.Millisecond)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.RLock()
		done := r.bytes == 0 && !r.janitor
		r.mu.RUnlock()
		if done {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("idle entry not released")
}
