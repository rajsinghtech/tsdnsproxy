package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/constants"
	"github.com/rajsinghtech/tsdnsproxy/internal/metrics"
	"golang.org/x/net/dns/dnsmessage"
)

func staleCache(clk *testClock) *answerCache {
	c := newAnswerCache(8, 0, time.Hour, nil)
	c.now = clk.now
	c.staleFor = time.Hour
	return c
}

// waitIdle waits for background refreshes to finish.
func waitIdle(t *testing.T, c *answerCache) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		n := len(c.flights)
		c.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("refresh did not finish")
}

func resolveA(t *testing.T, c *answerCache, id uint16, load func(context.Context) ([]byte, error)) (*dnsmessage.Message, cacheResult) {
	t.Helper()
	q := qmsg(id, "app.example.internal.")
	raw, res, err := c.resolve(context.Background(), q, newAnswerKey(q, grantSet(4), netip.Addr{}), load)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	return unpackMsg(t, raw), res
}

func staleLoad(ip [4]byte, ttl uint32) func(context.Context) ([]byte, error) {
	return func(context.Context) ([]byte, error) {
		return packedA(1, "app.example.internal.", ttl, ip), nil
	}
}

func onlyA(t *testing.T, msg *dnsmessage.Message) ([4]byte, uint32) {
	t.Helper()
	if msg.RCode != dnsmessage.RCodeSuccess || len(msg.Answers) != 1 {
		t.Fatalf("rcode %v answers %d", msg.RCode, len(msg.Answers))
	}
	a, ok := msg.Answers[0].Body.(*dnsmessage.AResource)
	if !ok {
		t.Fatalf("body %T", msg.Answers[0].Body)
	}
	return a.A, msg.Answers[0].Header.TTL
}

func TestServeStaleWhenRefreshFails(t *testing.T) {
	clk := newTestClock(time.Unix(1_700_000_000, 0))
	c := staleCache(clk)
	resolveA(t, c, 1, staleLoad([4]byte{10, 1, 2, 3}, 10))
	clk.add(time.Minute)

	var calls atomic.Int32
	fail := func(context.Context) ([]byte, error) {
		calls.Add(1)
		return nil, errors.New("upstream down")
	}
	msg, res := resolveA(t, c, 2, fail)
	if res != cacheStale {
		t.Fatalf("result %v", res)
	}
	ip, ttl := onlyA(t, msg)
	if ip != [4]byte{10, 1, 2, 3} || ttl != staleAnswerTTL || msg.ID != 2 {
		t.Fatalf("ip %v ttl %d id %d", ip, ttl, msg.ID)
	}

	// A failed refresh holds back the next one.
	clk.add(10 * time.Second)
	if _, res := resolveA(t, c, 3, fail); res != cacheStale || calls.Load() != 1 {
		t.Fatalf("result %v calls %d", res, calls.Load())
	}
	clk.add(staleRecheck)
	msg, res = resolveA(t, c, 4, staleLoad([4]byte{10, 9, 9, 9}, 60))
	if res != cacheMiss {
		t.Fatalf("result %v", res)
	}
	if ip, _ := onlyA(t, msg); ip != [4]byte{10, 9, 9, 9} {
		t.Fatalf("ip %v", ip)
	}
	if st := c.stats(); st.Stale != 2 {
		t.Fatalf("stale count %d", st.Stale)
	}
}

func TestServeStaleKeepsAnswerOverServfail(t *testing.T) {
	clk := newTestClock(time.Unix(1_700_000_000, 0))
	c := staleCache(clk)
	resolveA(t, c, 1, staleLoad([4]byte{10, 1, 2, 3}, 10))
	clk.add(time.Minute)
	servfail := func(context.Context) ([]byte, error) { return servfailTemplate(), nil }
	msg, res := resolveA(t, c, 2, servfail)
	if res != cacheStale {
		t.Fatalf("result %v", res)
	}
	if ip, _ := onlyA(t, msg); ip != [4]byte{10, 1, 2, 3} {
		t.Fatalf("ip %v", ip)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.items {
		if e.failed {
			t.Fatal("SERVFAIL replaced the stale answer")
		}
	}
}

func TestServeStaleWindowEnds(t *testing.T) {
	clk := newTestClock(time.Unix(1_700_000_000, 0))
	c := staleCache(clk)
	resolveA(t, c, 1, staleLoad([4]byte{10, 1, 2, 3}, 10))
	clk.add(2 * time.Hour)
	q := qmsg(2, "app.example.internal.")
	_, _, err := c.resolve(context.Background(), q, newAnswerKey(q, grantSet(4), netip.Addr{}), func(context.Context) ([]byte, error) {
		return nil, errors.New("upstream down")
	})
	if err == nil {
		t.Fatal("expired answer served past the stale window")
	}
	if st := c.stats(); st.Stale != 0 {
		t.Fatalf("stale count %d", st.Stale)
	}
}

func TestServeStaleOffDropsExpired(t *testing.T) {
	clk := newTestClock(time.Unix(1_700_000_000, 0))
	c := staleCache(clk)
	c.staleFor = 0
	resolveA(t, c, 1, staleLoad([4]byte{10, 1, 2, 3}, 10))
	clk.add(time.Minute)
	msg, res := resolveA(t, c, 2, func(context.Context) ([]byte, error) { return servfailTemplate(), nil })
	if res != cacheMiss || msg.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("result %v rcode %v", res, msg.RCode)
	}
}

func TestServeStaleNeverServesServfail(t *testing.T) {
	clk := newTestClock(time.Unix(1_700_000_000, 0))
	c := staleCache(clk)
	resolveA(t, c, 1, func(context.Context) ([]byte, error) { return servfailTemplate(), nil })
	clk.add(time.Minute)
	msg, res := resolveA(t, c, 2, staleLoad([4]byte{10, 1, 2, 3}, 10))
	if res != cacheMiss {
		t.Fatalf("result %v", res)
	}
	if ip, _ := onlyA(t, msg); ip != [4]byte{10, 1, 2, 3} {
		t.Fatalf("ip %v", ip)
	}
}

func TestServeStaleWhenRefreshIsSlow(t *testing.T) {
	clk := newTestClock(time.Unix(1_700_000_000, 0))
	c := staleCache(clk)
	c.staleWait = 50 * time.Millisecond
	resolveA(t, c, 1, staleLoad([4]byte{10, 1, 2, 3}, 10))
	clk.add(time.Minute)

	release := make(chan struct{})
	slow := func(context.Context) ([]byte, error) {
		<-release
		return packedA(1, "app.example.internal.", 60, [4]byte{10, 4, 5, 6}), nil
	}
	start := time.Now()
	msg, res := resolveA(t, c, 2, slow)
	if res != cacheStale || time.Since(start) > time.Second {
		t.Fatalf("result %v after %v", res, time.Since(start))
	}
	if ip, _ := onlyA(t, msg); ip != [4]byte{10, 1, 2, 3} {
		t.Fatalf("ip %v", ip)
	}
	close(release)
	waitIdle(t, c)
	msg, res = resolveA(t, c, 3, func(context.Context) ([]byte, error) {
		t.Error("fresh answer was loaded again")
		return nil, errors.New("unexpected")
	})
	if ip, _ := onlyA(t, msg); res != cacheHit || ip != [4]byte{10, 4, 5, 6} {
		t.Fatalf("result %v ip %v", res, ip)
	}
}

func TestServeStaleRefreshPanicIsContained(t *testing.T) {
	clk := newTestClock(time.Unix(1_700_000_000, 0))
	c := staleCache(clk)
	resolveA(t, c, 1, staleLoad([4]byte{10, 1, 2, 3}, 10))
	clk.add(time.Minute)
	msg, res := resolveA(t, c, 2, func(context.Context) ([]byte, error) { panic("boom") })
	if ip, _ := onlyA(t, msg); res != cacheStale || ip != [4]byte{10, 1, 2, 3} {
		t.Fatalf("result %v ip %v", res, ip)
	}
}

func TestPrefetchRefreshesBeforeExpiry(t *testing.T) {
	clk := newTestClock(time.Unix(1_700_000_000, 0))
	c := newAnswerCache(8, 0, time.Hour, nil)
	c.now = clk.now
	resolveA(t, c, 1, staleLoad([4]byte{10, 1, 2, 3}, 100))

	var calls atomic.Int32
	next := func(context.Context) ([]byte, error) {
		calls.Add(1)
		return packedA(1, "app.example.internal.", 100, [4]byte{10, 4, 5, 6}), nil
	}
	clk.add(50 * time.Second)
	if _, res := resolveA(t, c, 2, next); res != cacheHit || calls.Load() != 0 {
		t.Fatalf("early prefetch: result %v calls %d", res, calls.Load())
	}
	clk.add(45 * time.Second)
	msg, res := resolveA(t, c, 3, next)
	if ip, _ := onlyA(t, msg); res != cacheHit || ip != [4]byte{10, 1, 2, 3} {
		t.Fatalf("result %v ip %v", res, ip)
	}
	waitIdle(t, c)
	if calls.Load() != 1 {
		t.Fatalf("prefetch calls %d", calls.Load())
	}
	msg, res = resolveA(t, c, 4, next)
	ip, ttl := onlyA(t, msg)
	if res != cacheHit || ip != [4]byte{10, 4, 5, 6} || ttl != 100 {
		t.Fatalf("result %v ip %v ttl %d", res, ip, ttl)
	}
}

// staleRewriteRule rewrites example.ts.net to example.internal on upstream.
func staleRewriteRule(upstream string) string {
	return `{"example.ts.net": {
		"dns": ["direct://` + upstream + `"],
		"rewrite": "example.internal",
		"timeout": "100ms",
		"retries": 0
	}}`
}

func TestServeStaleRewriteTargetEndToEnd(t *testing.T) {
	var down atomic.Bool
	upstream := serveZoneDNS(t, func(q dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource, bool) {
		if down.Load() {
			return 0, nil, true
		}
		if q.Name.String() != "app.example.internal." {
			return dnsmessage.RCodeNameError, nil, false
		}
		return dnsmessage.RCodeSuccess, []dnsmessage.Resource{zoneA(q, "10.1.2.3")}, false
	})
	server := zoneTestServer(t, nil)
	server.Logf = func(string, ...any) {}
	withRules(t, server, staleRewriteRule(upstream.addr))
	clk := newTestClock(time.Unix(1_700_000_000, 0))
	server.answers = staleCache(clk)

	client := net.IPv4(100, 64, 0, 2)
	first := askServer(t, server, client, 1, "app.example.ts.net.", dnsmessage.TypeA)
	if ip, _ := onlyA(t, first); ip != [4]byte{10, 1, 2, 3} {
		t.Fatalf("ip %v", ip)
	}

	down.Store(true)
	clk.add(2 * time.Minute)
	start := time.Now()
	stale := askServer(t, server, client, 2, "app.example.ts.net.", dnsmessage.TypeA)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("stale answer took %v", d)
	}
	ip, ttl := onlyA(t, stale)
	if ip != [4]byte{10, 1, 2, 3} || ttl != staleAnswerTTL {
		t.Fatalf("ip %v ttl %d", ip, ttl)
	}
	if name := stale.Answers[0].Header.Name.String(); name != "app.example.ts.net." {
		t.Fatalf("answer name %s", name)
	}
	waitIdle(t, server.answers)
}

func TestRuleTimeoutMovesToNextUpstream(t *testing.T) {
	dead := serveBlackhole(t)
	live := serveZoneDNS(t, answerFor("10.1.2.3", ""))
	server := zoneTestServer(t, nil)
	withRules(t, server, `{"example.internal": {
		"dns": ["direct://`+dead+`", "direct://`+live.addr+`"],
		"timeout": "150ms",
		"retries": 0
	}}`)
	start := time.Now()
	msg := askServer(t, server, net.IPv4(100, 64, 0, 2), 1, "app.example.internal.", dnsmessage.TypeA)
	if d := time.Since(start); d > time.Second {
		t.Fatalf("answer took %v, rule timeout ignored", d)
	}
	if ip, _ := onlyA(t, msg); ip != [4]byte{10, 1, 2, 3} {
		t.Fatalf("ip %v", ip)
	}
}

func TestRuleRetriesAskAgain(t *testing.T) {
	for _, tc := range []struct {
		retries int
		want    dnsmessage.RCode
	}{
		{0, dnsmessage.RCodeServerFailure},
		{1, dnsmessage.RCodeSuccess},
	} {
		var seen atomic.Int32
		flaky := serveZoneDNS(t, func(q dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource, bool) {
			if seen.Add(1) == 1 {
				return 0, nil, true
			}
			return dnsmessage.RCodeSuccess, []dnsmessage.Resource{zoneA(q, "10.1.2.3")}, false
		})
		server := zoneTestServer(t, nil)
		retries := "0"
		if tc.retries == 1 {
			retries = "1"
		}
		withRules(t, server, `{"example.internal": {
			"dns": ["direct://`+flaky.addr+`"],
			"timeout": "300ms",
			"retries": `+retries+`
		}}`)
		m := metrics.New(metrics.Options{})
		server.Metrics = m
		msg := askServer(t, server, net.IPv4(100, 64, 0, 2), 1, "app.example.internal.", dnsmessage.TypeA)
		if msg.RCode != tc.want {
			t.Fatalf("retries %d: rcode %v", tc.retries, msg.RCode)
		}
		// Retry passes stay inside one per-rule upstream ask.
		body := metricText(t, m)
		if want := `tsdnsproxy_rule_upstream_duration_seconds_count{kind="forward",rule="example.internal"} 1`; !strings.Contains(body, want) {
			t.Errorf("retries %d: missing %s\n%s", tc.retries, want, body)
		}
		failed := strings.Contains(body, `tsdnsproxy_rule_upstream_errors_total{kind="forward",rule="example.internal"} 1`)
		if failed != (tc.retries == 0) {
			t.Errorf("retries %d: upstream error counted = %v\n%s", tc.retries, failed, body)
		}
	}
}

// serveBlackhole reads UDP and accepts TCP on one port and never answers.
func serveBlackhole(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		_ = pc.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		buf := make([]byte, 512)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
		}
	}()
	return ln.Addr().String()
}

func TestServerCacheDefaults(t *testing.T) {
	s := &Server{AnswerCacheSize: 16, ServeStale: time.Hour}
	s.ensureRuntime()
	if s.answers == nil {
		t.Fatal("a positive cache size did not turn the cache on")
	}
	if s.answers.staleWait != constants.DefaultServeStaleClientTimeout || s.answers.staleFor != time.Hour {
		t.Fatalf("staleWait %v staleFor %v", s.answers.staleWait, s.answers.staleFor)
	}
	off := &Server{}
	off.ensureRuntime()
	if off.answers != nil {
		t.Fatal("a zero cache size left the cache on")
	}
}
