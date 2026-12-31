package cache

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/client/tailscale/apitype"
)

var errNotPeer = errors.New("no match for IP:port")

func TestNegativeCachingOffByDefault(t *testing.T) {
	c := New[string, int](time.Minute)
	defer c.Close()
	calls := 0
	for range 3 {
		if _, err := c.GetOrSet("k", func() (int, error) { calls++; return 0, errNotPeer }); !errors.Is(err, errNotPeer) {
			t.Fatalf("err = %v", err)
		}
	}
	if calls != 3 {
		t.Fatalf("loader calls = %d, want 3 without negative caching", calls)
	}
	if c.NegativeLen() != 0 {
		t.Fatalf("negative entries = %d", c.NegativeLen())
	}
}

func TestNegativeCachingRemembersErrors(t *testing.T) {
	c := New[string, int](time.Minute)
	defer c.Close()
	c.SetNegative(time.Minute, nil)
	calls := 0
	load := func() (int, error) { calls++; return 0, errNotPeer }
	for range 5 {
		if _, err := c.GetOrSet("k", load); !errors.Is(err, errNotPeer) {
			t.Fatalf("err = %v, want the remembered error", err)
		}
	}
	if calls != 1 {
		t.Fatalf("loader calls = %d, want 1", calls)
	}
	if c.NegativeLen() != 1 || c.Len() != 0 {
		t.Fatalf("neg=%d pos=%d", c.NegativeLen(), c.Len())
	}
}

func TestNegativeCachingExpires(t *testing.T) {
	c := New[string, int](time.Minute)
	defer c.Close()
	c.SetNegative(20*time.Millisecond, nil)
	calls := 0
	_, _ = c.GetOrSet("k", func() (int, error) { calls++; return 0, errNotPeer })
	time.Sleep(40 * time.Millisecond)
	v, err := c.GetOrSet("k", func() (int, error) { calls++; return 7, nil })
	if err != nil || v != 7 {
		t.Fatalf("after expiry got %d, %v", v, err)
	}
	if calls != 2 {
		t.Fatalf("loader calls = %d, want 2", calls)
	}
	if c.NegativeLen() != 0 {
		t.Fatalf("expired negative entry kept: %d", c.NegativeLen())
	}
	// The success is cached normally.
	if v, err := c.GetOrSet("k", func() (int, error) { t.Fatal("loader called for cached value"); return 0, nil }); err != nil || v != 7 {
		t.Fatalf("cached value %d, %v", v, err)
	}
}

func TestNegativeCachingFilter(t *testing.T) {
	c := New[string, int](time.Minute)
	defer c.Close()
	c.SetNegative(time.Minute, func(k string, err error) bool { return k == "keep" && errors.Is(err, errNotPeer) })
	calls := map[string]int{}
	for range 3 {
		for _, k := range []string{"keep", "skip"} {
			_, _ = c.GetOrSet(k, func() (int, error) { calls[k]++; return 0, errNotPeer })
		}
		_, _ = c.GetOrSet("other-err", func() (int, error) { calls["other-err"]++; return 0, errors.New("transient") })
	}
	if calls["keep"] != 1 || calls["skip"] != 3 || calls["other-err"] != 3 {
		t.Fatalf("loader calls = %v", calls)
	}
}

func TestSetClearsNegativeEntry(t *testing.T) {
	c := New[string, int](time.Minute)
	defer c.Close()
	c.SetNegative(time.Minute, nil)
	_, _ = c.GetOrSet("k", func() (int, error) { return 0, errNotPeer })
	c.Set("k", 3)
	if c.NegativeLen() != 0 {
		t.Fatal("Set kept the negative entry")
	}
	v, err := c.GetOrSet("k", func() (int, error) { return 0, errNotPeer })
	if err != nil || v != 3 {
		t.Fatalf("got %d, %v", v, err)
	}
}

func TestSetNegativeOffClearsEntries(t *testing.T) {
	c := New[string, int](time.Minute)
	defer c.Close()
	c.SetNegative(time.Minute, nil)
	_, _ = c.GetOrSet("k", func() (int, error) { return 0, errNotPeer })
	c.SetNegative(0, nil)
	if c.NegativeLen() != 0 {
		t.Fatal("negative entries kept after turning negative caching off")
	}
	calls := 0
	_, _ = c.GetOrSet("k", func() (int, error) { calls++; return 0, errNotPeer })
	_, _ = c.GetOrSet("k", func() (int, error) { calls++; return 0, errNotPeer })
	if calls != 2 {
		t.Fatalf("loader calls = %d, want 2", calls)
	}
}

func TestNegativeCachingConcurrentSingleLoad(t *testing.T) {
	c := New[string, int](time.Minute)
	defer c.Close()
	c.SetNegative(time.Minute, nil)
	var calls atomic.Int32
	release := make(chan struct{})
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.GetOrSet("k", func() (int, error) {
				calls.Add(1)
				<-release
				return 0, errNotPeer
			})
			if !errors.Is(err, errNotPeer) {
				t.Errorf("err = %v", err)
			}
		}()
	}
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	for range 5 {
		_, _ = c.GetOrSet("k", func() (int, error) { calls.Add(1); return 0, errNotPeer })
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("loader calls = %d, want 1", n)
	}
}

func TestNegativeCleanup(t *testing.T) {
	c := New[string, int](10 * time.Millisecond)
	defer c.Close()
	c.SetNegative(5*time.Millisecond, nil)
	_, _ = c.GetOrSet("k", func() (int, error) { return 0, errNotPeer })
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.RLock()
		n := len(c.neg)
		c.mu.RUnlock()
		if n == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("cleanup left an expired negative entry")
}

func TestWhoisCacheNegativeOnlyOutsideTailnet(t *testing.T) {
	wc := NewWhoisCacheWithNegative(time.Minute, time.Minute)
	defer wc.Close()
	calls := map[string]int{}
	for range 4 {
		for _, ip := range []string{"203.0.113.10", "198.51.100.5", "::ffff:" + "198.51.100.6", "100.64.0.1", "fd7a:115c:a1e0::1", "not-an-ip"} {
			_, err := wc.GetOrSet(ip, func() (*apitype.WhoIsResponse, error) {
				calls[ip]++
				return nil, errNotPeer
			})
			if !errors.Is(err, errNotPeer) {
				t.Fatalf("%s: err = %v", ip, err)
			}
		}
	}
	want := map[string]int{
		"203.0.113.10":             1,
		"198.51.100.5":             1,
		"::ffff:" + "198.51.100.6": 1,
		"100.64.0.1":               4,
		"fd7a:115c:a1e0::1":        4,
		"not-an-ip":                1,
	}
	for ip, n := range want {
		if calls[ip] != n {
			t.Errorf("%s: loader calls = %d, want %d", ip, calls[ip], n)
		}
	}
	// A tailnet address that resolves is cached positively as before.
	resp := &apitype.WhoIsResponse{}
	got, err := wc.GetOrSet("100.64.0.2", func() (*apitype.WhoIsResponse, error) { return resp, nil })
	if err != nil || got != resp {
		t.Fatalf("got %v, %v", got, err)
	}
	if cached, ok := wc.Get("100.64.0.2"); !ok || cached != resp {
		t.Fatal("positive whois not cached")
	}
}

func TestIsTailnetAddr(t *testing.T) {
	for host, want := range map[string]bool{
		"100.64.0.1":             true,
		"100.127.255.254":        true,
		"fd7a:115c:a1e0::5":      true,
		"::ffff:" + "100.64.0.1": true,
		"203.0.113.1":            false,
		"":                       false,
		"example.com":            false,
		"2001:db8::1":            false,
	} {
		if got := IsTailnetAddr(host); got != want {
			t.Errorf("IsTailnetAddr(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestDetachedUsesNegativeCache(t *testing.T) {
	c := New[string, int](time.Minute)
	defer c.Close()
	c.SetNegative(time.Minute, nil)
	calls := 0
	load := func(context.Context) (int, error) { calls++; return 0, errors.New("no") }
	for range 2 {
		if _, err := c.GetOrSetDetached(context.Background(), "k", time.Second, load); err == nil {
			t.Fatal("want error")
		}
	}
	if calls != 1 || !c.Hit("k") {
		t.Fatalf("calls = %d", calls)
	}
}
