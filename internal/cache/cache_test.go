package cache

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"tailscale.com/client/tailscale/apitype"
)

func TestBasicOperations(t *testing.T) {
	c := New[string, string](time.Minute)
	defer c.Close()

	// Test Get on empty cache
	_, found := c.Get("key1")
	if found {
		t.Error("expected not found for empty cache")
	}

	// Test Set and Get
	c.Set("key1", "value1")
	val, found := c.Get("key1")
	if !found {
		t.Error("expected to find key1")
	}
	if val != "value1" {
		t.Errorf("expected value1, got %s", val)
	}

	// Test overwrite
	c.Set("key1", "value2")
	val, found = c.Get("key1")
	if !found {
		t.Error("expected to find key1")
	}
	if val != "value2" {
		t.Errorf("expected value2, got %s", val)
	}

	// Test multiple keys
	c.Set("key2", "value3")
	c.Set("key3", "value4")

	val2, found2 := c.Get("key2")
	val3, found3 := c.Get("key3")

	if !found2 || val2 != "value3" {
		t.Errorf("expected key2=value3, got found=%v, val=%s", found2, val2)
	}
	if !found3 || val3 != "value4" {
		t.Errorf("expected key3=value4, got found=%v, val=%s", found3, val3)
	}
}

func TestTTLExpiration(t *testing.T) {
	c := New[string, int](50 * time.Millisecond)
	defer c.Close()

	c.Set("key1", 100)

	// Should find immediately
	val, found := c.Get("key1")
	if !found || val != 100 {
		t.Errorf("expected to find key1=100, got found=%v, val=%d", found, val)
	}

	// Wait for expiration
	time.Sleep(60 * time.Millisecond)

	// Should not find after TTL
	_, found = c.Get("key1")
	if found {
		t.Error("expected key1 to be expired")
	}

	// Set new value after expiration
	c.Set("key1", 200)
	val, found = c.Get("key1")
	if !found || val != 200 {
		t.Errorf("expected to find key1=200, got found=%v, val=%d", found, val)
	}
}

func TestGetOrSet(t *testing.T) {
	c := New[string, string](time.Minute)
	defer c.Close()

	loadCount := 0
	loader := func() (string, error) {
		loadCount++
		return "loaded", nil
	}

	// First call should load
	val, err := c.GetOrSet("key1", loader)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != "loaded" {
		t.Errorf("expected loaded, got %s", val)
	}
	if loadCount != 1 {
		t.Errorf("expected load count 1, got %d", loadCount)
	}

	// Second call should use cache
	val, err = c.GetOrSet("key1", loader)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != "loaded" {
		t.Errorf("expected loaded, got %s", val)
	}
	if loadCount != 1 {
		t.Errorf("expected load count still 1, got %d", loadCount)
	}

	// Test error handling
	errorLoader := func() (string, error) {
		return "", errors.New("load failed")
	}

	val, err = c.GetOrSet("key2", errorLoader)
	if err == nil {
		t.Error("expected error")
	}
	if val != "" {
		t.Errorf("expected empty value on error, got %s", val)
	}

	// Verify error didn't cache anything
	_, found := c.Get("key2")
	if found {
		t.Error("expected key2 not to be cached after error")
	}
}

func TestConcurrentAccess(t *testing.T) {
	c := New[int, int](time.Minute)
	defer c.Close()

	const numGoroutines = 100
	const numOperations = 1000

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < numOperations; j++ {
				key := j % 10
				c.Set(key, id*1000+j)
				_, _ = c.Get(key)
			}
		}(i)
	}

	wg.Wait()

	// Verify cache still works
	c.Set(999, 999)
	val, found := c.Get(999)
	if !found || val != 999 {
		t.Errorf("expected 999, got found=%v, val=%d", found, val)
	}
}

func TestGetOrSetConcurrency(t *testing.T) {
	c := New[string, int](time.Minute)
	defer c.Close()

	const numGoroutines = 50
	var loadCount atomic.Int32
	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	loader := func() (int, error) {
		loadCount.Add(1)
		time.Sleep(10 * time.Millisecond) // Simulate slow load
		return 42, nil
	}

	// All goroutines try to load the same key
	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			val, err := c.GetOrSet("shared-key", loader)
			if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if val != 42 {
				t.Errorf("expected 42, got %d", val)
			}
		}()
	}

	wg.Wait()

	if got := loadCount.Load(); got != 1 {
		t.Fatalf("loader called %d times, want 1", got)
	}
}

func TestCleanup(t *testing.T) {
	c := New[string, string](50 * time.Millisecond)
	defer c.Close()

	// Add entries
	for i := 0; i < 10; i++ {
		c.Set(string(rune('a'+i)), "value")
	}

	// Verify all are present
	for i := 0; i < 10; i++ {
		_, found := c.Get(string(rune('a' + i)))
		if !found {
			t.Errorf("expected to find key %c", 'a'+i)
		}
	}

	// Wait for cleanup cycle (TTL + buffer)
	time.Sleep(100 * time.Millisecond)

	// Add a new entry to verify cache still works
	c.Set("new", "value")

	// Old entries should be gone
	for i := 0; i < 10; i++ {
		_, found := c.Get(string(rune('a' + i)))
		if found {
			t.Errorf("expected key %c to be cleaned up", 'a'+i)
		}
	}

	// New entry should be present
	val, found := c.Get("new")
	if !found || val != "value" {
		t.Error("expected to find new entry")
	}
}

func TestCloseStopsCleanup(t *testing.T) {
	c := New[string, string](50 * time.Millisecond)

	// Add entry first
	c.Set("key", "value")

	// Close to stop cleanup goroutine
	c.Close()

	// Cache should still function for basic operations
	val, found := c.Get("key")
	if !found || val != "value" {
		t.Error("cache should still work after close")
	}

	// Wait longer than TTL
	time.Sleep(60 * time.Millisecond)

	// Entry has expired but cleanup goroutine is stopped,
	// so Get will check expiry and return false
	_, found = c.Get("key")
	if found {
		t.Error("Get should return false for expired entry")
	}

	// But the entry is still in the map (not cleaned up)
	c.mu.RLock()
	_, exists := c.entries["key"]
	c.mu.RUnlock()
	if !exists {
		t.Error("expired entry should still exist in map after close (cleanup stopped)")
	}
}

func TestWhoisCache(t *testing.T) {
	wc := NewWhoisCache(time.Minute)
	defer wc.Close()

	// Note: WhoIsResponse is defined in tailscale.com/client/tailscale/apitype
	// We'll use a simple test that just verifies caching works with this type
	whois1 := &apitype.WhoIsResponse{}

	wc.Set("192.168.1.1", whois1)

	cached, found := wc.Get("192.168.1.1")
	if !found {
		t.Error("expected to find cached whois")
	}
	if cached != whois1 {
		t.Error("expected same whois response object")
	}
}

func TestGrantCacheSeparatesCapNames(t *testing.T) {
	gc := NewGrantCache(time.Minute)
	defer gc.Close()

	const custom = "example.com/cap/dns"
	customKey := GrantCacheKey{Identity: "node.example.com", CapName: custom}
	defaultKey := GrantCacheKey{Identity: "node.example.com", CapName: grants.DefaultCapName}
	if customKey == defaultKey {
		t.Fatal("capability names must not share a grant cache key")
	}

	gc.Set(customKey, []grants.GrantConfig{
		{"custom.example": grants.DNSGrant{DNS: []string{"10.9.0.1:53"}}},
	})
	if _, found := gc.Get(defaultKey); found {
		t.Fatal("default capability name must not see grants cached for a custom name")
	}
	if _, found := gc.Get(customKey); !found {
		t.Fatal("custom capability grants were not cached")
	}
}

func TestGrantCache(t *testing.T) {
	gc := NewGrantCache(time.Minute)
	defer gc.Close()

	// GrantConfig is a map[string]DNSGrant
	grants1 := []grants.GrantConfig{
		{
			"example.com": grants.DNSGrant{
				DNS:     []string{"8.8.8.8:53"},
				Rewrite: "internal.example.com",
			},
		},
		{
			"cluster.local": grants.DNSGrant{
				DNS:         []string{"10.0.0.1:53"},
				TranslateID: intPtr(1),
			},
		},
	}

	key := GrantCacheKey{Identity: "user@example.com", CapName: grants.DefaultCapName}
	gc.Set(key, grants1)

	cached, found := gc.Get(key)
	if !found {
		t.Error("expected to find cached grants")
	}
	if len(cached) != 2 {
		t.Errorf("expected 2 grants, got %d", len(cached))
	}

	// Check first grant config
	if grant, ok := cached[0]["example.com"]; !ok {
		t.Error("expected example.com in first grant config")
	} else {
		if grant.Rewrite != "internal.example.com" {
			t.Errorf("expected rewrite internal.example.com, got %s", grant.Rewrite)
		}
		if len(grant.DNS) != 1 || grant.DNS[0] != "8.8.8.8:53" {
			t.Errorf("expected DNS [8.8.8.8:53], got %v", grant.DNS)
		}
	}

	// Check second grant config
	if grant, ok := cached[1]["cluster.local"]; !ok {
		t.Error("expected cluster.local in second grant config")
	} else {
		if grant.TranslateID == nil || *grant.TranslateID != 1 {
			t.Errorf("expected TranslateID 1, got %v", grant.TranslateID)
		}
	}
}

func TestZeroValueHandling(t *testing.T) {
	// Test with pointer types
	c1 := New[string, *string](time.Minute)
	defer c1.Close()

	var nilStr *string
	c1.Set("key", nilStr)

	val, found := c1.Get("key")
	if !found {
		t.Error("expected to find nil value")
	}
	if val != nil {
		t.Error("expected nil value")
	}

	// Test with slice types
	c2 := New[string, []int](time.Minute)
	defer c2.Close()

	c2.Set("key", nil)

	val2, found := c2.Get("key")
	if !found {
		t.Error("expected to find nil slice")
	}
	if val2 != nil {
		t.Error("expected nil slice")
	}

	// Test with empty slice
	c2.Set("key2", []int{})
	val3, found := c2.Get("key2")
	if !found {
		t.Error("expected to find empty slice")
	}
	if len(val3) != 0 {
		t.Error("expected empty slice")
	}
}

func BenchmarkCacheGet(b *testing.B) {
	c := New[int, string](time.Minute)
	defer c.Close()

	// Pre-populate cache
	for i := 0; i < 1000; i++ {
		c.Set(i, "value")
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			_, _ = c.Get(i % 1000)
			i++
		}
	})
}

func BenchmarkCacheSet(b *testing.B) {
	c := New[int, string](time.Minute)
	defer c.Close()

	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			c.Set(i, "value")
			i++
		}
	})
}

func TestZeroTTLAndDoubleClose(t *testing.T) {
	c := New[string, string](0)
	c.Set("k", "v")
	if _, ok := c.Get("k"); ok {
		t.Fatal("zero ttl should not return a live entry")
	}
	c.Close()
	c.Close()
}

func BenchmarkCacheGetOrSet(b *testing.B) {
	c := New[int, string](time.Minute)
	defer c.Close()

	loader := func() (string, error) {
		return "loaded", nil
	}

	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			_, _ = c.GetOrSet(i%100, loader)
			i++
		}
	})
}

func intPtr(v int) *int { return &v }

func TestGetOrSetDetachedSurvivesCanceledCaller(t *testing.T) {
	c := New[string, string](time.Minute)
	defer c.Close()
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	load := func(ctx context.Context) (string, error) {
		calls.Add(1)
		close(started)
		<-release
		if _, ok := ctx.Deadline(); !ok {
			return "", errors.New("load has no deadline")
		}
		return "value", ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() {
		_, err := c.GetOrSetDetached(ctx, "k", time.Minute, load)
		first <- err
	}()
	<-started
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("first caller: %v", err)
	}
	second := make(chan string, 1)
	go func() {
		v, _ := c.GetOrSetDetached(context.Background(), "k", time.Minute, load)
		second <- v
	}()
	close(release)
	if v := <-second; v != "value" {
		t.Fatalf("second caller got %q", v)
	}
	if v, err := c.GetOrSetDetached(context.Background(), "k", time.Minute, load); v != "value" || err != nil {
		t.Fatalf("cached %q %v", v, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("loader ran %d times", calls.Load())
	}
}

func TestGetOrSetDetachedFailures(t *testing.T) {
	c := New[string, string](time.Minute)
	defer c.Close()
	boom := errors.New("boom")
	if _, err := c.GetOrSetDetached(context.Background(), "k", time.Minute, func(context.Context) (string, error) {
		return "", boom
	}); !errors.Is(err, boom) {
		t.Fatalf("err %v", err)
	}
	if _, err := c.GetOrSetDetached(context.Background(), "k", time.Minute, func(context.Context) (string, error) {
		panic("boom")
	}); err == nil {
		t.Fatal("a panicking loader returned no error")
	}
	if _, err := c.GetOrSetDetached(context.Background(), "k", 20*time.Millisecond, func(ctx context.Context) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v", err)
	}
	if c.Len() != 0 {
		t.Fatal("a failure was cached")
	}
}
