package cache

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/net/tsaddr"
)

// Cache is a generic time-based cache with automatic cleanup
type Cache[K comparable, V any] struct {
	mu        sync.RWMutex
	entries   map[K]*entry[V]
	inflight  map[K]*flight[V]
	ttl       time.Duration
	done      chan struct{}
	closeOnce sync.Once

	// negTTL and negKeep turn on negative caching: a loader error for a key
	// negKeep accepts is returned for negTTL without calling the loader.
	negTTL  time.Duration
	negKeep func(K, error) bool
	neg     map[K]*negEntry
}

type negEntry struct {
	err    error
	expiry time.Time
}

type flight[V any] struct {
	done chan struct{}
	val  V
	err  error
}

type entry[V any] struct {
	value  V
	expiry time.Time
}

// New creates a new cache with the specified TTL
func New[K comparable, V any](ttl time.Duration) *Cache[K, V] {
	c := &Cache[K, V]{
		entries:  make(map[K]*entry[V]),
		inflight: make(map[K]*flight[V]),
		neg:      make(map[K]*negEntry),
		ttl:      ttl,
		done:     make(chan struct{}),
	}
	if ttl > 0 {
		go c.cleanup()
	}
	return c
}

// SetNegative remembers loader errors for ttl when keep accepts the key and
// error. A nil keep accepts every error. A non-positive ttl turns negative
// caching off. Call it before the cache is used.
func (c *Cache[K, V]) SetNegative(ttl time.Duration, keep func(K, error) bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.negTTL = ttl
	c.negKeep = keep
	if ttl <= 0 {
		clear(c.neg)
	}
}

// NegativeLen reports how many remembered errors are unexpired.
func (c *Cache[K, V]) NegativeLen() int {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	n := 0
	now := time.Now()
	for _, e := range c.neg {
		if now.Before(e.expiry) {
			n++
		}
	}
	return n
}

// Len reports how many unexpired entries are stored.
func (c *Cache[K, V]) Len() int {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	n := 0
	now := time.Now()
	for _, e := range c.entries {
		if e != nil && now.Before(e.expiry) {
			n++
		}
	}
	return n
}

// TTL returns the lifetime of a cached value.
func (c *Cache[K, V]) TTL() time.Duration {
	if c == nil {
		return 0
	}
	return c.ttl
}

// Get retrieves a value from cache
func (c *Cache[K, V]) Get(key K) (V, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	var zero V
	e, exists := c.entries[key]
	if !exists || !time.Now().Before(e.expiry) {
		return zero, false
	}
	return e.value, true
}

// Set stores a value in cache
func (c *Cache[K, V]) Set(key K, value V) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.entries[key] = &entry[V]{
		value:  value,
		expiry: time.Now().Add(c.ttl),
	}
	delete(c.neg, key)
}

// GetOrSet atomically gets from cache or sets if not present.
// Concurrent callers for the same key share one loader call. With negative
// caching on, a remembered error is returned without calling loader.
func (c *Cache[K, V]) GetOrSet(key K, loader func() (V, error)) (V, error) {
	c.mu.Lock()
	now := time.Now()
	if e, exists := c.entries[key]; exists && now.Before(e.expiry) {
		value := e.value
		c.mu.Unlock()
		return value, nil
	}
	if n, ok := c.neg[key]; ok {
		if now.Before(n.expiry) {
			err := n.err
			c.mu.Unlock()
			var zero V
			return zero, err
		}
		delete(c.neg, key)
	}
	if f, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		<-f.done
		return f.val, f.err
	}
	f := &flight[V]{done: make(chan struct{})}
	c.inflight[key] = f
	c.mu.Unlock()

	// A panicking loader must still release waiters, then panic again so the
	// caller can answer the query.
	panicked := true
	defer func() {
		if !panicked {
			return
		}
		rec := recover()
		var zero V
		c.completeFlight(key, f, zero, fmt.Errorf("loader panic: %v", rec))
		panic(rec)
	}()
	value, err := loader()
	panicked = false
	c.completeFlight(key, f, value, err)
	return value, err
}

// Hit reports whether GetOrSetDetached would answer key without a load.
func (c *Cache[K, V]) Hit(key K) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	now := time.Now()
	if e, ok := c.entries[key]; ok && now.Before(e.expiry) {
		return true
	}
	if n, ok := c.neg[key]; ok && now.Before(n.expiry) {
		return true
	}
	_, ok := c.inflight[key]
	return ok
}

// GetOrSetDetached is GetOrSet with a loader that runs on its own context,
// bounded by timeout. The loader keeps the values of the first caller's ctx
// but not its cancellation. Each caller stops waiting when its own ctx ends,
// and the load still finishes for the others and fills the cache.
func (c *Cache[K, V]) GetOrSetDetached(ctx context.Context, key K, timeout time.Duration, loader func(context.Context) (V, error)) (V, error) {
	c.mu.Lock()
	now := time.Now()
	if e, exists := c.entries[key]; exists && now.Before(e.expiry) {
		value := e.value
		c.mu.Unlock()
		return value, nil
	}
	if n, ok := c.neg[key]; ok {
		if now.Before(n.expiry) {
			err := n.err
			c.mu.Unlock()
			var zero V
			return zero, err
		}
		delete(c.neg, key)
	}
	f, ok := c.inflight[key]
	if !ok {
		f = &flight[V]{done: make(chan struct{})}
		c.inflight[key] = f
		loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		go func() {
			defer cancel()
			var value V
			var err error
			defer func() {
				if rec := recover(); rec != nil {
					var zero V
					value, err = zero, fmt.Errorf("loader panic: %v", rec)
				}
				c.completeFlight(key, f, value, err)
			}()
			value, err = loader(loadCtx)
		}()
	}
	c.mu.Unlock()

	select {
	case <-f.done:
		return f.val, f.err
	case <-ctx.Done():
		var zero V
		return zero, ctx.Err()
	}
}

func (c *Cache[K, V]) completeFlight(key K, f *flight[V], value V, err error) {
	c.mu.Lock()
	if err == nil {
		c.entries[key] = &entry[V]{
			value:  value,
			expiry: time.Now().Add(c.ttl),
		}
	} else if c.negTTL > 0 && (c.negKeep == nil || c.negKeep(key, err)) {
		c.neg[key] = &negEntry{err: err, expiry: time.Now().Add(c.negTTL)}
	}
	delete(c.inflight, key)
	c.mu.Unlock()
	f.val = value
	f.err = err
	close(f.done)
}

func (c *Cache[K, V]) cleanup() {
	ticker := time.NewTicker(c.ttl)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			c.mu.Lock()
			now := time.Now()
			for key, e := range c.entries {
				if now.After(e.expiry) {
					delete(c.entries, key)
				}
			}
			for key, e := range c.neg {
				if now.After(e.expiry) {
					delete(c.neg, key)
				}
			}
			c.mu.Unlock()
		case <-c.done:
			return
		}
	}
}

// Close stops the cleanup goroutine. It is safe to call more than once.
func (c *Cache[K, V]) Close() {
	if c == nil {
		return
	}
	c.closeOnce.Do(func() { close(c.done) })
}

// WhoisCache caches whois lookups to reduce LocalAPI calls
type WhoisCache = Cache[string, *apitype.WhoIsResponse]

// NewWhoisCache creates a new whois cache with the specified TTL
func NewWhoisCache(ttl time.Duration) *WhoisCache {
	return New[string, *apitype.WhoIsResponse](ttl)
}

// NewWhoisCacheWithNegative is NewWhoisCache that also remembers a failed
// lookup for negTTL when the address is outside the Tailscale ranges. Such
// a client can never be identified, so asking again on every query only
// loads the LocalAPI. Failures for tailnet addresses are not remembered,
// because a new peer can be missing from the netmap for a moment.
func NewWhoisCacheWithNegative(ttl, negTTL time.Duration) *WhoisCache {
	c := NewWhoisCache(ttl)
	c.SetNegative(negTTL, func(key string, err error) bool {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return false
		}
		return !IsTailnetAddr(key)
	})
	return c
}

// IsTailnetAddr reports whether host is an address in the Tailscale CGNAT
// or ULA range. A host that does not parse is not.
func IsTailnetAddr(host string) bool {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return tsaddr.IsTailscaleIP(ip.Unmap())
}

// GrantCacheKey identifies cached grants for one source and capability.
// CapName keeps grants parsed from one capability separate from another.
type GrantCacheKey struct {
	Identity string
	CapName  string
}

// GrantCache caches parsed grants by source identity and capability name.
type GrantCache = Cache[GrantCacheKey, []grants.GrantConfig]

// NewGrantCache creates a new grant cache with the specified TTL.
func NewGrantCache(ttl time.Duration) *GrantCache {
	return New[GrantCacheKey, []grants.GrantConfig](ttl)
}
