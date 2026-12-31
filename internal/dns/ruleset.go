package dns

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/rajsinghtech/tsdnsproxy/internal/constants"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"tailscale.com/tailcfg"
)

// ruleSetBudget bounds the estimated bytes held by all prepared rule sets.
// Sets that do not fit are served without preparation.
const ruleSetBudget = 32 << 20

// ruleSet is what every query derives from one immutable list of rules.
type ruleSet struct {
	hash        [32]byte
	bindsSource bool
	hasService  bool
	index       *grants.Index
}

func prepareRuleSet(cfgs []grants.GrantConfig) *ruleSet {
	return &ruleSet{
		hash:        policyHash(cfgs),
		bindsSource: policyBindsSource(cfgs),
		hasService:  policyHasService(cfgs),
		index:       grants.NewIndex(cfgs),
	}
}

// ruleSetKey identifies a slice of rules by its backing array. The cache
// keeps the slice alive, so the address cannot be reused while it is a key.
type ruleSetKey struct {
	first *grants.GrantConfig
	n     int
}

func keyOf(cfgs []grants.GrantConfig) ruleSetKey {
	return ruleSetKey{first: &cfgs[0], n: len(cfgs)}
}

type mergedKey struct {
	file      [32]byte
	acl       ruleSetKey
	rulesOnly bool
}

type ruleSetEntry struct {
	cfgs   []grants.GrantConfig
	acl    []grants.GrantConfig // keeps merged.acl's address unique
	set    *ruleSet
	cost   int
	shared *[32]byte
	merged *mergedKey
	used   atomic.Int64 // unix nanoseconds of the last use
}

// ruleSets holds prepared rule sets within a byte budget. Callers whose raw
// grants are identical and in the same order share one set. An entry unused
// for ttl is released. Slices it does not hold are evaluated directly.
type ruleSets struct {
	mu      sync.RWMutex
	sets    map[ruleSetKey]*ruleSetEntry
	shared  map[[32]byte]*ruleSetEntry
	merged  map[mergedKey]*ruleSetEntry
	bytes   int
	ttl     time.Duration
	swept   time.Time
	janitor bool

	// budget and now override the defaults in tests.
	budget int
	now    func() time.Time
}

var emptyRuleSet = sync.OnceValue(func() *ruleSet { return prepareRuleSet(nil) })

func (r *ruleSets) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

func (r *ruleSets) limit() int {
	if r.budget > 0 {
		return r.budget
	}
	return ruleSetBudget
}

// touch extends e's life, writing at most once a second.
func (r *ruleSets) touch(e *ruleSetEntry) {
	now := r.clock().UnixNano()
	if now-e.used.Load() > int64(time.Second) {
		e.used.Store(now)
	}
}

func (r *ruleSets) lookup(cfgs []grants.GrantConfig) *ruleSet {
	if len(cfgs) == 0 {
		return emptyRuleSet()
	}
	r.mu.RLock()
	e := r.sets[keyOf(cfgs)]
	r.mu.RUnlock()
	if e == nil {
		return nil
	}
	r.touch(e)
	return e.set
}

// grantsDigest identifies raw grant values in order, since order decides ties.
func grantsDigest(raw []tailcfg.RawMessage) [32]byte {
	h := sha256.New()
	var n [8]byte
	for _, v := range raw {
		binary.BigEndian.PutUint64(n[:], uint64(len(v)))
		h.Write(n[:])
		h.Write([]byte(v))
	}
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

// share returns the shared copy of cfgs, which were parsed cleanly from raw.
// When the budget is full it returns cfgs unprepared.
func (r *ruleSets) share(raw []tailcfg.RawMessage, cfgs []grants.GrantConfig, ttl time.Duration) []grants.GrantConfig {
	if len(cfgs) == 0 {
		return cfgs
	}
	sum := grantsDigest(raw)
	r.mu.RLock()
	e := r.shared[sum]
	r.mu.RUnlock()
	if e != nil {
		r.touch(e)
		return e.cfgs
	}
	return r.admit(&ruleSetEntry{cfgs: cfgs, shared: &sum}, ttl)
}

// remember prepares cfgs for one holder, such as a caller with parse
// failures. cfgs must not be modified afterwards.
func (r *ruleSets) remember(cfgs []grants.GrantConfig, ttl time.Duration) {
	if len(cfgs) == 0 || r.lookup(cfgs) != nil {
		return
	}
	r.admit(&ruleSetEntry{cfgs: cfgs}, ttl)
}

// merge is grants.ApplyRules, prepared once per rules file load and acl slice.
func (r *ruleSets) merge(file grants.GrantConfig, sum [32]byte, acl []grants.GrantConfig, rulesOnly bool, ttl time.Duration) []grants.GrantConfig {
	if len(file) == 0 {
		return grants.ApplyRules(file, acl, rulesOnly)
	}
	k := mergedKey{file: sum, rulesOnly: rulesOnly}
	if len(acl) > 0 {
		if r.lookup(acl) == nil {
			return grants.ApplyRules(file, acl, rulesOnly)
		}
		k.acl = keyOf(acl)
	}
	r.mu.RLock()
	e := r.merged[k]
	r.mu.RUnlock()
	if e != nil {
		r.touch(e)
		return e.cfgs
	}
	cfgs := grants.ApplyRules(file, acl, rulesOnly)
	if len(cfgs) == 0 {
		return cfgs
	}
	return r.admit(&ruleSetEntry{cfgs: cfgs, acl: acl, merged: &k}, ttl)
}

func (r *ruleSets) existingLocked(e *ruleSetEntry) *ruleSetEntry {
	switch {
	case e.shared != nil:
		return r.shared[*e.shared]
	case e.merged != nil:
		return r.merged[*e.merged]
	default:
		return r.sets[keyOf(e.cfgs)]
	}
}

func (r *ruleSets) fitsLocked(cost int, now time.Time) bool {
	if r.bytes+cost <= r.limit() {
		return true
	}
	if now.Sub(r.swept) >= time.Second {
		r.sweepLocked(now)
	}
	return r.bytes+cost <= r.limit()
}

// admit stores e if it fits the budget and returns the slice to serve.
func (r *ruleSets) admit(e *ruleSetEntry, ttl time.Duration) []grants.GrantConfig {
	e.cost = ruleSetCost(e.cfgs)
	now := r.clock()
	r.mu.Lock()
	fits := r.fitsLocked(e.cost, now)
	r.mu.Unlock()
	if !fits {
		return e.cfgs
	}
	e.cfgs = e.cfgs[:len(e.cfgs):len(e.cfgs)]
	e.set = prepareRuleSet(e.cfgs)
	e.used.Store(now.UnixNano())

	r.mu.Lock()
	defer r.mu.Unlock()
	if prev := r.existingLocked(e); prev != nil {
		return prev.cfgs
	}
	if !r.fitsLocked(e.cost, now) {
		return e.cfgs
	}
	if r.sets == nil {
		r.sets = map[ruleSetKey]*ruleSetEntry{}
		r.shared = map[[32]byte]*ruleSetEntry{}
		r.merged = map[mergedKey]*ruleSetEntry{}
	}
	r.ttl = ttl
	r.sets[keyOf(e.cfgs)] = e
	if e.shared != nil {
		r.shared[*e.shared] = e
	}
	if e.merged != nil {
		r.merged[*e.merged] = e
	}
	r.bytes += e.cost
	if !r.janitor && r.now == nil {
		r.janitor = true
		go r.reap(max(ttl/4, time.Second))
	}
	return e.cfgs
}

func (r *ruleSets) sweepLocked(now time.Time) {
	r.swept = now
	for k, e := range r.sets {
		if now.UnixNano()-e.used.Load() < int64(r.ttl) {
			continue
		}
		delete(r.sets, k)
		if e.shared != nil {
			delete(r.shared, *e.shared)
		}
		if e.merged != nil {
			delete(r.merged, *e.merged)
		}
		r.bytes -= e.cost
	}
	if len(r.sets) == 0 {
		// Fresh maps give back the buckets too.
		r.sets, r.shared, r.merged = nil, nil, nil
	}
}

// reap releases expired entries, also while the server is idle, until none remain.
func (r *ruleSets) reap(every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for range t.C {
		r.mu.Lock()
		r.sweepLocked(r.clock())
		if len(r.sets) == 0 {
			r.janitor = false
			r.mu.Unlock()
			return
		}
		r.mu.Unlock()
	}
}

// ruleSetCost estimates the heap held by cfgs and their index. Each rule is
// stored in its map and again in the index, with map overhead.
func ruleSetCost(cfgs []grants.GrantConfig) int {
	const (
		perSet  = 768
		perMap  = 192
		perRule = 5 * int(unsafe.Sizeof(grants.DNSGrant{})) / 2
		perItem = 64
	)
	list := func(items []string) int {
		n := 0
		for _, s := range items {
			n += perItem + len(s)
		}
		return n
	}
	cost := perSet
	for _, cfg := range cfgs {
		cost += perMap
		for key, g := range cfg {
			cost += perRule + 2*len(key) + len(g.Rewrite) + len(g.Reason) + len(g.Timeout) + len(g.Service)
			cost += list(g.DNS) + list(g.AllowIPs) + list(g.DenyIPs) + list(g.Addrs) + list(g.ForwardTypes)
			if s := g.Static; s != nil {
				cost += perMap + list(s.A) + list(s.AAAA) + list(s.AllowSrc)
			}
			if c := g.IPNames; c != nil {
				cost += 2*perMap + len(c.A) + list(c.AllowSrc) + list(c.DirectSrc) + list(c.AllowIPs)
			}
			if z := g.Zone; z != nil {
				cost += perMap + len(z.Timeout) + list(z.Fallback)
			}
		}
	}
	return cost
}

func (s *Server) ruleSetTTL() time.Duration {
	if s.GrantCache != nil && s.GrantCache.TTL() > 0 {
		return s.GrantCache.TTL()
	}
	return constants.DefaultCacheExpiry
}

func (s *Server) applyRules(file grants.GrantConfig, sum [32]byte, acl []grants.GrantConfig, rulesOnly bool) []grants.GrantConfig {
	if rulesOnly {
		acl = nil
	}
	return s.ruleSets.merge(file, sum, acl, rulesOnly, s.ruleSetTTL())
}

// findRule is GrantParser.FindBestMatch through the prepared index when there is one.
func (s *Server) findRule(qname string, cfgs []grants.GrantConfig) (string, grants.DNSGrant, bool) {
	if set := s.ruleSets.lookup(cfgs); set != nil {
		return set.index.FindBestMatch(qname)
	}
	return s.GrantParser.FindBestMatch(qname, cfgs)
}
