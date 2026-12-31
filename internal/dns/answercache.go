package dns

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/constants"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"github.com/rajsinghtech/tsdnsproxy/internal/metrics"
	"golang.org/x/net/dns/dnsmessage"
)

// answerKey identifies one cached response.
// policy is a hash of the effective rules. src is set only when those rules
// read the client address, so peers with the same rules share an entry.
// vips is the service VIP generation when the rules hold a service rule.
type answerKey struct {
	name   string
	qtype  uint16
	qclass uint16
	do     bool
	cd     bool
	// edns keeps answers with an OPT record, such as a blocked answer's
	// extended error, from reaching a client that sent no OPT.
	edns   bool
	policy [32]byte
	src    string
	// vips is the service VIP table generation when the rules hold a
	// service rule, so a changed VIP is not served from cache.
	vips uint64
	// maxAge caps how long the answer is stored. Zero applies only the
	// cache's own bounds.
	maxAge time.Duration
}

type answerEntry struct {
	key     answerKey
	raw     []byte
	stored  time.Time
	expires time.Time
	// failed marks a stored SERVFAIL. It is never served stale or prefetched.
	failed bool
	// recheck holds back another refresh after one failed.
	recheck time.Time
	elem    *list.Element
}

// cacheResult says where an answer came from.
type cacheResult int

const (
	cacheMiss cacheResult = iota
	cacheHit
	cacheStale
)

const (
	// staleAnswerTTL is the TTL on a stale answer, as RFC 8767 suggests.
	staleAnswerTTL = 30
	// staleRecheck is how long a failed refresh holds back the next one.
	staleRecheck = 30 * time.Second
	// refreshTimeout bounds a background refresh when the query has no deadline.
	refreshTimeout = 10 * time.Second
)

type answerFlight struct {
	once   sync.Once
	done   chan struct{}
	raw    []byte
	stored time.Time
	err    error
}

// answerCache stores final DNS responses with an LRU bound and singleflight loads.
type answerCache struct {
	size    int
	minTTL  time.Duration
	maxTTL  time.Duration
	failTTL time.Duration
	now     func() time.Time
	metrics *metrics.Metrics

	// staleFor keeps an expired answer this long to serve when a refresh
	// fails. Zero turns serve-stale off.
	staleFor time.Duration
	// staleWait is how long a query waits on a refresh before it gets the
	// stale answer. Zero waits for the refresh to finish or fail.
	staleWait time.Duration
	// detach runs a shared load on a context the first caller cannot cancel.
	detach bool

	mu      sync.Mutex
	items   map[answerKey]*answerEntry
	order   *list.List
	flights map[answerKey]*answerFlight
	hits    atomic.Uint64
	misses  atomic.Uint64
	evicts  atomic.Uint64
	stale   atomic.Uint64

	// joined, when set, runs after a caller attaches to an in-flight load.
	joined func()
}

func newAnswerCache(size int, minTTL, maxTTL time.Duration, m *metrics.Metrics) *answerCache {
	if size < 1 {
		return nil
	}
	if minTTL < 0 {
		minTTL = 0
	}
	if maxTTL <= 0 {
		maxTTL = constants.DefaultAnswerMaxTTL
	}
	if minTTL > maxTTL {
		minTTL = maxTTL
	}
	return &answerCache{
		size:    size,
		minTTL:  minTTL,
		maxTTL:  maxTTL,
		failTTL: constants.ServfailAnswerTTL,
		items:   make(map[answerKey]*answerEntry),
		order:   list.New(),
		flights: make(map[answerKey]*answerFlight),
		metrics: m,
	}
}

// answerStats is a point-in-time view of the response cache.
type answerStats struct {
	Entries   int
	Limit     int
	Hits      uint64
	Misses    uint64
	Evictions uint64
	Stale     uint64
}

func (c *answerCache) stats() answerStats {
	if c == nil {
		return answerStats{}
	}
	c.mu.Lock()
	n := len(c.items)
	c.mu.Unlock()
	return answerStats{
		Entries:   n,
		Limit:     c.size,
		Hits:      c.hits.Load(),
		Misses:    c.misses.Load(),
		Evictions: c.evicts.Load(),
		Stale:     c.stale.Load(),
	}
}

func (c *answerCache) noteStale() {
	c.stale.Add(1)
	c.metrics.CacheStale()
}

func (c *answerCache) noteHit(kind string) {
	if c == nil {
		return
	}
	c.hits.Add(1)
	c.metrics.CacheHit(kind)
}

// hitKind classifies a cached answer: servfail for a stored failure,
// negative for NXDOMAIN or an answer with no records, otherwise positive.
func hitKind(e *answerEntry) string {
	if e.failed {
		return metrics.CacheHitServfail
	}
	if len(e.raw) >= 12 {
		rcode := e.raw[3] & 0x0f
		ancount := uint16(e.raw[6])<<8 | uint16(e.raw[7])
		if rcode == 3 || (rcode == 0 && ancount == 0) {
			return metrics.CacheHitNegative
		}
	}
	return metrics.CacheHitPositive
}

func (c *answerCache) noteMiss() {
	if c == nil {
		return
	}
	c.misses.Add(1)
	c.metrics.CacheMiss()
}

func (c *answerCache) noteEvict(n int) {
	if c == nil || n <= 0 {
		return
	}
	c.evicts.Add(uint64(n))
	c.metrics.CacheEviction(n)
}

func (c *answerCache) clock() time.Time {
	if c != nil && c.now != nil {
		return c.now()
	}
	return time.Now()
}

// resolve returns the response for q. Concurrent callers for one key share one load.
// A panicking load releases the waiters and panics again.
//
// With serve-stale on, an expired answer is kept for staleFor. A query for it
// starts a refresh and waits up to staleWait. When the refresh fails, returns
// SERVFAIL, or is still running, the old answer is returned with a short TTL
// and the refresh keeps going in the background.
func (c *answerCache) resolve(ctx context.Context, q *dnsmessage.Message, key answerKey, load func(context.Context) ([]byte, error)) ([]byte, cacheResult, error) {
	if c == nil || c.size < 1 {
		raw, err := load(ctx)
		return raw, cacheMiss, err
	}
	now := c.clock()
	c.mu.Lock()
	if e, ok := c.items[key]; ok && now.Before(e.expires) {
		c.order.MoveToFront(e.elem)
		raw, stored, kind := e.raw, e.stored, hitKind(e)
		var pf *answerFlight
		if !e.failed && c.flights[key] == nil && (e.expires.Sub(now))*10 < e.expires.Sub(e.stored) {
			pf = c.startFlightLocked(key)
		}
		c.mu.Unlock()
		if pf != nil {
			go c.refresh(ctx, key, pf, load)
		}
		c.noteHit(kind)
		out, err := present(raw, q, now.Sub(stored))
		return out, cacheHit, err
	}
	staleRaw := c.staleLocked(key, now)
	if staleRaw != nil {
		e := c.items[key]
		if now.Before(e.recheck) {
			c.mu.Unlock()
			c.noteStale()
			out, err := presentStale(staleRaw, q)
			return out, cacheStale, err
		}
		f, joined := c.flights[key]
		if !joined {
			f = c.startFlightLocked(key)
		}
		c.mu.Unlock()
		if joined {
			if c.joined != nil {
				c.joined()
			}
		} else {
			go c.refresh(ctx, key, f, load)
		}
		return c.awaitRefresh(ctx, q, f, staleRaw)
	}
	if f, ok := c.flights[key]; ok {
		c.mu.Unlock()
		if c.joined != nil {
			c.joined()
		}
		<-f.done
		c.noteMiss()
		if f.err != nil {
			return nil, cacheMiss, f.err
		}
		out, err := present(f.raw, q, c.flightAge(f))
		return out, cacheMiss, err
	}
	f := c.startFlightLocked(key)
	c.mu.Unlock()
	c.noteMiss()

	panicked := true
	defer func() {
		if !panicked {
			return
		}
		rec := recover()
		c.finish(key, f, nil, time.Time{}, fmt.Errorf("answer cache panic: %v", rec))
		panic(rec)
	}()
	loadCtx := ctx
	if c.detach {
		var cancel context.CancelFunc
		loadCtx, cancel = detachContext(ctx)
		defer cancel()
	}
	raw, err := load(loadCtx)
	panicked = false
	if err != nil {
		c.rememberFailure(key, f, err)
		return nil, cacheMiss, err
	}
	ttl, store := retention(raw, c.minTTL, c.maxTTL, c.failTTL)
	if key.maxAge > 0 && ttl > key.maxAge {
		ttl = key.maxAge
	}
	var stored time.Time
	if store {
		stored = c.insert(key, raw, ttl)
	}
	c.finish(key, f, raw, stored, nil)
	out, perr := present(raw, q, 0)
	return out, cacheMiss, perr
}

func (c *answerCache) startFlightLocked(key answerKey) *answerFlight {
	f := &answerFlight{done: make(chan struct{})}
	c.flights[key] = f
	return f
}

func (c *answerCache) flightAge(f *answerFlight) time.Duration {
	if f.stored.IsZero() {
		return 0
	}
	age := c.clock().Sub(f.stored)
	if age < 0 {
		return 0
	}
	return age
}

// staleLocked returns an expired answer that may still be served stale.
// An entry past the stale window is removed.
func (c *answerCache) staleLocked(key answerKey, now time.Time) []byte {
	e, ok := c.items[key]
	if !ok {
		return nil
	}
	if c.staleFor > 0 && !e.failed && now.Before(e.expires.Add(c.staleFor)) {
		c.order.MoveToFront(e.elem)
		return e.raw
	}
	c.order.Remove(e.elem)
	delete(c.items, key)
	return nil
}

// awaitRefresh waits for f up to staleWait and falls back to staleRaw.
func (c *answerCache) awaitRefresh(ctx context.Context, q *dnsmessage.Message, f *answerFlight, staleRaw []byte) ([]byte, cacheResult, error) {
	var timeout <-chan time.Time
	if c.staleWait > 0 {
		t := time.NewTimer(c.staleWait)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case <-f.done:
		if f.err == nil && len(f.raw) > 0 && !isServfail(f.raw) {
			c.noteMiss()
			out, err := present(f.raw, q, c.flightAge(f))
			return out, cacheMiss, err
		}
	case <-timeout:
	case <-ctx.Done():
	}
	c.noteStale()
	out, err := presentStale(staleRaw, q)
	return out, cacheStale, err
}

// refresh runs load in the background for a stale or prefetched entry.
// A failed refresh keeps the cached answer and holds back the next refresh.
func (c *answerCache) refresh(ctx context.Context, key answerKey, f *answerFlight, load func(context.Context) ([]byte, error)) {
	rctx, cancel := detachContext(ctx)
	defer cancel()
	raw, err := func() (raw []byte, err error) {
		defer func() {
			if rec := recover(); rec != nil {
				err = fmt.Errorf("answer cache refresh panic: %v", rec)
			}
		}()
		return load(rctx)
	}()
	if err != nil || isServfail(raw) {
		c.mu.Lock()
		if e, ok := c.items[key]; ok {
			e.recheck = c.clock().Add(staleRecheck)
		}
		c.mu.Unlock()
		c.finish(key, f, raw, time.Time{}, err)
		return
	}
	ttl, store := retention(raw, c.minTTL, c.maxTTL, c.failTTL)
	if key.maxAge > 0 && ttl > key.maxAge {
		ttl = key.maxAge
	}
	var stored time.Time
	if store {
		stored = c.insert(key, raw, ttl)
	}
	c.finish(key, f, raw, stored, nil)
}

// detachContext keeps ctx's values and deadline but not its cancellation,
// so a refresh outlives the query that started it.
func detachContext(ctx context.Context) (context.Context, context.CancelFunc) {
	base := context.WithoutCancel(ctx)
	if dl, ok := ctx.Deadline(); ok {
		return context.WithDeadline(base, dl)
	}
	return context.WithTimeout(base, refreshTimeout)
}

func isServfail(raw []byte) bool {
	return len(raw) >= 4 && raw[3]&0x0f == byte(dnsmessage.RCodeServerFailure)
}

func (c *answerCache) rememberFailure(key answerKey, f *answerFlight, err error) {
	ttl := c.failTTL
	if c.maxTTL > 0 && ttl > c.maxTTL {
		ttl = c.maxTTL
	}
	wire := servfailTemplate()
	if ttl > 0 && len(wire) > 0 {
		stored := c.insert(key, wire, ttl)
		c.finish(key, f, wire, stored, nil)
		return
	}
	c.finish(key, f, nil, time.Time{}, err)
}

func (c *answerCache) finish(key answerKey, f *answerFlight, raw []byte, stored time.Time, err error) {
	f.once.Do(func() {
		f.raw = append([]byte(nil), raw...)
		f.stored = stored
		f.err = err
		c.mu.Lock()
		if c.flights[key] == f {
			delete(c.flights, key)
		}
		c.mu.Unlock()
		close(f.done)
	})
}

// peek reports whether a fresh entry exists for key. It does not count a hit,
// change LRU order, or load.
func (c *answerCache) peek(key answerKey) bool {
	if c == nil || c.size < 1 {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.items[key]
	return ok && c.clock().Before(e.expires)
}

func (c *answerCache) insert(key answerKey, raw []byte, ttl time.Duration) time.Time {
	now := c.clock()
	c.mu.Lock()
	if old, ok := c.items[key]; ok {
		c.order.Remove(old.elem)
		delete(c.items, key)
	}
	e := &answerEntry{
		key:     key,
		raw:     append([]byte(nil), raw...),
		stored:  now,
		expires: now.Add(ttl),
		failed:  isServfail(raw),
	}
	e.elem = c.order.PushFront(e)
	c.items[key] = e
	evicted := 0
	for c.order.Len() > c.size {
		back := c.order.Back()
		if back == nil {
			break
		}
		victim := back.Value.(*answerEntry)
		c.order.Remove(back)
		delete(c.items, victim.key)
		evicted++
	}
	c.mu.Unlock()
	c.noteEvict(evicted)
	return now
}

func newAnswerKey(q *dnsmessage.Message, cfgs []grants.GrantConfig, src netip.Addr) answerKey {
	return answerKeyFor(q, policyHash(cfgs), policyBindsSource(cfgs), src)
}

func answerKeyFor(q *dnsmessage.Message, policy [32]byte, bindsSource bool, src netip.Addr) answerKey {
	key := answerKey{policy: policy}
	if q == nil || len(q.Questions) == 0 {
		return key
	}
	question := q.Questions[0]
	key.name = grants.NormalizeDomain(question.Name.String())
	key.qtype = uint16(question.Type)
	key.qclass = uint16(question.Class)
	key.do = queryDO(q)
	key.cd = q.CheckingDisabled
	key.edns = hasOPT(q)
	if bindsSource && src.IsValid() {
		key.src = src.String()
	}
	return key
}

func queryDO(q *dnsmessage.Message) bool {
	if q == nil {
		return false
	}
	for _, extra := range q.Additionals {
		if extra.Header.Type == dnsmessage.TypeOPT && extra.Header.DNSSECAllowed() {
			return true
		}
	}
	return false
}

// policyBindsSource reports whether the rules can answer differently for two clients.
func policyBindsSource(cfgs []grants.GrantConfig) bool {
	for _, cfg := range cfgs {
		for _, grant := range cfg {
			if grant.IPNames != nil && (len(grant.IPNames.AllowSrc) > 0 || strings.EqualFold(grant.IPNames.A, "direct")) {
				return true
			}
			if grant.Static != nil && len(grant.Static.AllowSrc) > 0 {
				return true
			}
		}
	}
	return false
}

type policyItem struct {
	Name  string          `json:"name"`
	Grant grants.DNSGrant `json:"grant"`
}

func policyHash(cfgs []grants.GrantConfig) [32]byte {
	items := make([]policyItem, 0)
	for _, cfg := range cfgs {
		for name, grant := range cfg {
			items = append(items, policyItem{
				Name:  grants.NormalizeDomain(name),
				Grant: canonGrant(grant),
			})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Name != items[j].Name {
			return items[i].Name < items[j].Name
		}
		ai, aerr := json.Marshal(items[i].Grant)
		aj, berr := json.Marshal(items[j].Grant)
		if aerr != nil || berr != nil {
			return aerr == nil && berr != nil
		}
		return bytes.Compare(ai, aj) < 0
	})
	raw, err := json.Marshal(items)
	if err != nil {
		raw = []byte{}
	}
	return sha256.Sum256(raw)
}

func canonGrant(g grants.DNSGrant) grants.DNSGrant {
	g.AllowIPs = sortedCopy(g.AllowIPs)
	g.DenyIPs = sortedCopy(g.DenyIPs)
	g.DNS = append([]string(nil), g.DNS...)
	if g.IPNames != nil {
		cp := *g.IPNames
		if cp.A == "" {
			cp.A = "never"
		}
		cp.AllowSrc = sortedCopy(cp.AllowSrc)
		cp.DirectSrc = sortedCopy(cp.DirectSrc)
		cp.AllowIPs = sortedCopy(cp.AllowIPs)
		g.IPNames = &cp
	}
	if g.Static != nil {
		cp := *g.Static
		cp.A = append([]string(nil), g.Static.A...)
		cp.AAAA = append([]string(nil), g.Static.AAAA...)
		cp.AllowSrc = sortedCopy(g.Static.AllowSrc)
		g.Static = &cp
	}
	g.Addrs = append([]string(nil), g.Addrs...)
	return g
}

func sortedCopy(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// retention reports how long raw may be stored.
// The boolean is false when the response must not be cached.
func retention(raw []byte, minTTL, maxTTL, failTTL time.Duration) (time.Duration, bool) {
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil {
		return 0, false
	}
	if msg.Truncated {
		return 0, false
	}
	if msg.RCode == dnsmessage.RCodeServerFailure {
		if failTTL <= 0 {
			return 0, false
		}
		if maxTTL > 0 && failTTL > maxTTL {
			failTTL = maxTTL
		}
		return failTTL, true
	}
	sec, ok := ttlSeconds(&msg)
	if !ok {
		return 0, false
	}
	d := time.Duration(sec) * time.Second
	if d < minTTL {
		d = minTTL
	}
	if maxTTL > 0 && d > maxTTL {
		d = maxTTL
	}
	if d <= 0 {
		return 0, false
	}
	return d, true
}

func ttlSeconds(msg *dnsmessage.Message) (uint32, bool) {
	if msg == nil {
		return 0, false
	}
	negative := msg.RCode == dnsmessage.RCodeNameError || (msg.RCode == dnsmessage.RCodeSuccess && len(msg.Answers) == 0)
	if negative {
		soa, ok := findSOA(msg)
		if !ok {
			return 0, false
		}
		ttl := soa.Header.TTL
		if body, ok := soa.Body.(*dnsmessage.SOAResource); ok && body.MinTTL < ttl {
			ttl = body.MinTTL
		}
		return ttl, true
	}
	var min uint32
	found := false
	consider := func(rs []dnsmessage.Resource) {
		for _, rr := range rs {
			if rr.Header.Type == dnsmessage.TypeOPT {
				continue
			}
			if !found || rr.Header.TTL < min {
				min = rr.Header.TTL
				found = true
			}
		}
	}
	consider(msg.Answers)
	consider(msg.Authorities)
	return min, found
}

func findSOA(msg *dnsmessage.Message) (dnsmessage.Resource, bool) {
	for _, rr := range msg.Authorities {
		if rr.Header.Type == dnsmessage.TypeSOA {
			return rr, true
		}
	}
	for _, rr := range msg.Answers {
		if rr.Header.Type == dnsmessage.TypeSOA {
			return rr, true
		}
	}
	return dnsmessage.Resource{}, false
}

func present(raw []byte, q *dnsmessage.Message, age time.Duration) ([]byte, error) {
	if q == nil {
		return append([]byte(nil), raw...), nil
	}
	if age < 0 {
		age = 0
	}
	if age == 0 && len(raw) >= 2 && binary.BigEndian.Uint16(raw[:2]) == q.ID {
		return append([]byte(nil), raw...), nil
	}
	dec := uint32(age / time.Second)
	return reshape(raw, q, func(rs []dnsmessage.Resource) {
		if dec > 0 {
			countDown(rs, dec)
		}
	})
}

// presentStale is present for an expired answer. Every TTL becomes staleAnswerTTL.
func presentStale(raw []byte, q *dnsmessage.Message) ([]byte, error) {
	return reshape(raw, q, func(rs []dnsmessage.Resource) {
		for i := range rs {
			if rs[i].Header.Type != dnsmessage.TypeOPT {
				rs[i].Header.TTL = staleAnswerTTL
			}
		}
	})
}

// reshape gives raw the ID and question of q and applies ttl to each section.
func reshape(raw []byte, q *dnsmessage.Message, ttl func([]dnsmessage.Resource)) ([]byte, error) {
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil {
		return nil, fmt.Errorf("cached answer: %w", err)
	}
	if q == nil {
		q = &dnsmessage.Message{}
	}
	msg.ID = q.ID
	msg.Response = true
	if len(q.Questions) > 0 {
		if len(msg.Questions) == 0 {
			msg.Questions = append([]dnsmessage.Question(nil), q.Questions[0])
		} else {
			msg.Questions[0] = q.Questions[0]
		}
		echoQuestionName(msg.Answers, q.Questions[0].Name)
		echoQuestionName(msg.Authorities, q.Questions[0].Name)
		echoQuestionName(msg.Additionals, q.Questions[0].Name)
	}
	ttl(msg.Answers)
	ttl(msg.Authorities)
	ttl(msg.Additionals)
	packed, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack cached answer: %w", err)
	}
	return packed, nil
}

func echoQuestionName(rs []dnsmessage.Resource, want dnsmessage.Name) {
	folded := grants.NormalizeDomain(want.String())
	for i := range rs {
		if rs[i].Header.Type == dnsmessage.TypeOPT {
			continue
		}
		if grants.NormalizeDomain(rs[i].Header.Name.String()) == folded {
			rs[i].Header.Name = want
		}
	}
}

func countDown(rs []dnsmessage.Resource, dec uint32) {
	for i := range rs {
		if rs[i].Header.Type == dnsmessage.TypeOPT {
			continue
		}
		if rs[i].Header.TTL > dec {
			rs[i].Header.TTL -= dec
		} else {
			rs[i].Header.TTL = 0
		}
	}
}

func servfailTemplate() []byte {
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			Response: true,
			RCode:    dnsmessage.RCodeServerFailure,
		},
	}
	raw, err := msg.Pack()
	if err != nil {
		return nil
	}
	return raw
}
