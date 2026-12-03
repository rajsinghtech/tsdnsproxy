package ui

import (
	"sync"
	"time"
)

// Ring is a bounded log of recent queries. A non-positive size stores nothing.
type Ring struct {
	mu     sync.Mutex
	buf    []Query
	size   int
	next   int
	filled bool
}

// NewRing returns a ring that keeps size entries. Zero disables the log.
func NewRing(size int) *Ring {
	if size < 0 {
		size = 0
	}
	r := &Ring{size: size}
	if size > 0 {
		r.buf = make([]Query, size)
	}
	return r
}

// Size is the configured capacity.
func (r *Ring) Size() int {
	if r == nil {
		return 0
	}
	return r.size
}

// Add stores one query. Secrets in the text fields are redacted first.
func (r *Ring) Add(q Query) {
	if r == nil || r.size == 0 {
		return
	}
	q = redactQuery(q)
	if q.Time.IsZero() {
		q.Time = time.Now()
	}
	r.mu.Lock()
	r.buf[r.next] = q
	r.next = (r.next + 1) % r.size
	if r.next == 0 {
		r.filled = true
	}
	r.mu.Unlock()
}

// Recent returns up to n queries, newest first.
func (r *Ring) Recent(n int) []Query {
	all := r.snapshot()
	if n >= 0 && len(all) > n {
		all = all[:n]
	}
	return all
}

func (r *Ring) snapshot() []Query {
	if r == nil || r.size == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.next
	if r.filled {
		n = r.size
	}
	out := make([]Query, 0, n)
	if !r.filled {
		for i := r.next - 1; i >= 0; i-- {
			out = append(out, r.buf[i])
		}
		return out
	}
	for i := 0; i < r.size; i++ {
		idx := r.next - 1 - i
		if idx < 0 {
			idx += r.size
		}
		out = append(out, r.buf[idx])
	}
	return out
}

func redactQuery(q Query) Query {
	q.PeerIP = Redact(q.PeerIP)
	q.Node = Redact(q.Node)
	q.User = Redact(q.User)
	q.Name = Redact(q.Name)
	q.Zone = Redact(q.Zone)
	q.Rewrite = Redact(q.Rewrite)
	q.Backend = Redact(q.Backend)
	q.Upstream = Redact(q.Upstream)
	q.Action = Redact(q.Action)
	q.Source = Redact(q.Source)
	for i := range q.Tags {
		q.Tags[i] = Redact(q.Tags[i])
	}
	return q
}
