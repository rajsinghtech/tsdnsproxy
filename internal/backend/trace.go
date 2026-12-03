package backend

import (
	"context"
	"sync"
)

type traceKey struct{}

// Trace records the upstreams that answered during one client query.
type Trace struct {
	mu   sync.Mutex
	used []string
}

// WithTrace returns a context whose Manager.Query calls are recorded in the returned Trace.
func WithTrace(ctx context.Context) (context.Context, *Trace) {
	t := &Trace{}
	return context.WithValue(ctx, traceKey{}, t), t
}

// Upstreams lists each upstream that answered, in order, without repeats.
func (t *Trace) Upstreams() []string {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.used...)
}

func noteUpstream(ctx context.Context, addr string) {
	t, _ := ctx.Value(traceKey{}).(*Trace)
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, u := range t.used {
		if u == addr {
			return
		}
	}
	t.used = append(t.used, addr)
}
