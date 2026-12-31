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

	failed []string
	err    string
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

// Failed lists each upstream that failed, in order, without repeats.
func (t *Trace) Failed() []string {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.failed...)
}

// Err is the last upstream failure noted for the query.
func (t *Trace) Err() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.err
}

// NoteError records why an upstream ask failed on the trace in ctx.
func NoteError(ctx context.Context, msg string) {
	if t, _ := ctx.Value(traceKey{}).(*Trace); t != nil {
		t.mu.Lock()
		t.err = msg
		t.mu.Unlock()
	}
}

func noteFailure(ctx context.Context, addr string) {
	t, _ := ctx.Value(traceKey{}).(*Trace)
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, u := range t.failed {
		if u == addr {
			return
		}
	}
	t.failed = append(t.failed, addr)
}
