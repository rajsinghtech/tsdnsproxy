package backend

import (
	"context"
	"errors"
	"testing"
	"time"
)

// hangBackend blocks until its context ends.
type hangBackend struct{ name string }

func (h hangBackend) Query(ctx context.Context, _ []byte) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (h hangBackend) String() string { return h.name }

func testManager() *Manager {
	return &Manager{
		unhealthy: make(map[string]*backendHealth),
		done:      make(chan struct{}),
		logf:      func(string, ...any) {},
	}
}

func TestQueryRetriesAfterEveryUpstreamFails(t *testing.T) {
	m := testManager()
	defer m.Close()
	m.SetPolicy(Policy{Retries: 1})
	b1 := &mockBackend{name: "b1", responses: []mockResponse{{err: errors.New("down")}, {response: []byte("again")}}}
	b2 := &mockBackend{name: "b2", responses: []mockResponse{{err: errors.New("down")}}}
	resp, err := m.Query(context.Background(), []Backend{b1, b2}, []byte("q"))
	if err != nil || string(resp) != "again" {
		t.Fatalf("resp %q err %v", resp, err)
	}
	if b1.getCallCount() != 2 || b2.getCallCount() != 1 {
		t.Fatalf("calls b1=%d b2=%d", b1.getCallCount(), b2.getCallCount())
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if h := m.unhealthy["b1"]; h != nil {
		t.Fatalf("b1 still in backoff: %+v", h)
	}
	if h := m.unhealthy["b2"]; h == nil || h.failureCount != 1 {
		t.Fatalf("b2 backoff = %+v", h)
	}
}

func TestQueryWithoutRetriesStopsAfterOnePass(t *testing.T) {
	m := testManager()
	defer m.Close()
	b1 := &mockBackend{name: "b1", responses: []mockResponse{{err: errors.New("down")}, {response: []byte("late")}}}
	if _, err := m.Query(context.Background(), []Backend{b1}, []byte("q")); err == nil {
		t.Fatal("expected failure")
	}
	if b1.getCallCount() != 1 {
		t.Fatalf("calls %d", b1.getCallCount())
	}
}

func TestQueryTriesUpstreamInBackoffLast(t *testing.T) {
	m := testManager()
	defer m.Close()
	m.markUnhealthy("b1")
	b1 := &mockBackend{name: "b1", responses: []mockResponse{{response: []byte("b1")}}}
	b2 := &mockBackend{name: "b2", responses: []mockResponse{{err: errors.New("down")}}}
	resp, err := m.Query(context.Background(), []Backend{b1, b2}, []byte("q"))
	if err != nil || string(resp) != "b1" {
		t.Fatalf("resp %q err %v", resp, err)
	}
	if b2.getCallCount() != 1 {
		t.Fatal("healthy upstream was not tried first")
	}
	if m.isUnhealthy("b1") {
		t.Fatal("answering upstream stayed in backoff")
	}
}

func TestQueryAttemptTimeout(t *testing.T) {
	m := testManager()
	defer m.Close()
	m.SetPolicy(Policy{Timeout: time.Minute, Retries: 0})
	good := &mockBackend{name: "good", responses: []mockResponse{{response: []byte("ok")}}}
	ctx := WithPolicy(context.Background(), Policy{Timeout: 100 * time.Millisecond, Retries: -1})
	start := time.Now()
	resp, err := m.Query(ctx, []Backend{hangBackend{name: "hang"}, good}, []byte("q"))
	if err != nil || string(resp) != "ok" {
		t.Fatalf("resp %q err %v", resp, err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("query took %v", d)
	}
}

func TestQueryStopsWhenContextEnds(t *testing.T) {
	m := testManager()
	defer m.Close()
	m.SetPolicy(Policy{Timeout: time.Second, Retries: 5})
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := m.Query(ctx, []Backend{hangBackend{name: "hang"}}, []byte("q")); err == nil {
		t.Fatal("expected failure")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("query took %v", d)
	}
}

func TestEffectivePolicy(t *testing.T) {
	m := testManager()
	if p := m.effectivePolicy(context.Background()); p.Timeout != DefaultTimeout || p.Retries != 0 {
		t.Fatalf("zero manager = %+v", p)
	}
	m.SetPolicy(Policy{Timeout: 3 * time.Second, Retries: 2})
	if p := m.effectivePolicy(context.Background()); p.Timeout != 3*time.Second || p.Retries != 2 {
		t.Fatalf("manager = %+v", p)
	}
	ctx := WithPolicy(context.Background(), Policy{Retries: 0})
	if p := m.effectivePolicy(ctx); p.Timeout != 3*time.Second || p.Retries != 0 {
		t.Fatalf("rule retries = %+v", p)
	}
	ctx = WithPolicy(context.Background(), Policy{Timeout: time.Second, Retries: -1})
	if p := m.effectivePolicy(ctx); p.Timeout != time.Second || p.Retries != 2 {
		t.Fatalf("rule timeout = %+v", p)
	}
	if p := newTestManager(t, nil).effectivePolicy(context.Background()); p.Timeout != DefaultTimeout || p.Retries != DefaultRetries {
		t.Fatalf("new manager = %+v", p)
	}
}

func TestPolicyBounds(t *testing.T) {
	for _, d := range []time.Duration{MinTimeout, time.Second, MaxTimeout} {
		if err := CheckTimeout(d); err != nil {
			t.Errorf("%v: %v", d, err)
		}
	}
	for _, d := range []time.Duration{0, MinTimeout - 1, MaxTimeout + 1} {
		if err := CheckTimeout(d); err == nil {
			t.Errorf("%v accepted", d)
		}
	}
	for _, n := range []int{0, MaxRetries} {
		if err := CheckRetries(n); err != nil {
			t.Errorf("%d: %v", n, err)
		}
	}
	for _, n := range []int{-1, MaxRetries + 1} {
		if err := CheckRetries(n); err == nil {
			t.Errorf("%d accepted", n)
		}
	}
}

func TestQueryBudget(t *testing.T) {
	m, err := NewManager([]string{"10.0.0.53", "10.0.0.54"}, Dialers{Tailnet: HostDialer()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	m.SetPolicy(Policy{Timeout: 2 * time.Second, Retries: 1})
	unset := Policy{Retries: -1}
	for _, tc := range []struct {
		name    string
		p       Policy
		servers int
		want    time.Duration
	}{
		{"defaults, default upstreams", unset, 0, 8 * time.Second},
		{"defaults, one rule upstream", unset, 1, 4 * time.Second},
		{"rule timeout", Policy{Timeout: 500 * time.Millisecond, Retries: -1}, 3, 3 * time.Second},
		{"rule timeout and no retries", Policy{Timeout: 500 * time.Millisecond, Retries: 0}, 3, 1500 * time.Millisecond},
		{"rule retries", Policy{Retries: 2}, 1, 6 * time.Second},
	} {
		if got := m.QueryBudget(tc.p, tc.servers); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
