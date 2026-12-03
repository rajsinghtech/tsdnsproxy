package backend

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

type stubBackend struct {
	addr string
	err  error
}

func (b stubBackend) Query(context.Context, []byte) ([]byte, error) {
	if b.err != nil {
		return nil, b.err
	}
	return []byte{0}, nil
}

func (b stubBackend) String() string { return b.addr }

func TestTraceRecordsAnsweringUpstream(t *testing.T) {
	m, err := NewManager(nil, Dialers{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ctx, trace := WithTrace(context.Background())
	backends := []Backend{
		stubBackend{addr: "192.0.2.1:53", err: errors.New("down")},
		stubBackend{addr: "192.0.2.2:53"},
	}
	for range 2 {
		if _, err := m.Query(ctx, backends, []byte{0}); err != nil {
			t.Fatal(err)
		}
	}
	if got := trace.Upstreams(); !reflect.DeepEqual(got, []string{"192.0.2.2:53"}) {
		t.Fatalf("upstreams %v", got)
	}
	if _, err := m.Query(context.Background(), backends[1:], []byte{0}); err != nil {
		t.Fatal(err)
	}
	var none *Trace
	if none.Upstreams() != nil {
		t.Fatal("nil trace returned upstreams")
	}
}
