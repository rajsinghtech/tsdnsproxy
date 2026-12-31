package backend

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestErrorReason(t *testing.T) {
	opErr := func(op string, err error) error {
		return &net.OpError{Op: op, Net: "udp", Err: os.NewSyscallError("connect", err)}
	}
	readTimeout := fmt.Errorf("read response: %w", &net.OpError{Op: "read", Net: "udp", Err: os.ErrDeadlineExceeded})
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, ReasonOther},
		{"plain", errors.New("boom"), ReasonOther},
		{"refused", &DialError{Network: "tcp", Address: "198.51.100.1:53", Err: opErr("dial", syscall.ECONNREFUSED)}, ReasonConnectionRefused},
		{"refused on read", fmt.Errorf("read response: %w", opErr("read", syscall.ECONNREFUSED)), ReasonConnectionRefused},
		{"net unreachable", &DialError{Network: "udp", Address: "198.51.100.1:53", Err: opErr("dial", syscall.ENETUNREACH)}, ReasonNetworkUnreachable},
		{"host unreachable", opErr("dial", syscall.EHOSTUNREACH), ReasonNetworkUnreachable},
		{"context deadline", &DialError{Network: "udp", Address: "x", Err: context.DeadlineExceeded}, ReasonTimeout},
		{"read deadline", readTimeout, ReasonTimeout},
		{"eof", fmt.Errorf("read length: %w", io.EOF), ReasonEOF},
		{"unexpected eof", fmt.Errorf("read response: %w", io.ErrUnexpectedEOF), ReasonEOF},
		{"bad response", fmt.Errorf("%w: udp response is 3 bytes", ErrBadResponse), ReasonBadResponse},
		{"dial error", &DialError{Network: "tcp", Address: "x", Err: errors.New("no route")}, ReasonDialError},
		{"net dial op", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("weird")}, ReasonDialError},
		{"nil conn", &DialError{Network: "tcp", Address: "x", Err: errNilConn}, ReasonDialError},
		{"canceled", context.Canceled, ReasonOther},
		{
			"udp timeout then tcp refused",
			errors.Join(fmt.Errorf("udp: %w", readTimeout), fmt.Errorf("tcp: %w", &DialError{Network: "tcp", Address: "x", Err: opErr("dial", syscall.ECONNREFUSED)})),
			ReasonConnectionRefused,
		},
		{
			"udp timeout then tcp bad response",
			errors.Join(fmt.Errorf("udp: %w", readTimeout), fmt.Errorf("tcp: %w", fmt.Errorf("%w: mismatch", ErrBadResponse))),
			ReasonTimeout,
		},
		{
			"non-timeout net error before timeout",
			errors.Join(&net.OpError{Op: "write", Net: "udp", Err: errors.New("x")}, readTimeout),
			ReasonTimeout,
		},
		{
			"udp bad response then tcp eof",
			errors.Join(fmt.Errorf("udp: %w", ErrBadResponse), fmt.Errorf("tcp: %w", io.EOF)),
			ReasonEOF,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ErrorReason(tt.err); got != tt.want {
				t.Fatalf("ErrorReason(%v) = %q, want %q", tt.err, got, tt.want)
			}
		})
	}
}

func TestDialErrorMessage(t *testing.T) {
	err := &DialError{Network: "udp", Address: "198.51.100.1:53", Err: errors.New("boom")}
	if got := err.Error(); got != "dial udp 198.51.100.1:53: boom" {
		t.Fatalf("Error() = %q", got)
	}
}

// errDialer fails each dial with the error for its network.
type errDialer struct {
	errs map[string]error
}

func (d errDialer) Dial(_ context.Context, network, _ string) (net.Conn, error) {
	if err, ok := d.errs[network]; ok {
		return nil, err
	}
	return nil, errors.New("unexpected network " + network)
}

func TestUDPBackendKeepsBothErrorsWhenTCPFallbackFails(t *testing.T) {
	udpErr := &net.OpError{Op: "dial", Net: "udp", Err: os.ErrDeadlineExceeded}
	tcpErr := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	b := NewUDPBackend("198.51.100.1:53", errDialer{errs: map[string]error{"udp": udpErr, "tcp": tcpErr}}, nil)
	_, err := b.Query(context.Background(), dnsQuestion(t))
	if err == nil {
		t.Fatal("query succeeded")
	}
	if !strings.Contains(err.Error(), "udp: ") || !strings.Contains(err.Error(), "tcp: ") {
		t.Fatalf("error lost an attempt: %v", err)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("tcp cause lost: %v", err)
	}
	if !isTimeoutErr(err) {
		t.Fatalf("udp timeout lost: %v", err)
	}
	if got := ErrorReason(err); got != ReasonConnectionRefused {
		t.Fatalf("reason = %q, want %q", got, ReasonConnectionRefused)
	}
}

func TestUDPBackendRefusedByClosedPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	b := NewUDPBackend(addr, nil, nil)
	b.timeout = 2 * time.Second
	_, err = b.Query(context.Background(), dnsQuestion(t))
	if err == nil {
		t.Fatal("query to a closed port succeeded")
	}
	if got := ErrorReason(err); got != ReasonConnectionRefused {
		t.Fatalf("reason = %q for %v, want %q", got, err, ReasonConnectionRefused)
	}
}

func TestUDPBackendBadResponse(t *testing.T) {
	bad := func(q []byte) []byte {
		resp := dnsAnswer(q, [4]byte{198, 51, 100, 1})
		resp[0] ^= 0xff
		return resp
	}
	addr := serveDNS(t, bad, bad)
	b := NewUDPBackend(addr, nil, nil)
	_, err := b.Query(context.Background(), dnsQuestion(t))
	if err == nil {
		t.Fatal("mismatched reply accepted")
	}
	if !errors.Is(err, ErrBadResponse) {
		t.Fatalf("error %v is not ErrBadResponse", err)
	}
	if got := ErrorReason(err); got != ReasonBadResponse {
		t.Fatalf("reason = %q, want %q", got, ReasonBadResponse)
	}
}

type upstreamErr struct{ upstream, mode, reason string }

type fakeRecorder struct {
	mu   sync.Mutex
	errs []upstreamErr
}

func (r *fakeRecorder) UpstreamError(upstream, dialMode, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errs = append(r.errs, upstreamErr{upstream, dialMode, reason})
}

func TestManagerRecordsDialModeAndReason(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "udp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	unreach := &net.OpError{Op: "dial", Net: "udp", Err: os.NewSyscallError("connect", syscall.ENETUNREACH)}
	m, err := NewManager(nil, Dialers{
		Tailnet: errDialer{errs: map[string]error{"udp": refused, "tcp": refused}},
		Direct:  errDialer{errs: map[string]error{"udp": unreach, "tcp": unreach}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	m.SetPolicy(Policy{Timeout: time.Second, Retries: 0})
	rec := &fakeRecorder{}
	m.SetRecorder(rec)
	backends, err := m.CreateBackends([]string{"tailnet://100.64.0.9:53", "direct://198.51.100.2:53"})
	if err != nil {
		t.Fatal(err)
	}
	backends = append(backends, &mockBackend{name: "mock", responses: []mockResponse{{err: io.EOF}}})
	if _, err := m.Query(context.Background(), backends, dnsQuestion(t)); err == nil {
		t.Fatal("query succeeded")
	}
	want := []upstreamErr{
		{"tailnet://100.64.0.9:53", "tailnet", ReasonConnectionRefused},
		{"direct://198.51.100.2:53", "direct", ReasonNetworkUnreachable},
		{"mock", "direct", ReasonEOF},
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.errs) != len(want) {
		t.Fatalf("recorded %+v, want %+v", rec.errs, want)
	}
	for i := range want {
		if rec.errs[i] != want[i] {
			t.Fatalf("error %d = %+v, want %+v", i, rec.errs[i], want[i])
		}
	}
}

func TestBackoffState(t *testing.T) {
	m, err := NewManager([]string{"direct://198.51.100.1:53", "direct://198.51.100.2:53"}, Dialers{Direct: HostDialer()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	state := m.BackoffState()
	if len(state) != 2 || state["direct://198.51.100.1:53"] || state["direct://198.51.100.2:53"] {
		t.Fatalf("fresh state = %v", state)
	}
	m.markUnhealthy("direct://198.51.100.1:53")
	m.markUnhealthy("tailnet://100.64.0.9:53")
	state = m.BackoffState()
	if !state["direct://198.51.100.1:53"] || state["direct://198.51.100.2:53"] || !state["tailnet://100.64.0.9:53"] {
		t.Fatalf("state after failures = %v", state)
	}
	m.mu.Lock()
	m.unhealthy["tailnet://100.64.0.9:53"].unhealthyUntil = time.Now().Add(-time.Second)
	m.mu.Unlock()
	if state = m.BackoffState(); state["tailnet://100.64.0.9:53"] {
		t.Fatalf("expired backoff still reported: %v", state)
	}
	m.markHealthy("direct://198.51.100.1:53")
	if state = m.BackoffState(); state["direct://198.51.100.1:53"] {
		t.Fatalf("healthy upstream still in backoff: %v", state)
	}
	var nilMgr *Manager
	if nilMgr.BackoffState() != nil {
		t.Fatal("nil manager state")
	}
}
