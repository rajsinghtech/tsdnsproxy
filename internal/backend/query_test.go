package backend

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestQueryUsesUDPWhenComplete(t *testing.T) {
	var udpN, tcpN atomic.Int32
	addr := serveDNS(t, func(q []byte) []byte {
		udpN.Add(1)
		return dnsAnswer(q, [4]byte{10, 1, 2, 3})
	}, func(q []byte) []byte {
		tcpN.Add(1)
		return dnsAnswer(q, [4]byte{10, 9, 9, 9})
	})
	b := NewUDPBackend(addr, HostDialer(), nil)
	b.timeout = 2 * time.Second
	got, err := b.Query(context.Background(), dnsQuestion(t))
	if err != nil {
		t.Fatal(err)
	}
	if tcpN.Load() != 0 || udpN.Load() == 0 {
		t.Fatalf("udp calls=%d tcp calls=%d", udpN.Load(), tcpN.Load())
	}
	if !bytesEqual(dnsA(t, got), [4]byte{10, 1, 2, 3}) {
		t.Fatalf("answer = %v", dnsA(t, got))
	}
}

func TestQueryFallsBackToTCPWhenTruncated(t *testing.T) {
	addr := serveDNS(t, func(q []byte) []byte {
		resp := dnsAnswer(q, [4]byte{10, 0, 0, 1})
		resp[2] |= 0x02
		return resp
	}, func(q []byte) []byte {
		return dnsAnswer(q, [4]byte{10, 8, 8, 8})
	})
	b := NewUDPBackend(addr, HostDialer(), nil)
	b.timeout = 2 * time.Second
	got, err := b.Query(context.Background(), dnsQuestion(t))
	if err != nil {
		t.Fatal(err)
	}
	if messageHasTC(got) {
		t.Fatal("tcp fallback still truncated")
	}
	if !bytesEqual(dnsA(t, got), [4]byte{10, 8, 8, 8}) {
		t.Fatalf("answer = %v", dnsA(t, got))
	}
}

func TestQueryFallsBackToTCPWhenUDPClosed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	pc, err := net.ListenPacket("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = pc.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				var nbuf [2]byte
				if _, err := io.ReadFull(c, nbuf[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(nbuf[:]))
				q := make([]byte, n)
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				resp := dnsAnswer(q, [4]byte{10, 2, 2, 2})
				var hdr [2]byte
				binary.BigEndian.PutUint16(hdr[:], uint16(len(resp)))
				_, _ = c.Write(hdr[:])
				_, _ = c.Write(resp)
			}(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })

	b := NewUDPBackend(ln.Addr().String(), HostDialer(), nil)
	b.timeout = 2 * time.Second
	got, err := b.Query(context.Background(), dnsQuestion(t))
	if err != nil {
		t.Fatal(err)
	}
	if !bytesEqual(dnsA(t, got), [4]byte{10, 2, 2, 2}) {
		t.Fatalf("answer = %v", dnsA(t, got))
	}
	if port == 0 {
		t.Fatal("port")
	}
}

func TestQueryRejectsMismatchedUDPThenUsesTCP(t *testing.T) {
	addr := serveDNS(t, func(q []byte) []byte {
		resp := dnsAnswer(q, [4]byte{1, 1, 1, 1})
		resp[0] ^= 0xff
		return resp
	}, func(q []byte) []byte {
		return dnsAnswer(q, [4]byte{10, 3, 3, 3})
	})
	b := NewUDPBackend(addr, HostDialer(), nil)
	b.timeout = 2 * time.Second
	got, err := b.Query(context.Background(), dnsQuestion(t))
	if err != nil {
		t.Fatal(err)
	}
	if !bytesEqual(dnsA(t, got), [4]byte{10, 3, 3, 3}) {
		t.Fatalf("answer = %v", dnsA(t, got))
	}
}

func TestDialContextHonorsCancel(t *testing.T) {
	release := make(chan struct{})
	d := &ignoreCtxDialer{release: release, finished: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := dialContext(ctx, d, "udp", "127.0.0.1:53")
	if err == nil || time.Since(start) > time.Second {
		t.Fatalf("err=%v elapsed=%s", err, time.Since(start))
	}
	close(release)
	select {
	case <-d.finished:
	case <-time.After(2 * time.Second):
		t.Fatal("dial goroutine did not finish")
	}
}

func TestMarkUnhealthyDoesNotPanic(t *testing.T) {
	m, err := NewManager(nil, Dialers{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for i := 0; i < 80; i++ {
		m.markUnhealthy("10.0.0.53:53")
	}
	if !m.isUnhealthy("10.0.0.53:53") {
		t.Fatal("expected unhealthy")
	}
	m.Close()
}

func TestWithUpstreamEDNS(t *testing.T) {
	q := dnsQuestion(t)
	got := withUpstreamEDNS(q, 1232)
	var msg dnsmessage.Message
	if err := msg.Unpack(got); err != nil {
		t.Fatal(err)
	}
	var saw bool
	for _, extra := range msg.Additionals {
		if extra.Header.Type == dnsmessage.TypeOPT {
			saw = true
			if int(extra.Header.Class) != 1232 {
				t.Fatalf("opt class = %d", extra.Header.Class)
			}
		}
	}
	if !saw {
		t.Fatal("missing opt")
	}
	if withUpstreamEDNS([]byte{1, 2, 3}, 1232) == nil {
		t.Fatal("short query")
	}
}

type ignoreCtxDialer struct {
	release  chan struct{}
	finished chan struct{}
}

func (d *ignoreCtxDialer) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	defer close(d.finished)
	<-d.release
	return nil, errors.New("released")
}

func serveDNS(t *testing.T, udpFn, tcpFn func([]byte) []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		_ = pc.Close()
	})
	go func() {
		buf := make([]byte, 65535)
		for {
			_ = pc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				if isNetTimeout(err) {
					continue
				}
				return
			}
			resp := udpFn(append([]byte(nil), buf[:n]...))
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				var nbuf [2]byte
				if _, err := io.ReadFull(c, nbuf[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(nbuf[:]))
				if n < 12 || n > 65535 {
					return
				}
				q := make([]byte, n)
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				resp := tcpFn(q)
				var hdr [2]byte
				binary.BigEndian.PutUint16(hdr[:], uint16(len(resp)))
				_, _ = c.Write(hdr[:])
				_, _ = c.Write(resp)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func dnsQuestion(t *testing.T) []byte {
	t.Helper()
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x1234, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName("app.example.internal."),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	raw, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func dnsAnswer(query []byte, ip [4]byte) []byte {
	var q dnsmessage.Message
	if err := q.Unpack(query); err != nil || len(q.Questions) == 0 {
		resp := make([]byte, 12)
		if len(query) >= 2 {
			resp[0], resp[1] = query[0], query[1]
		}
		resp[2] = 0x80
		resp[3] = 2
		return resp
	}
	resp := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true},
		Questions: q.Questions,
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{
				Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30,
			},
			Body: &dnsmessage.AResource{A: ip},
		}},
	}
	raw, err := resp.Pack()
	if err != nil {
		resp := make([]byte, 12)
		resp[0], resp[1] = query[0], query[1]
		resp[2] = 0x80
		resp[3] = 2
		return resp
	}
	return raw
}

func dnsA(t *testing.T, raw []byte) [4]byte {
	t.Helper()
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil {
		t.Fatal(err)
	}
	if len(msg.Answers) != 1 {
		t.Fatalf("answers = %d", len(msg.Answers))
	}
	a, ok := msg.Answers[0].Body.(*dnsmessage.AResource)
	if !ok {
		t.Fatalf("body %T", msg.Answers[0].Body)
	}
	return a.A
}

func isNetTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func messageHasTC(raw []byte) bool {
	return len(raw) >= 3 && raw[2]&0x02 != 0
}

func bytesEqual(a, b [4]byte) bool { return a == b }

// scriptedBackend answers every query with fn.
type scriptedBackend struct {
	name  string
	calls atomic.Int32
	fn    func(ctx context.Context, query []byte) ([]byte, error)
}

func (b *scriptedBackend) Query(ctx context.Context, query []byte) ([]byte, error) {
	b.calls.Add(1)
	return b.fn(ctx, query)
}

func (b *scriptedBackend) String() string { return b.name }

type countRecorder map[string]int

func (r countRecorder) UpstreamError(upstream, _, _ string) { r[upstream]++ }

func optInQuery(t *testing.T, id uint16) []byte {
	t.Helper()
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name: dnsmessage.MustNewName("app.example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
		}},
	}
	raw, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// editReply returns a reply to query after edit changes it.
func editReply(query []byte, edit func(*dnsmessage.Message)) []byte {
	var msg dnsmessage.Message
	if err := msg.Unpack(dnsAnswer(query, [4]byte{192, 0, 2, 10})); err != nil {
		return nil
	}
	if edit != nil {
		edit(&msg)
	}
	raw, err := msg.Pack()
	if err != nil {
		return nil
	}
	return raw
}

func rcodeBackend(name string, rcode dnsmessage.RCode) *scriptedBackend {
	return &scriptedBackend{name: name, fn: func(_ context.Context, q []byte) ([]byte, error) {
		return editReply(q, func(m *dnsmessage.Message) {
			m.RCode = rcode
			if rcode != dnsmessage.RCodeSuccess {
				m.Answers = nil
			}
		}), nil
	}}
}

func replyRCode(raw []byte) dnsmessage.RCode { return dnsmessage.RCode(raw[3] & 0x0f) }

func TestRCodeFailoverOffByDefault(t *testing.T) {
	m := testManager()
	first := rcodeBackend("192.0.2.1:53", dnsmessage.RCodeServerFailure)
	second := rcodeBackend("192.0.2.2:53", dnsmessage.RCodeSuccess)
	resp, err := m.Query(context.Background(), []Backend{first, second}, optInQuery(t, 7))
	if err != nil || replyRCode(resp) != dnsmessage.RCodeServerFailure || second.calls.Load() != 0 {
		t.Fatalf("err %v, second calls %d", err, second.calls.Load())
	}
}

func TestRCodeFailoverTriesNextBackend(t *testing.T) {
	for _, rcode := range []dnsmessage.RCode{dnsmessage.RCodeServerFailure, dnsmessage.RCodeRefused} {
		m := testManager()
		m.SetOptions(Options{RCodeFailover: true})
		rec := countRecorder{}
		m.SetRecorder(rec)
		first := rcodeBackend("192.0.2.1:53", rcode)
		second := rcodeBackend("192.0.2.2:53", dnsmessage.RCodeSuccess)
		ctx, trace := WithTrace(context.Background())
		resp, err := m.Query(ctx, []Backend{first, second}, optInQuery(t, 7))
		if err != nil || replyRCode(resp) != dnsmessage.RCodeSuccess {
			t.Fatalf("%v: err %v", rcode, err)
		}
		if rec[first.name] != 1 || rec[second.name] != 0 {
			t.Errorf("%v: recorded %v", rcode, rec)
		}
		if m.isUnhealthy(first.name) {
			t.Errorf("%v: one error reply put the backend in backoff", rcode)
		}
		if got := trace.Upstreams(); len(got) != 1 || got[0] != second.name {
			t.Errorf("%v: trace %v", rcode, got)
		}
	}
}

func TestRCodeFailoverKeepsOtherReplies(t *testing.T) {
	m := testManager()
	m.SetOptions(Options{RCodeFailover: true})
	first := rcodeBackend("192.0.2.1:53", dnsmessage.RCodeNameError)
	second := rcodeBackend("192.0.2.2:53", dnsmessage.RCodeSuccess)
	resp, err := m.Query(context.Background(), []Backend{first, second}, optInQuery(t, 7))
	if err != nil || replyRCode(resp) != dnsmessage.RCodeNameError || second.calls.Load() != 0 {
		t.Fatalf("err %v, second calls %d", err, second.calls.Load())
	}
}

func TestRCodeFailoverReturnsErrorReply(t *testing.T) {
	m := testManager()
	m.SetPolicy(Policy{Retries: 2})
	m.SetOptions(Options{RCodeFailover: true})
	first := rcodeBackend("192.0.2.1:53", dnsmessage.RCodeRefused)
	second := rcodeBackend("192.0.2.2:53", dnsmessage.RCodeServerFailure)
	ctx, trace := WithTrace(context.Background())
	resp, err := m.Query(ctx, []Backend{first, second}, optInQuery(t, 7))
	if err != nil || replyRCode(resp) != dnsmessage.RCodeRefused {
		t.Fatalf("err %v, want the first error reply", err)
	}
	if first.calls.Load() != 1 || second.calls.Load() != 1 {
		t.Errorf("calls %d and %d, want one each", first.calls.Load(), second.calls.Load())
	}
	if got := trace.Upstreams(); len(got) != 1 || got[0] != first.name {
		t.Errorf("trace %v", got)
	}

	down := &scriptedBackend{name: "192.0.2.3:53", fn: func(context.Context, []byte) ([]byte, error) {
		return nil, errors.New("down")
	}}
	resp, err = m.Query(context.Background(), []Backend{down, second}, optInQuery(t, 7))
	if err != nil || replyRCode(resp) != dnsmessage.RCodeServerFailure {
		t.Fatalf("err %v, want the error reply", err)
	}
	if down.calls.Load() != 3 {
		t.Errorf("unreachable backend asked %d times, want 3", down.calls.Load())
	}
}

func TestRCodeFailoverLeavesBackoff(t *testing.T) {
	m := testManager()
	m.SetOptions(Options{RCodeFailover: true})
	b := rcodeBackend("192.0.2.1:53", dnsmessage.RCodeServerFailure)
	m.markUnhealthy(b.name)
	if _, err := m.Query(context.Background(), []Backend{b}, optInQuery(t, 7)); err != nil {
		t.Fatal(err)
	}
	if !m.isUnhealthy(b.name) {
		t.Error("an error reply cleared the backoff")
	}
}

func TestBudgetCap(t *testing.T) {
	m := testManager()
	m.SetPolicy(Policy{Timeout: 5 * time.Second, Retries: 2})
	if got := m.QueryBudget(Policy{Retries: -1}, 2); got != 30*time.Second {
		t.Fatalf("uncapped budget %s", got)
	}
	m.SetOptions(Options{Budget: 100 * time.Millisecond})
	if got := m.QueryBudget(Policy{Retries: -1}, 2); got != 100*time.Millisecond {
		t.Fatalf("capped budget %s", got)
	}
	if got := m.QueryBudget(Policy{Timeout: 50 * time.Millisecond}, 1); got != 50*time.Millisecond {
		t.Fatalf("budget under the cap %s", got)
	}
	start := time.Now()
	_, err := m.Query(context.Background(), []Backend{hangBackend{"192.0.2.1:53"}, hangBackend{"192.0.2.2:53"}}, optInQuery(t, 7))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("query took %s", took)
	}
	if m.isUnhealthy("192.0.2.1:53") {
		t.Error("an attempt cut short by the cap put the backend in backoff")
	}
}

func TestBudgetCapReturnsErrorReply(t *testing.T) {
	m := testManager()
	m.SetPolicy(Policy{Timeout: 5 * time.Second})
	m.SetOptions(Options{RCodeFailover: true, Budget: 100 * time.Millisecond})
	first := rcodeBackend("192.0.2.1:53", dnsmessage.RCodeRefused)
	resp, err := m.Query(context.Background(), []Backend{first, hangBackend{"192.0.2.2:53"}}, optInQuery(t, 7))
	if err != nil || replyRCode(resp) != dnsmessage.RCodeRefused {
		t.Fatalf("err %v, want the error reply", err)
	}
}

func TestValidateRepliesRandomizesID(t *testing.T) {
	m := testManager()
	m.SetOptions(Options{ValidateReplies: true})
	seen := map[uint16]bool{}
	b := &scriptedBackend{name: "192.0.2.1:53", fn: func(_ context.Context, q []byte) ([]byte, error) {
		seen[binary.BigEndian.Uint16(q)] = true
		return editReply(q, nil), nil
	}}
	query := optInQuery(t, 1)
	for range 20 {
		resp, err := m.Query(context.Background(), []Backend{b}, query)
		if err != nil {
			t.Fatal(err)
		}
		if id := binary.BigEndian.Uint16(resp); id != 1 {
			t.Fatalf("reply ID %d, want the caller's ID", id)
		}
	}
	if binary.BigEndian.Uint16(query) != 1 {
		t.Fatal("the caller's query was modified")
	}
	if len(seen) < 2 {
		t.Fatalf("upstream saw IDs %v", seen)
	}
}

func otherName(m *dnsmessage.Message) {
	m.Questions[0].Name = dnsmessage.MustNewName("other.example.com.")
}

func TestQuestionMatches(t *testing.T) {
	query := optInQuery(t, 7)
	for _, tc := range []struct {
		name string
		edit func(*dnsmessage.Message)
		want bool
	}{
		{"same", nil, true},
		{"case", func(m *dnsmessage.Message) { m.Questions[0].Name = dnsmessage.MustNewName("APP.Example.COM.") }, true},
		{"name", otherName, false},
		{"type", func(m *dnsmessage.Message) { m.Questions[0].Type = dnsmessage.TypeAAAA }, false},
		{"class", func(m *dnsmessage.Message) { m.Questions[0].Class = dnsmessage.ClassCHAOS }, false},
		{"two questions", func(m *dnsmessage.Message) { m.Questions = append(m.Questions, m.Questions[0]) }, false},
		{"no question", func(m *dnsmessage.Message) { m.Questions = nil }, false},
		{"error without question", func(m *dnsmessage.Message) {
			m.RCode, m.Questions, m.Answers = dnsmessage.RCodeRefused, nil, nil
		}, true},
		{"truncated without question", func(m *dnsmessage.Message) {
			m.Truncated, m.Questions, m.Answers = true, nil, nil
		}, true},
		{"error without question with answers", func(m *dnsmessage.Message) {
			m.RCode, m.Questions = dnsmessage.RCodeNameError, nil
		}, false},
		{"error for another name", func(m *dnsmessage.Message) {
			otherName(m)
			m.RCode, m.Answers = dnsmessage.RCodeServerFailure, nil
		}, false},
	} {
		if got := QuestionMatches(query, editReply(query, tc.edit)); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if QuestionMatches(query, query[:5]) || QuestionMatches(query[:12], editReply(query, nil)) {
		t.Error("a truncated message matched")
	}
}

// datagramConn is an in-memory UDP connection. Each write queues the
// datagrams reply returns, and a read with none left times out.
type datagramConn struct {
	net.Conn
	reply func([]byte) [][]byte
	queue [][]byte
}

func (c *datagramConn) Write(p []byte) (int, error) {
	c.queue = append(c.queue, c.reply(p)...)
	return len(p), nil
}

func (c *datagramConn) Read(p []byte) (int, error) {
	if len(c.queue) == 0 {
		return 0, context.DeadlineExceeded
	}
	n := copy(p, c.queue[0])
	c.queue = c.queue[1:]
	return n, nil
}

func (c *datagramConn) Close() error                { return nil }
func (c *datagramConn) LocalAddr() net.Addr         { return &net.UDPAddr{} }
func (c *datagramConn) RemoteAddr() net.Addr        { return &net.UDPAddr{} }
func (c *datagramConn) SetDeadline(time.Time) error { return nil }

// memDialer serves datagrams over UDP and, when stream is set, one framed
// reply over TCP.
type memDialer struct {
	datagrams func([]byte) [][]byte
	stream    func([]byte) []byte
}

func (d memDialer) Dial(_ context.Context, network, _ string) (net.Conn, error) {
	if network == "udp" {
		return &datagramConn{reply: d.datagrams}, nil
	}
	if d.stream == nil {
		return nil, errors.New("no stream")
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		var hdr [2]byte
		if _, err := io.ReadFull(server, hdr[:]); err != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(hdr[:]))
		if _, err := io.ReadFull(server, q); err != nil {
			return
		}
		resp := d.stream(q)
		binary.BigEndian.PutUint16(hdr[:], uint16(len(resp)))
		_, _ = server.Write(append(hdr[:], resp...))
	}()
	return client, nil
}

func validatingManager(t *testing.T, d DNSDialer) *Manager {
	t.Helper()
	m, err := NewManager([]string{"192.0.2.53:53"}, Dialers{Tailnet: d}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	m.SetPolicy(Policy{Timeout: time.Second})
	m.SetOptions(Options{ValidateReplies: true})
	return m
}

func TestValidateRepliesSkipsMismatchedDatagrams(t *testing.T) {
	m := validatingManager(t, memDialer{datagrams: func(q []byte) [][]byte {
		return [][]byte{
			{1, 2, 3},
			editReply(q, func(r *dnsmessage.Message) { r.ID++ }),
			editReply(q, func(r *dnsmessage.Message) { r.Response = false }),
			editReply(q, otherName),
			editReply(q, nil),
		}
	}})
	created, err := m.CreateBackends([]string{"192.0.2.54:53"})
	if err != nil {
		t.Fatal(err)
	}
	for _, backends := range [][]Backend{nil, created} {
		resp, err := m.Query(context.Background(), backends, optInQuery(t, 7))
		if err != nil {
			t.Fatal(err)
		}
		if got := dnsA(t, resp); got != [4]byte{192, 0, 2, 10} {
			t.Fatalf("answer %v", got)
		}
	}
}

func TestValidateRepliesChecksStream(t *testing.T) {
	none := func([]byte) [][]byte { return nil }
	m := validatingManager(t, memDialer{datagrams: none, stream: func(q []byte) []byte { return editReply(q, otherName) }})
	if _, err := m.Query(context.Background(), nil, optInQuery(t, 7)); err == nil {
		t.Fatal("accepted a stream reply for another name")
	}
	m = validatingManager(t, memDialer{datagrams: none, stream: func(q []byte) []byte {
		return editReply(q, func(r *dnsmessage.Message) {
			r.RCode, r.Questions, r.Answers = dnsmessage.RCodeServerFailure, nil, nil
		})
	}})
	resp, err := m.Query(context.Background(), nil, optInQuery(t, 7))
	if err != nil || replyRCode(resp) != dnsmessage.RCodeServerFailure {
		t.Fatalf("err %v, want the error reply without a question", err)
	}
}

func TestBudgetCapKeepsBackoffForOwnDeadline(t *testing.T) {
	m := testManager()
	m.SetPolicy(Policy{Timeout: 5 * time.Second, Retries: 0})
	m.SetOptions(Options{Budget: 10 * time.Second})
	outer, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ctx, cancelOwn := WithOwnTimeout(outer, 50*time.Millisecond)
	defer cancelOwn()
	if _, err := m.Query(ctx, []Backend{hangBackend{"192.0.2.1:53"}}, optInQuery(t, 7)); err == nil {
		t.Fatal("query succeeded")
	}
	if !m.isUnhealthy("192.0.2.1:53") {
		t.Error("a timeout under the caller's own deadline did not back off")
	}
}

func TestBudgetCapAllowsLongerRuleTimeout(t *testing.T) {
	m := testManager()
	m.SetOptions(Options{Budget: 8 * time.Second})
	if got := m.QueryBudget(Policy{Timeout: 10 * time.Second, Retries: 1}, 1); got != 10*time.Second {
		t.Fatalf("budget %s, want 10s", got)
	}
	if got := m.QueryBudget(Policy{Timeout: 5 * time.Second, Retries: 1}, 1); got != 8*time.Second {
		t.Fatalf("budget %s, want 8s", got)
	}
}
