// Package backend provides DNS backend implementations for query forwarding
package backend

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/constants"
	"golang.org/x/net/dns/dnsmessage"
)

type DNSDialer interface {
	Dial(ctx context.Context, network, address string) (net.Conn, error)
}

type netDialer struct {
	net.Dialer
}

func (d netDialer) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	return d.DialContext(ctx, network, address)
}

// Backend represents a DNS backend that can handle queries
type Backend interface {
	// Query sends a DNS query and returns the response
	Query(ctx context.Context, query []byte) ([]byte, error)

	// String returns a human-readable representation
	String() string
}

// backendHealth tracks backend health with exponential backoff
type backendHealth struct {
	unhealthyUntil time.Time
	failureCount   int
}

// Manager manages multiple DNS backends with failover
type Manager struct {
	defaultBackends []Backend
	mu              sync.RWMutex
	unhealthy       map[string]*backendHealth
	done            chan struct{}
	closeOnce       sync.Once
	direct          DNSDialer
	tailnet         DNSDialer
	logf            func(format string, args ...any)
	recorder        Recorder
	policy          Policy
	opts            Options
}

// Options are opt-in behaviors of a Manager. The zero value keeps the defaults.
type Options struct {
	// RCodeFailover tries the next backend after a SERVFAIL or REFUSED reply.
	RCodeFailover bool
	// Budget caps the total time of one Query call. Zero means no cap.
	Budget time.Duration
	// ValidateReplies sends a random ID with each attempt and requires the
	// reply to carry the question that was asked.
	ValidateReplies bool
}

// SetOptions installs o. Call it before the manager serves queries.
func (m *Manager) SetOptions(o Options) {
	if m == nil {
		return
	}
	m.opts = o
	for _, b := range m.defaultBackends {
		if u, ok := b.(*UDPBackend); ok {
			u.validate = o.ValidateReplies
		}
	}
}

// Recorder receives upstream failure counts. It may be nil.
// dialMode is tailnet or direct, and reason is an ErrorReason value.
type Recorder interface {
	UpstreamError(upstream, dialMode, reason string)
}

// RequestRecorder is an optional extension of Recorder that receives every
// upstream attempt. resp is the reply when err is nil.
type RequestRecorder interface {
	UpstreamRequest(upstream, dialMode string, resp []byte, err error, d time.Duration)
}

// NewManager creates a new backend manager.
// A bare address dials through the tailnet dialer. An invalid address is an error.
func NewManager(defaultServers []string, dialers Dialers, logf func(format string, args ...any)) (*Manager, error) {
	if logf == nil {
		logf = func(format string, args ...any) {}
	}
	m := &Manager{
		unhealthy: make(map[string]*backendHealth),
		done:      make(chan struct{}),
		direct:    dialers.Direct,
		tailnet:   dialers.Tailnet,
		logf:      logf,
		policy:    Policy{Timeout: DefaultTimeout, Retries: DefaultRetries},
	}
	for _, server := range defaultServers {
		if strings.TrimSpace(server) == "" {
			continue
		}
		backend, err := m.newBackend(server)
		if err != nil {
			return nil, err
		}
		m.defaultBackends = append(m.defaultBackends, backend)
	}

	// Start cleanup goroutine for unhealthy backends
	go m.cleanupUnhealthy()

	return m, nil
}

// SetPolicy sets the default attempt timeout and retry count.
// A zero Timeout or negative Retries keeps the current value.
func (m *Manager) SetPolicy(p Policy) {
	if m == nil {
		return
	}
	if p.Timeout > 0 {
		m.policy.Timeout = p.Timeout
	}
	if p.Retries >= 0 {
		m.policy.Retries = p.Retries
	}
}

// effectivePolicy merges the policy carried by ctx over the manager defaults.
func (m *Manager) effectivePolicy(ctx context.Context) Policy {
	out := Policy{Timeout: DefaultTimeout}
	if m.policy.Timeout > 0 {
		out.Timeout = m.policy.Timeout
	}
	if m.policy.Retries > 0 {
		out.Retries = m.policy.Retries
	}
	if p, ok := policyFrom(ctx); ok {
		if p.Timeout > 0 {
			out.Timeout = p.Timeout
		}
		if p.Retries >= 0 {
			out.Retries = p.Retries
		}
	}
	return out
}

// QueryBudget is the longest an ask can take under p: the attempt timeout,
// times one pass plus retries, times the number of upstreams. servers is the
// rule's upstream count, and 0 means the default upstreams.
func (m *Manager) QueryBudget(p Policy, servers int) time.Duration {
	eff := m.effectivePolicy(WithPolicy(context.Background(), p))
	if servers <= 0 {
		m.mu.RLock()
		servers = len(m.defaultBackends)
		m.mu.RUnlock()
	}
	if servers <= 0 {
		servers = 1
	}
	budget := eff.Timeout * time.Duration(eff.Retries+1) * time.Duration(servers)
	if limit := m.budgetFor(p); limit > 0 && budget > limit {
		return limit
	}
	return budget
}

// budgetFor is the cap for a call under p. A timeout set explicitly for one
// rule is always allowed one full attempt.
func (m *Manager) budgetFor(p Policy) time.Duration {
	if m.opts.Budget > 0 && p.Timeout > m.opts.Budget {
		return p.Timeout
	}
	return m.opts.Budget
}

// BudgetCap is the cap set through Options.Budget. Zero means no cap.
func (m *Manager) BudgetCap() time.Duration {
	return m.opts.Budget
}

// Query tries backends in order until one answers.
// Upstreams in backoff go last instead of being skipped, so a lone failing
// upstream is still asked. Each attempt is bounded by the policy timeout.
// When every upstream fails, the list is tried again up to Retries times.
func (m *Manager) Query(ctx context.Context, backends []Backend, query []byte) ([]byte, error) {
	if len(backends) == 0 {
		backends = m.defaultBackends
		m.logf("[v] using default backends: %d available", len(backends))
	}
	if len(backends) == 0 {
		return nil, fmt.Errorf("no backends available")
	}
	p := m.effectivePolicy(ctx)
	order := m.healthOrder(backends)

	// capAt is when the budget cap ends this call. It stays zero when a
	// shorter deadline of the caller's own, such as a zone timeout, applies.
	var capAt time.Time
	own, _ := policyFrom(ctx)
	if limit := m.budgetFor(own); limit > 0 {
		capAt = time.Now().Add(limit)
		if dl, ok := ctx.Deadline(); ok && dl.Before(capAt) {
			capAt = dl
			if own, _ := ctx.Value(ownDeadlineKey{}).(time.Time); own.Equal(dl) {
				capAt = time.Time{}
			}
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}

	var lastErr error
	failed := make(map[string]bool, len(order))
	// errReply is the first SERVFAIL or REFUSED reply, returned when no
	// backend does better. replied holds the backends that sent one.
	var errReply []byte
	var errFrom string
	var replied map[string]bool
	giveUp := func() ([]byte, error) {
		if errReply != nil {
			noteUpstream(ctx, errFrom)
			return errReply, nil
		}
		return nil, fmt.Errorf("all backends failed, last error: %w", lastErr)
	}
	for pass := 0; pass <= p.Retries; pass++ {
		if len(replied) > 0 && len(replied) >= len(order) {
			break
		}
		for _, backend := range order {
			if err := ctx.Err(); err != nil {
				if lastErr == nil {
					lastErr = err
				}
				return giveUp()
			}
			name := backend.String()
			if replied[name] {
				continue
			}
			m.logf("[v] trying backend: %s (pass %d)", name, pass+1)
			// shortened is set when the budget cap leaves this attempt
			// less than its own timeout.
			var cutAt time.Time
			if !capAt.IsZero() && time.Until(capAt) < p.Timeout {
				cutAt = capAt
			}
			attemptCtx, cancel := context.WithTimeout(ctx, p.Timeout)
			start := time.Now()
			resp, err := m.attempt(attemptCtx, backend, query)
			cancel()
			if rr, ok := m.recorder.(RequestRecorder); ok {
				rr.UpstreamRequest(name, backendDialMode(backend), resp, err, time.Since(start))
			}
			cutShort := !cutAt.IsZero() && (ctx.Err() != nil || !time.Now().Before(cutAt))
			if err == nil && m.opts.RCodeFailover && failoverRCode(resp) {
				// The backend is reachable and may fail only for this
				// name, so its backoff state is left as it is.
				m.logf("[v] backend %s answered rcode %d, trying the next backend", name, resp[3]&0x0f)
				if m.recorder != nil {
					m.recorder.UpstreamError(name, backendDialMode(backend), rcodeReason(resp))
				}
				if replied == nil {
					replied = make(map[string]bool, len(order))
					errReply, errFrom = resp, name
				}
				replied[name] = true
				continue
			}
			if err == nil {
				m.markHealthy(name)
				m.logf("[v] backend %s succeeded", name)
				noteUpstream(ctx, name)
				return resp, nil
			}
			m.logf("[v] backend %s failed: %v", name, err)
			noteFailure(ctx, name)
			lastErr = err
			if m.recorder != nil {
				m.recorder.UpstreamError(name, backendDialMode(backend), ErrorReason(err))
			}
			if cutShort {
				continue
			}
			if !failed[name] {
				failed[name] = true
				m.markUnhealthy(name)
			}
		}
	}
	return giveUp()
}

type ownDeadlineKey struct{}

// WithOwnTimeout is context.WithTimeout for a deadline that belongs to the
// caller and not to the budget cap, so an attempt it ends still counts
// against the backend.
func WithOwnTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	outer, bounded := ctx.Deadline()
	ctx, cancel := context.WithTimeout(ctx, d)
	if dl, _ := ctx.Deadline(); !bounded || dl.Before(outer) {
		ctx = context.WithValue(ctx, ownDeadlineKey{}, dl)
	}
	return ctx, cancel
}

// attempt runs one exchange with backend. With ValidateReplies the exchange
// uses a fresh random ID, and the reply gets the caller's ID back.
func (m *Manager) attempt(ctx context.Context, backend Backend, query []byte) ([]byte, error) {
	if !m.opts.ValidateReplies || len(query) < 12 {
		return backend.Query(ctx, query)
	}
	sent := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(sent, RandomID())
	resp, err := backend.Query(ctx, sent)
	if err != nil {
		return nil, err
	}
	if !validDNSResponse(sent, resp) || !QuestionMatches(sent, resp) {
		return nil, fmt.Errorf("%w: response from %s does not match the query", ErrBadResponse, backend)
	}
	resp = append([]byte(nil), resp...)
	copy(resp[:2], query[:2])
	return resp, nil
}

// failoverRCode reports whether resp is SERVFAIL or REFUSED.
func failoverRCode(resp []byte) bool {
	if len(resp) < 12 {
		return false
	}
	switch dnsmessage.RCode(resp[3] & 0x0f) {
	case dnsmessage.RCodeServerFailure, dnsmessage.RCodeRefused:
		return true
	}
	return false
}

func rcodeReason(resp []byte) string {
	if dnsmessage.RCode(resp[3]&0x0f) == dnsmessage.RCodeRefused {
		return ReasonRefused
	}
	return ReasonServfail
}

// RandomID returns an unpredictable DNS message ID.
func RandomID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

// QuestionMatches reports whether resp answers the single question in query.
// Names compare without regard to ASCII case. An error or truncated reply
// may leave the question out when it carries no answers.
func QuestionMatches(query, resp []byte) bool {
	var qp, rp dnsmessage.Parser
	if _, err := qp.Start(query); err != nil {
		return false
	}
	want, err := qp.AllQuestions()
	if err != nil || len(want) != 1 {
		return false
	}
	hdr, err := rp.Start(resp)
	if err != nil {
		return false
	}
	got, err := rp.AllQuestions()
	if err != nil {
		return false
	}
	if len(got) == 0 {
		return (hdr.RCode != dnsmessage.RCodeSuccess || hdr.Truncated) && binary.BigEndian.Uint16(resp[6:8]) == 0
	}
	return len(got) == 1 && got[0].Type == want[0].Type && got[0].Class == want[0].Class &&
		SameName(got[0].Name, want[0].Name)
}

// SameName compares two DNS names, folding ASCII letters only.
func SameName(a, b dnsmessage.Name) bool {
	if a.Length != b.Length {
		return false
	}
	for i := range int(a.Length) {
		if lowerASCII(a.Data[i]) != lowerASCII(b.Data[i]) {
			return false
		}
	}
	return true
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// healthOrder returns backends with those in backoff moved to the end.
func (m *Manager) healthOrder(backends []Backend) []Backend {
	out := make([]Backend, 0, len(backends))
	var later []Backend
	for _, b := range backends {
		if m.isUnhealthy(b.String()) {
			m.logf("[v] backend %s is in backoff, trying it last", b.String())
			later = append(later, b)
			continue
		}
		out = append(out, b)
	}
	return append(out, later...)
}

// CreateBackends creates backend instances from server addresses.
// An empty entry is skipped. A bad address returns an error.
func (m *Manager) CreateBackends(servers []string) ([]Backend, error) {
	var backends []Backend
	for _, server := range servers {
		if strings.TrimSpace(server) == "" {
			continue
		}
		backend, err := m.newBackend(server)
		if err != nil {
			return nil, err
		}
		backends = append(backends, backend)
	}
	return backends, nil
}

func (m *Manager) newBackend(raw string) (Backend, error) {
	ep, err := ParseEndpoint(raw, DialTailnet)
	if err != nil {
		return nil, err
	}
	var dialer DNSDialer
	if ep.Mode == DialTailnet {
		dialer = m.tailnet
		if dialer == nil {
			return nil, fmt.Errorf("tailnet dialer is not configured")
		}
	} else {
		dialer = m.direct
	}
	backend := NewUDPBackend(ep.Addr, dialer, m.logf)
	backend.mode = string(ep.Mode)
	backend.validate = m.opts.ValidateReplies
	if ep.Explicit && ep.Mode == DialTailnet {
		backend.label = "tailnet://" + ep.Addr
	}
	if ep.Explicit && ep.Mode == DialDirect {
		backend.label = "direct://" + ep.Addr
	}
	return backend, nil
}

func (m *Manager) isUnhealthy(backend string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	health, exists := m.unhealthy[backend]
	if !exists {
		return false
	}

	now := time.Now()
	return now.Before(health.unhealthyUntil)
}

func (m *Manager) markUnhealthy(backend string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	health, exists := m.unhealthy[backend]
	if !exists {
		health = &backendHealth{}
		m.unhealthy[backend] = health
	}

	// Exponential backoff: 2^(n-1) seconds, capped at 5 minutes.
	// The shift is capped so a long outage cannot overflow the shift.
	health.failureCount++
	shift := health.failureCount - 1
	if shift > 9 {
		shift = 9
	}
	backoffSeconds := 1 << shift
	if backoffSeconds > constants.BackendMaxBackoffSeconds {
		backoffSeconds = constants.BackendMaxBackoffSeconds
	}

	health.unhealthyUntil = time.Now().Add(time.Duration(backoffSeconds) * time.Second)
}

// BackoffState maps each default upstream and each upstream that failed
// recently to whether it is in backoff now.
func (m *Manager) BackoffState() map[string]bool {
	if m == nil {
		return nil
	}
	now := time.Now()
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]bool, len(m.defaultBackends)+len(m.unhealthy))
	for _, b := range m.defaultBackends {
		out[b.String()] = false
	}
	for name, h := range m.unhealthy {
		out[name] = now.Before(h.unhealthyUntil)
	}
	return out
}

// backendDialMode is the dial mode of b, or direct when b does not say.
func backendDialMode(b Backend) string {
	if dm, ok := b.(interface{ DialMode() string }); ok {
		if mode := dm.DialMode(); mode != "" {
			return mode
		}
	}
	return string(DialDirect)
}

// markHealthy resets the failure count for a backend
func (m *Manager) markHealthy(backend string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	delete(m.unhealthy, backend)
}

// cleanupUnhealthy periodically removes expired unhealthy entries
func (m *Manager) cleanupUnhealthy() {
	ticker := time.NewTicker(constants.BackendCleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			m.mu.Lock()
			now := time.Now()
			for backend, health := range m.unhealthy {
				if now.After(health.unhealthyUntil) {
					// Reset failure count after successful recovery period
					delete(m.unhealthy, backend)
				}
			}
			m.mu.Unlock()
		case <-m.done:
			return
		}
	}
}

// SetRecorder installs an optional upstream error recorder.
func (m *Manager) SetRecorder(r Recorder) {
	if m != nil {
		m.recorder = r
	}
}

// Close stops the cleanup goroutine. It is safe to call more than once.
func (m *Manager) Close() {
	m.closeOnce.Do(func() { close(m.done) })
}

// upstreamUDPSize is the EDNS buffer advertised to an upstream server.
const upstreamUDPSize = 1232

// UDPBackend queries one DNS server over UDP and falls back to TCP.
type UDPBackend struct {
	server    string
	label     string
	mode      string
	timeout   time.Duration
	dnsDialer DNSDialer
	logf      func(format string, args ...any)
	// validate requires a matching question and skips mismatched datagrams.
	validate bool
}

// NewUDPBackend creates a new DNS backend
func NewUDPBackend(server string, dnsDialer DNSDialer, logf func(format string, args ...any)) *UDPBackend {
	// Ensure server has port
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}

	if logf == nil {
		logf = func(format string, args ...any) {}
	}

	return &UDPBackend{
		server:    server,
		label:     server,
		timeout:   10 * time.Second,
		dnsDialer: dnsDialer,
		logf:      logf,
	}
}

func (b *UDPBackend) Query(ctx context.Context, query []byte) ([]byte, error) {
	if len(query) < 12 {
		return nil, fmt.Errorf("query is %d bytes", len(query))
	}
	timeout := b.timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// UDP gets a third of the attempt, and at least 250ms, so a lost
	// datagram still leaves time for TCP.
	d := b.dialer()
	left := timeout
	if remain, ok := ctx.Deadline(); ok {
		left = time.Until(remain)
	}
	udpBudget := left / 3
	if udpBudget < 250*time.Millisecond {
		udpBudget = 250 * time.Millisecond
	}
	if udpBudget > left {
		udpBudget = left
	}
	if udpBudget < 0 {
		udpBudget = 0
	}

	udpQuery := withUpstreamEDNS(query, upstreamUDPSize)
	udpCtx, udpCancel := context.WithTimeout(ctx, udpBudget)
	resp, err := b.queryUDP(udpCtx, d, udpQuery)
	udpCancel()
	if err == nil && !udpTruncated(resp) {
		return resp, nil
	}
	if err != nil {
		b.logf("[v] UDP query %s failed: %v, trying TCP", b.server, err)
	} else {
		b.logf("[v] UDP response from %s is truncated, trying TCP", b.server)
	}
	tcpResp, tcpErr := b.queryTCP(ctx, d, query)
	if tcpErr != nil {
		if err == nil && udpTruncated(resp) {
			return resp, nil
		}
		if err != nil {
			return nil, errors.Join(fmt.Errorf("udp: %w", err), fmt.Errorf("tcp: %w", tcpErr))
		}
		return nil, tcpErr
	}
	return tcpResp, nil
}

// Address is the host:port this backend dials.
func (b *UDPBackend) Address() string {
	if b == nil {
		return ""
	}
	return b.server
}

// DialMode is direct or tailnet.
func (b *UDPBackend) DialMode() string {
	if b == nil || b.mode == "" {
		return string(DialDirect)
	}
	return b.mode
}

func (b *UDPBackend) dialer() DNSDialer {
	if b.dnsDialer != nil {
		return b.dnsDialer
	}
	return netDialer{}
}

func (b *UDPBackend) queryTCP(ctx context.Context, d DNSDialer, query []byte) ([]byte, error) {
	if len(query) > 65535 {
		return nil, fmt.Errorf("tcp query is %d bytes", len(query))
	}
	conn, err := dialContext(ctx, d, "tcp", b.server)
	if err != nil {
		return nil, err
	}
	b.logf("[v] TCP dial succeeded, conn_type=%T local=%s remote=%s", conn, conn.LocalAddr(), conn.RemoteAddr())
	defer func() {
		_ = conn.Close()
	}()
	if err := applyDeadline(ctx, conn); err != nil {
		return nil, err
	}

	tcpQuery := make([]byte, 2+len(query))
	// len(query) is capped at 65535 above, so it fits in two bytes.
	tcpQuery[0] = byte(uint16(len(query)) >> 8) //nolint:gosec // bounded above
	tcpQuery[1] = byte(uint16(len(query)))      //nolint:gosec // bounded above
	copy(tcpQuery[2:], query)
	if _, err := conn.Write(tcpQuery); err != nil {
		return nil, fmt.Errorf("write query: %w", err)
	}

	lenBuf := make([]byte, 2)
	if _, err := readFull(conn, lenBuf); err != nil {
		return nil, fmt.Errorf("read length: %w", err)
	}
	respLen := int(lenBuf[0])<<8 | int(lenBuf[1])
	if respLen < 12 || respLen > 65535 {
		return nil, fmt.Errorf("%w: tcp response length %d", ErrBadResponse, respLen)
	}
	resp := make([]byte, respLen)
	if _, err := readFull(conn, resp); err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if !b.accepts(query, resp) {
		return nil, fmt.Errorf("%w: tcp response from %s does not match the query", ErrBadResponse, b.server)
	}
	return resp, nil
}

func (b *UDPBackend) queryUDP(ctx context.Context, d DNSDialer, query []byte) ([]byte, error) {
	b.logf("[v] dialing %s with UDP (dialer=%T)", b.server, d)
	conn, err := dialContext(ctx, d, "udp", b.server)
	if err != nil {
		return nil, err
	}
	b.logf("[v] UDP dial succeeded, conn_type=%T local=%s remote=%s", conn, conn.LocalAddr(), conn.RemoteAddr())
	defer func() {
		_ = conn.Close()
	}()
	if err := applyDeadline(ctx, conn); err != nil {
		return nil, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, fmt.Errorf("write query: %w", err)
	}
	bufp := udpBufPool.Get().(*[]byte)
	buf := *bufp
	defer udpBufPool.Put(bufp)
	if b.validate {
		// A datagram that does not answer this query is dropped, and the
		// read goes on until the deadline.
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return nil, fmt.Errorf("read response: %w", err)
			}
			if b.accepts(query, buf[:n]) {
				return append([]byte(nil), buf[:n]...), nil
			}
			b.logf("[v] ignoring udp response from %s that does not match the query", b.server)
		}
	}
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if n < 12 {
		return nil, fmt.Errorf("%w: udp response is %d bytes", ErrBadResponse, n)
	}
	out := make([]byte, n)
	copy(out, buf[:n])
	if !validDNSResponse(query, out) {
		return nil, fmt.Errorf("%w: udp response from %s does not match the query", ErrBadResponse, b.server)
	}
	return out, nil
}

var udpBufPool = sync.Pool{New: func() any {
	buf := make([]byte, 65535)
	return &buf
}}

// dialContext dials with ctx. A dialer that ignores cancellation is abandoned
// when ctx ends, and the connection is closed if it appears later.
func dialContext(ctx context.Context, d DNSDialer, network, address string) (net.Conn, error) {
	if d == nil {
		d = netDialer{}
	}
	if err := ctx.Err(); err != nil {
		return nil, &DialError{Network: network, Address: address, Err: err}
	}
	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		conn, err := d.Dial(ctx, network, address)
		ch <- result{conn, err}
	}()
	select {
	case <-ctx.Done():
		go func() {
			res := <-ch
			if res.conn != nil {
				_ = res.conn.Close()
			}
		}()
		return nil, &DialError{Network: network, Address: address, Err: ctx.Err()}
	case res := <-ch:
		if res.err != nil {
			return nil, &DialError{Network: network, Address: address, Err: res.err}
		}
		if res.conn == nil {
			return nil, &DialError{Network: network, Address: address, Err: errNilConn}
		}
		return res.conn, nil
	}
}

func applyDeadline(ctx context.Context, conn net.Conn) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		return nil
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("set deadline: %w", err)
	}
	return nil
}

func udpTruncated(raw []byte) bool {
	return len(raw) >= 12 && raw[2]&0x02 != 0
}

func (b *UDPBackend) accepts(query, resp []byte) bool {
	if !validDNSResponse(query, resp) {
		return false
	}
	return !b.validate || QuestionMatches(query, resp)
}

func validDNSResponse(query, resp []byte) bool {
	if len(query) < 12 || len(resp) < 12 {
		return false
	}
	if query[0] != resp[0] || query[1] != resp[1] {
		return false
	}
	// QR must be set on a response.
	return resp[2]&0x80 != 0
}

// withUpstreamEDNS returns query with an OPT record advertising udpSize.
// The original bytes are returned when the message cannot be rebuilt.
func withUpstreamEDNS(query []byte, udpSize int) []byte {
	if udpSize < 512 {
		udpSize = 512
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(query); err != nil {
		return query
	}
	updated := false
	for i, extra := range msg.Additionals {
		if extra.Header.Type != dnsmessage.TypeOPT {
			continue
		}
		if int(extra.Header.Class) < udpSize {
			msg.Additionals[i].Header.Class = dnsmessage.Class(udpSize)
		}
		updated = true
	}
	if !updated {
		msg.Additionals = append(msg.Additionals, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{
				Name:  dnsmessage.MustNewName("."),
				Type:  dnsmessage.TypeOPT,
				Class: dnsmessage.Class(udpSize),
			},
			Body: &dnsmessage.OPTResource{},
		})
	}
	packed, err := msg.Pack()
	if err != nil {
		return query
	}
	return packed
}

// readFull reads exactly len(buf) bytes from conn
func readFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

func (b *UDPBackend) String() string {
	if b.label != "" {
		return b.label
	}
	return b.server
}
