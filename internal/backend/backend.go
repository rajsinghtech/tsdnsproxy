// Package backend provides DNS backend implementations for query forwarding
package backend

import (
	"context"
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
	tailnetRoutes   DNSDialer
	logf            func(format string, args ...any)
	recorder        Recorder
	policy          Policy
}

// Recorder receives upstream failure counts. It may be nil.
type Recorder interface {
	UpstreamError(upstream string)
}

// NewManager creates a new backend manager.
// A bare address dials through the tailnet dialer. An invalid address is an error.
func NewManager(defaultServers []string, dialers Dialers, logf func(format string, args ...any)) (*Manager, error) {
	if logf == nil {
		logf = func(format string, args ...any) {}
	}
	m := &Manager{
		unhealthy:     make(map[string]*backendHealth),
		done:          make(chan struct{}),
		direct:        dialers.Direct,
		tailnet:       dialers.Tailnet,
		tailnetRoutes: dialers.TailnetRoutes,
		logf:          logf,
		policy:        Policy{Timeout: DefaultTimeout, Retries: DefaultRetries},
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
	return eff.Timeout * time.Duration(eff.Retries+1) * time.Duration(servers)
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

	var lastErr error
	failed := make(map[string]bool, len(order))
	for pass := 0; pass <= p.Retries; pass++ {
		for _, backend := range order {
			if err := ctx.Err(); err != nil {
				if lastErr == nil {
					lastErr = err
				}
				return nil, fmt.Errorf("all backends failed, last error: %w", lastErr)
			}
			name := backend.String()
			m.logf("[v] trying backend: %s (pass %d)", name, pass+1)
			attemptCtx, cancel := context.WithTimeout(ctx, p.Timeout)
			resp, err := backend.Query(attemptCtx, query)
			cancel()
			if err == nil {
				m.markHealthy(name)
				m.logf("[v] backend %s succeeded", name)
				noteUpstream(ctx, name)
				return resp, nil
			}
			m.logf("[v] backend %s failed: %v", name, err)
			lastErr = err
			if m.recorder != nil {
				m.recorder.UpstreamError(name)
			}
			if !failed[name] {
				failed[name] = true
				m.markUnhealthy(name)
			}
		}
	}
	return nil, fmt.Errorf("all backends failed, last error: %w", lastErr)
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
		// Only an explicit tailnet:// address accepts subnet routes.
		// A bare address keeps the default tailnet dial without that.
		if ep.Explicit && m.tailnetRoutes != nil {
			dialer = m.tailnetRoutes
		}
		if dialer == nil {
			return nil, fmt.Errorf("tailnet dialer is not configured")
		}
	} else {
		dialer = m.direct
	}
	backend := NewUDPBackend(ep.Addr, dialer, m.logf)
	backend.mode = string(ep.Mode)
	if ep.Explicit && ep.Mode == DialTailnet {
		backend.label = "tailnet://" + ep.Addr
	}
	if ep.Explicit && ep.Mode == DialDirect {
		backend.label = "direct://" + ep.Addr
	}
	return backend, nil
}

// BackendStatus is one configured default upstream and its health.
type BackendStatus struct {
	Address  string
	Mode     string
	Healthy  bool
	Failures int
	RetryAt  time.Time
}

// Status lists the default backends and any upstream currently marked unhealthy.
func (m *Manager) Status() []BackendStatus {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now()
	seen := map[string]bool{}
	var out []BackendStatus
	for _, b := range m.defaultBackends {
		u, ok := b.(*UDPBackend)
		if !ok || u == nil {
			continue
		}
		st := BackendStatus{Address: u.Address(), Mode: u.DialMode(), Healthy: true}
		if h, exists := m.unhealthy[b.String()]; exists && now.Before(h.unhealthyUntil) {
			st.Healthy = false
			st.Failures = h.failureCount
			st.RetryAt = h.unhealthyUntil
		}
		seen[b.String()] = true
		out = append(out, st)
	}
	for name, h := range m.unhealthy {
		if seen[name] || h == nil || !now.Before(h.unhealthyUntil) {
			continue
		}
		mode := DialTailnet
		if strings.HasPrefix(name, "direct://") {
			mode = DialDirect
		}
		out = append(out, BackendStatus{
			Address:  name,
			Mode:     string(mode),
			Healthy:  false,
			Failures: h.failureCount,
			RetryAt:  h.unhealthyUntil,
		})
	}
	return out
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
			return nil, fmt.Errorf("udp: %w", err)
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
		return nil, fmt.Errorf("tcp response length %d", respLen)
	}
	resp := make([]byte, respLen)
	if _, err := readFull(conn, resp); err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if !validDNSResponse(query, resp) {
		return nil, fmt.Errorf("tcp response from %s does not match the query", b.server)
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
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if n < 12 {
		return nil, fmt.Errorf("udp response is %d bytes", n)
	}
	out := make([]byte, n)
	copy(out, buf[:n])
	if !validDNSResponse(query, out) {
		return nil, fmt.Errorf("udp response from %s does not match the query", b.server)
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
		return nil, fmt.Errorf("dial %s %s: %w", network, address, err)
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
		return nil, fmt.Errorf("dial %s %s: %w", network, address, ctx.Err())
	case res := <-ch:
		if res.err != nil {
			return nil, fmt.Errorf("dial %s %s: %w", network, address, res.err)
		}
		if res.conn == nil {
			return nil, fmt.Errorf("dial %s %s: nil connection", network, address)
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
