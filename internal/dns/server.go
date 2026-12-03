package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/rajsinghtech/tsdnsproxy/internal/backend"
	"github.com/rajsinghtech/tsdnsproxy/internal/cache"
	"github.com/rajsinghtech/tsdnsproxy/internal/constants"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"github.com/rajsinghtech/tsdnsproxy/internal/health"
	"github.com/rajsinghtech/tsdnsproxy/internal/metrics"
	"github.com/rajsinghtech/tsdnsproxy/internal/ui"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

// serviceConfig describes a Tailscale Service to host DNS over.
type serviceConfig struct {
	name string // full service name, e.g. "svc:tsdnsproxy"
	port uint16 // TCP port to advertise (must match the Service definition)
}

type LocalClient interface {
	WhoIs(ctx context.Context, addr string) (*apitype.WhoIsResponse, error)
	Status(ctx context.Context) (*ipnstate.Status, error)
}

type BackendManager interface {
	Query(ctx context.Context, backends []backend.Backend, query []byte) ([]byte, error)
	CreateBackends(servers []string) ([]backend.Backend, error)
}

// Server implements the DNS proxy server
type Server struct {
	TSServer    *tsnet.Server
	LocalClient LocalClient
	WhoisCache  *cache.WhoisCache
	GrantCache  *cache.GrantCache
	GrantParser *grants.Parser
	BackendMgr  BackendManager
	Logf        func(format string, args ...any)
	Logger      *slog.Logger

	// Metrics receives query, latency, and translation counts. It may be nil.
	Metrics *metrics.Metrics
	// Ready tracks bound listeners for /ready.
	Ready *health.State

	// Rules, when loaded, apply to every client.
	// RulesOnly ignores ACL grants and uses the file alone.
	Rules     *grants.RulesFile
	RulesOnly bool
	// RefuseUnmatched answers REFUSED for a name that matches no rule
	// instead of forwarding it to the default upstreams.
	RefuseUnmatched bool

	// QueryTimeout bounds one client query, including upstream dials.
	// Zero means 10 seconds.
	QueryTimeout time.Duration
	// MaxUDP is the largest UDP response written to a client.
	// Zero means 1232 bytes. Clients that send no EDNS OPT still get 512.
	MaxUDP int
	// MaxInflight is the worker pool size. Zero means the built-in default.
	MaxInflight int
	// MaxMessage is the largest accepted query. Zero means 65535.
	MaxMessage int
	// RatePerSec is the per-client query rate. Zero disables the limit.
	RatePerSec float64
	// RateBurst is the per-client burst size.
	RateBurst int

	// DNSCache stores final answers. AnswerCacheSize is the entry limit.
	// A zero size leaves the cache off. TTLs are clamped to AnswerMinTTL and AnswerMaxTTL.
	DNSCache        bool
	AnswerCacheSize int
	AnswerMinTTL    time.Duration
	AnswerMaxTTL    time.Duration
	// ServeStale keeps an expired answer this long to return when upstream
	// fails or is slow (RFC 8767). Zero turns it off.
	ServeStale time.Duration
	// ServeStaleClientTimeout is how long a query for an expired answer waits
	// on the refresh before the stale answer is returned. Zero waits for the
	// refresh to finish or fail.
	ServeStaleClientTimeout time.Duration
	// CachePrefetch refreshes a popular answer before it expires.
	CachePrefetch bool

	// OnQuery receives a redacted record of each answered question. It may be nil.
	OnQuery func(ui.Query)
	// LogQueries writes each query line at info with the caller identity,
	// matched rule, action, cache state, and upstream that answered.
	LogQueries bool
	// Version and Image are shown on the status site.
	Version string
	Image   string
	// Started is when the process began serving.
	Started time.Time
	// HistoryLimit is the configured query log size. Zero means the log is off.
	HistoryLimit int

	limiter *sourceLimiter
	answers *answerCache
	learn   *peerBook

	boundMu sync.Mutex
	bound   []boundListener

	// Service hosts DNS as a Tailscale Service when set, for example "svc:dns".
	// The listener is TCP. Port 53 is used unless the value ends in @port.
	Service string

	// Worker pool for handling queries
	workerPool chan struct{}

	// Track active handlers for graceful shutdown
	handlerWg sync.WaitGroup

	runtimeOnce sync.Once
	// clients is set when the tailnet client arrives after the server is published.
	clients atomic.Pointer[localClientBox]

	// Server's own grants loaded at startup
	grantsMu     sync.RWMutex
	serverGrants []grants.GrantConfig
	grantsLoaded time.Time
	selfIP       string
}

// localClientBox holds the tailnet client. The pointer is swapped atomically
// so a late client does not race with PeerAPI queries.
type localClientBox struct {
	client LocalClient
}

// SetLocalClient records the tailnet client. It is safe to call while
// queries are running.
func (s *Server) SetLocalClient(c LocalClient) {
	if s == nil || c == nil {
		return
	}
	s.clients.Store(&localClientBox{client: c})
}

func (s *Server) currentClient() LocalClient {
	if s == nil {
		return nil
	}
	if box := s.clients.Load(); box != nil && box.client != nil {
		return box.client
	}
	return s.LocalClient
}

// Run starts both UDP and TCP DNS servers on the default Tailscale address
func (s *Server) Run(ctx context.Context) error {
	lc := s.currentClient()
	if lc == nil {
		return fmt.Errorf("get status: no local client")
	}
	status, err := lc.Status(ctx)
	if err != nil {
		return fmt.Errorf("get status: %w", err)
	}
	return s.RunWithAddrs(ctx, "tailscale", status)
}

// RunWithAddrs starts DNS servers on specified addresses. In addition to
// regular TCP/UDP listeners, addresses with a "svc:" or "service:" prefix
// are hosted as named Tailscale Services via ListenService (TCP-only).
func (s *Server) RunWithAddrs(ctx context.Context, listenAddrsStr string, status *ipnstate.Status) error {
	s.ensureRuntime()

	// Load server's own grants
	if err := s.loadServerGrants(ctx, status); err != nil {
		s.Logf("warning: failed to load server grants: %v", err)
		s.grantsMu.Lock()
		s.serverGrants = nil
		s.grantsMu.Unlock()
	}

	// Parse listen addresses and services. -service is merged in here so a
	// name given on the flag is hosted even when it is absent from listen-addrs.
	listenAddrs, services := s.parseListenAddresses(listenAddrsStr, status)
	hosted, err := ParseHostedService(s.Service)
	if err != nil {
		return err
	}
	services = mergeHostedService(services, hosted)

	// Create error channel for goroutines (2 per regular address + 1 per service)
	errCh := make(chan error, len(listenAddrs)*2+len(services))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Start UDP and TCP servers for each regular listen address
	for _, addr := range listenAddrs {
		// Start UDP server
		go func(listenAddr string) {
			if err := s.runUDP(ctx, listenAddr); err != nil {
				errCh <- fmt.Errorf("UDP server on %s: %w", listenAddr, err)
			}
		}(addr)

		// Start TCP server
		go func(listenAddr string) {
			if err := s.runTCP(ctx, listenAddr); err != nil {
				errCh <- fmt.Errorf("TCP server on %s: %w", listenAddr, err)
			}
		}(addr)
	}

	// Start Tailscale Service listeners (TCP-only)
	for _, svc := range services {
		go func(svc serviceConfig) {
			if err := s.runService(ctx, svc); err != nil {
				errCh <- fmt.Errorf("service %s: %w", svc.name, err)
			}
		}(svc)
	}

	// Wait for any server to fail or context to be done
	select {
	case err := <-errCh:
		cancel()
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// parseListenAddresses converts the listen addresses string into concrete
// addresses and Tailscale Service configurations. Addresses prefixed with
// "svc:" or "service:" are returned as serviceConfig entries instead of raw
// listen strings, since they are hosted via tsnet.ListenService (TCP-only).
func (s *Server) parseListenAddresses(listenAddrsStr string, status *ipnstate.Status) ([]string, []serviceConfig) {
	rawAddrs := strings.Split(listenAddrsStr, ",")
	var addrs []string
	var services []serviceConfig

	for _, a := range rawAddrs {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}

		// Tailscale Service: "svc:<name>" or "service:<name>", optional "@<port>"
		if name, ok := parseServiceAddr(a); ok {
			port := uint16(constants.DNSDefaultPort)
			if at := strings.LastIndex(name, "@"); at >= 0 {
				portStr := name[at+1:]
				name = name[:at]
				if p, err := strconv.Atoi(portStr); err == nil && p > 0 && p <= 65535 {
					port = uint16(p)
				} else {
					s.Logf("warning: invalid service port %q in %q, using default %d", portStr, a, port)
				}
			}
			services = append(services, serviceConfig{name: name, port: port})
			continue
		}

		switch a {
		case "tailscale":
			// Use the first tailscale IP
			if status.Self != nil && len(status.Self.TailscaleIPs) > 0 {
				addrs = append(addrs, fmt.Sprintf("%s:53", status.Self.TailscaleIPs[0]))
			} else {
				s.Logf("warning: tailscale address requested but no Tailscale IPs available, using :53")
				addrs = append(addrs, ":53")
			}
		case "0.0.0.0:53", "0.0.0.0", "all":
			addrs = append(addrs, "0.0.0.0:53")
		case "127.0.0.1:53", "127.0.0.1", "localhost":
			addrs = append(addrs, "127.0.0.1:53")
		case "[::]:53", "[::]", "ipv6":
			addrs = append(addrs, "[::]:53")
		default:
			// Custom address - validate it has a port
			if !strings.Contains(a, ":") {
				a += ":53"
			}
			addrs = append(addrs, a)
		}
	}

	s.Logf("parsed listen addresses: %v (services: %v)", addrs, services)
	return addrs, services
}

// HostedService is one Tailscale Service listener. Name is "svc:<label>".
// Port is the TCP port advertised to the tailnet.
type HostedService struct {
	Name string
	Port uint16
}

// ParseHostedService parses -service / TSDNSPROXY_SERVICE.
// An empty value means the flag is unset. "service:" is accepted and
// rewritten to "svc:". A trailing @port overrides TCP port 53.
func ParseHostedService(raw string) (HostedService, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return HostedService{}, nil
	}
	name, ok := parseServiceAddr(raw)
	if !ok {
		return HostedService{}, fmt.Errorf("service %q must look like svc:dns", raw)
	}
	port := uint16(constants.DNSDefaultPort)
	if at := strings.LastIndex(name, "@"); at >= 0 {
		portStr := name[at+1:]
		name = name[:at]
		p, err := strconv.Atoi(portStr)
		if err != nil || p <= 0 || p > 65535 {
			return HostedService{}, fmt.Errorf("service %q has invalid port %q", raw, portStr)
		}
		port = uint16(p)
	}
	if err := tailcfg.ServiceName(name).Validate(); err != nil {
		return HostedService{}, fmt.Errorf("service %q: %w", raw, err)
	}
	return HostedService{Name: name, Port: port}, nil
}

func mergeHostedService(services []serviceConfig, extra HostedService) []serviceConfig {
	if extra.Name == "" {
		return services
	}
	for _, svc := range services {
		if svc.name == extra.Name && svc.port == extra.Port {
			return services
		}
	}
	return append(services, serviceConfig{name: extra.Name, port: extra.Port})
}

// parseServiceAddr checks whether an address token refers to a Tailscale
// Service and returns the canonical "svc:<name>" form if so.
func parseServiceAddr(token string) (string, bool) {
	if strings.HasPrefix(token, "service:") {
		return "svc:" + strings.TrimSpace(token[len("service:"):]), true
	}
	if strings.HasPrefix(token, "svc:") {
		return "svc:" + strings.TrimSpace(token[len("svc:"):]), true
	}
	return "", false
}

// runUDP handles UDP DNS queries
func (s *Server) runUDP(ctx context.Context, listenAddr string) error {
	var pc net.PacketConn
	var err error

	// Determine if we should use tsnet or standard networking
	if s.shouldUseTSNet(listenAddr) {
		pc, err = s.TSServer.ListenPacket("udp", listenAddr)
	} else {
		pc, err = net.ListenPacket("udp", listenAddr)
	}
	if err != nil {
		return fmt.Errorf("listen UDP: %w", err)
	}
	defer func() {
		if err := pc.Close(); err != nil {
			s.Logf("failed to close UDP listener: %v", err)
		}
	}()

	s.Logf("listening on %s (UDP)", listenAddr)
	s.addBound("udp", listenAddr, "")
	defer s.removeBound("udp", listenAddr, "")
	return s.serveUDP(ctx, pc)
}

// serveUDP reads queries from pc until ctx is canceled.
func (s *Server) serveUDP(ctx context.Context, pc net.PacketConn) error {
	buf := make([]byte, 65535)

	for {
		select {
		case <-ctx.Done():
			s.waitForHandlers("UDP")
			return ctx.Err()
		default:
		}

		// Set read deadline for cancellation
		if err := pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
			return fmt.Errorf("set read deadline: %w", err)
		}

		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if isTimeout(err) {
				continue
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			s.Logf("read packet: %v", err)
			continue
		}

		if n < 12 || n > s.maxMessage() {
			s.Logf("[v] invalid DNS message size %d from %s", n, addr)
			continue
		}

		// Handle DNS query in goroutine with rate limiting
		packet := make([]byte, n)
		copy(packet, buf[:n])

		if !s.acquire() {
			s.Logf("dropping UDP query from %s: worker pool full", addr)
			continue
		}
		s.handlerWg.Add(1)
		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					s.Logf("panic in udp listener: %v\n%s", rec, debug.Stack())
				}
				s.release()
				s.handlerWg.Done()
			}()
			s.handleQuery(ctx, pc, addr, packet, "udp")
		}()
	}
}

// shouldUseTSNet determines if we should use tsnet for the given address
func (s *Server) shouldUseTSNet(listenAddr string) bool {
	// Extract host from address
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		// If we can't parse, assume it's a tsnet address
		return true
	}

	// Use standard networking for common non-tailscale addresses
	switch host {
	case "0.0.0.0", "127.0.0.1", "localhost", "", "::", "[::]":
		return false
	default:
		// If it looks like a tailscale IP or custom address, use tsnet
		return true
	}
}

// runTCP handles TCP DNS queries
func (s *Server) runTCP(ctx context.Context, listenAddr string) error {
	var listener net.Listener
	var err error

	// Determine if we should use tsnet or standard networking
	if s.shouldUseTSNet(listenAddr) {
		listener, err = s.TSServer.Listen("tcp", listenAddr)
	} else {
		listener, err = net.Listen("tcp", listenAddr)
	}
	if err != nil {
		return fmt.Errorf("listen TCP: %w", err)
	}
	defer func() {
		if err := listener.Close(); err != nil {
			s.Logf("failed to close TCP listener: %v", err)
		}
	}()

	s.Logf("listening on %s (TCP)", listenAddr)
	s.addBound("tcp", listenAddr, "")
	defer s.removeBound("tcp", listenAddr, "")
	return s.serveTCP(ctx, listener)
}

// serveTCP accepts connections until ctx is canceled.
func (s *Server) serveTCP(ctx context.Context, listener net.Listener) error {
	return s.serveAccept(ctx, "TCP", "tcp", listener)
}

// serveAccept accepts DNS connections until ctx is canceled.
// Closing the listener on cancellation unblocks Accept.
func (s *Server) serveAccept(ctx context.Context, label, via string, listener net.Listener) error {
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()

	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				s.waitForHandlers(label)
				return ctx.Err()
			}
			s.Logf("%s accept: %v", label, err)
			continue
		}

		if !s.acquire() {
			s.Logf("dropping %s connection from %s: worker pool full", label, conn.RemoteAddr())
			if err := conn.Close(); err != nil {
				s.Logf("failed to close connection: %v", err)
			}
			continue
		}
		s.handlerWg.Add(1)
		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					s.Logf("panic in %s listener: %v\n%s", label, rec, debug.Stack())
				}
				s.release()
				s.handlerWg.Done()
			}()
			s.handleTCPConnection(ctx, conn, via)
		}()
	}
}

// runService hosts the DNS server as a named Tailscale Service via
// tsnet.ListenService. Services are TCP-only, so UDP DNS is not available
// through this path. The node must be tagged (AdvertiseTags) to host a
// Service; see https://tailscale.com/kb/1552/tailscale-services.
//
// PROXY protocol v2 is negotiated so that the real peer tailnet IP is
// available to conn.RemoteAddr(), enabling per-identity whois lookups.
func (s *Server) runService(ctx context.Context, svc serviceConfig) error {
	ln, err := s.TSServer.ListenService(svc.name, tsnet.ServiceModeTCP{
		Port:                 svc.port,
		PROXYProtocolVersion: 2,
	})
	if err != nil {
		return fmt.Errorf("listen service: %w", err)
	}
	defer func() {
		if err := ln.Close(); err != nil {
			s.Logf("failed to close service listener %s: %v", svc.name, err)
		}
	}()

	s.Logf("listening on service %s (TCP port %d, FQDN: %s)", svc.name, svc.port, ln.FQDN)
	s.Logf("note: UDP DNS is not available via Tailscale Service %s (TCP-only by design)", svc.name)
	s.addBound("service", ln.FQDN, svc.name)
	defer s.removeBound("service", ln.FQDN, svc.name)

	// Wrap the listener to parse PROXY protocol headers and recover the
	// real peer tailnet IP for whois-based identity routing.
	proxyLn := &proxyproto.Listener{Listener: ln.Listener}
	return s.serveAccept(ctx, "service:"+svc.name, "service", proxyLn)
}

// waitForHandlers waits for active handlers to complete
func (s *Server) waitForHandlers(protocol string) {
	s.Logf("waiting for active %s handlers to complete...", protocol)
	done := make(chan struct{})
	go func() {
		s.handlerWg.Wait()
		close(done)
	}()

	select {
	case <-done:
		s.Logf("all %s handlers completed", protocol)
	case <-time.After(5 * time.Second):
		s.Logf("timeout waiting for %s handlers", protocol)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// ensureRuntime creates the worker pool and rate limiter once.
// PeerAPI queries can arrive before the UDP and TCP listeners bind.
func (s *Server) ensureRuntime() {
	s.runtimeOnce.Do(func() {
		inflight := s.MaxInflight
		if inflight <= 0 {
			inflight = constants.WorkerPoolSize
		}
		s.workerPool = make(chan struct{}, inflight)
		if s.RateBurst <= 0 {
			s.RateBurst = 1
		}
		s.limiter = newSourceLimiter(s.RatePerSec, s.RateBurst)
		if s.answers == nil && s.DNSCache && s.AnswerCacheSize > 0 {
			s.answers = newAnswerCache(s.AnswerCacheSize, s.AnswerMinTTL, s.AnswerMaxTTL, s.Metrics)
			s.answers.staleFor = s.ServeStale
			s.answers.staleWait = s.ServeStaleClientTimeout
			s.answers.prefetch = s.CachePrefetch
		}
	})
}

func (s *Server) maxMessage() int {
	if s != nil && s.MaxMessage > 0 {
		return s.MaxMessage
	}
	return 65535
}

func (s *Server) tcpLifetime() time.Duration {
	timeout := 30 * time.Second
	if s != nil && s.QueryTimeout > 0 && s.QueryTimeout*3 < timeout {
		timeout = s.QueryTimeout * 3
	}
	if timeout < time.Second {
		timeout = time.Second
	}
	return timeout
}

func (s *Server) trackListener() {
	if s.Ready != nil {
		s.Ready.AddListener()
	}
}

func (s *Server) untrackListener() {
	if s.Ready != nil {
		s.Ready.RemoveListener()
	}
}

func (s *Server) acquire() bool {
	select {
	case s.workerPool <- struct{}{}:
		s.Metrics.Inflight(1)
		return true
	default:
		s.Metrics.Dropped()
		return false
	}
}

func (s *Server) release() {
	<-s.workerPool
	s.Metrics.Inflight(-1)
}

func (s *Server) queryTimeout() time.Duration {
	if s != nil && s.QueryTimeout > 0 {
		return s.QueryTimeout
	}
	return 10 * time.Second
}

func (s *Server) handleQuery(ctx context.Context, pc net.PacketConn, addr net.Addr, packet []byte, via string) {
	start := time.Now()
	var qname, qtype, rcode, cacheState string
	var qerr error
	var err error
	var grantCfgs []grants.GrantConfig
	var match *ruleMatch
	var trace *backend.Trace
	defer func() {
		remote, host := "", ""
		if addr != nil {
			remote = addr.String()
			host, _, _ = net.SplitHostPort(remote)
		}
		var facts *queryFacts
		explain := func() queryFacts {
			if facts == nil {
				f := s.describeQuery(host, qname, grantCfgs)
				f.cache = cacheState
				f.upstreams = trace.Upstreams()
				facts = &f
			}
			return *facts
		}
		s.recordQuery(via, remote, qname, qtype, rcode, time.Since(start), qerr, explain)
		if match != nil {
			s.Metrics.RuleQuery(match.rule, match.kind, rcode)
		}
		s.emitQuery(start, via, qname, qtype, rcode, host, explain)
	}()

	// Create request-scoped context with timeout
	queryCtx, cancel := context.WithTimeout(ctx, s.queryTimeout())
	defer cancel()
	queryCtx, trace = backend.WithTrace(queryCtx)

	var msg dnsmessage.Message
	responded := false
	// UDP, TCP, and service listeners all dispatch each query here.
	// Recover so one bad query cannot crash the process, and answer
	// SERVFAIL when the query was parsed but not yet sent.
	defer func() {
		rec := recover()
		if rec == nil {
			return
		}
		s.Logf("panic handling %s query from %v: %v\n%s", via, addr, rec, debug.Stack())
		if rcode == "" {
			rcode = "SERVFAIL"
		}
		qerr = fmt.Errorf("panic: %v", rec)
		if responded || pc == nil || addr == nil || len(msg.Questions) == 0 {
			return
		}
		s.sendError(pc, addr, &msg, dnsmessage.RCodeServerFailure)
	}()

	if err := msg.Unpack(packet); err != nil {
		rcode = "PARSE"
		qerr = err
		s.Logf("[v] failed to parse DNS message from %s: %v", addr, err)
		return
	}

	// Only handle queries
	if msg.Response {
		return
	}
	if len(msg.Questions) != 1 {
		rcode = "FORMERR"
		s.sendError(pc, addr, &msg, dnsmessage.RCodeFormatError)
		return
	}
	qname = msg.Questions[0].Name.String()
	qtype = msg.Questions[0].Type.String()
	if err := validateQueryName(msg.Questions[0].Name); err != nil {
		rcode = "FORMERR"
		qerr = err
		s.Logf("[v] rejected name from %s: %v", addr, err)
		s.sendError(pc, addr, &msg, dnsmessage.RCodeFormatError)
		return
	}
	s.Metrics.Caller(sourceAddr(addr))
	if !s.limiter.allow(addr.String()) {
		rcode = "REFUSED"
		s.Metrics.Refused()
		s.Logf("refusing %s: rate limit", addr)
		s.sendError(pc, addr, &msg, dnsmessage.RCodeRefused)
		return
	}

	if len(msg.Questions) > 0 {
		q := msg.Questions[0]
		s.Logf("[v] %s: %s %s", addr, q.Name, q.Type)
	}

	grantCfgs, err = s.getGrantsForSource(queryCtx, addr.String())
	if err != nil {
		rcode = "SERVFAIL"
		qerr = err
		s.Logf("failed to get grants for %s: %v", addr, err)
		s.sendError(pc, addr, &msg, dnsmessage.RCodeServerFailure)
		return
	}
	m := s.matchRule(qname, grantCfgs)
	match = &m
	queryCtx = withRuleMatch(queryCtx, m)
	response, res, err := s.resolveCached(queryCtx, &msg, grantCfgs, sourceAddr(addr))
	cacheState = cacheLabel(s.answers != nil, res)
	if err != nil {
		rcode = "SERVFAIL"
		qerr = err
		if queryCtx.Err() != nil {
			s.Logf("query timeout from %s: %v", addr, queryCtx.Err())
		} else {
			s.Logf("failed to process query from %s: %v", addr, err)
		}
		s.sendError(pc, addr, &msg, dnsmessage.RCodeServerFailure)
		return
	}

	if via == "udp" {
		fitted, ferr := fitUDP(&msg, response, s.MaxUDP)
		if ferr != nil {
			s.Logf("failed to fit udp response: %v", ferr)
			s.sendError(pc, addr, &msg, dnsmessage.RCodeServerFailure)
			return
		}
		response = fitted
	}

	rcode = rcodeOf(response)
	// Send response
	if _, err := pc.WriteTo(response, addr); err != nil {
		qerr = err
		s.Logf("failed to send response to %s: %v", addr, err)
	} else {
		responded = true
	}
}

// recordQuery counts the query and writes its log line. The line is debug,
// or info when LogQueries is set, and warn on failure. explain adds the
// caller, rule, cache, and upstream fields when LogQueries is set or debug is
// enabled. It may be nil.
func (s *Server) recordQuery(proto, remote, name, qtype, rcode string, d time.Duration, err error, explain func() queryFacts) {
	if rcode == "" {
		rcode = "NONE"
	}
	s.Metrics.Query(proto, qtype, rcode, d)
	logger := s.Logger
	if logger == nil {
		return
	}
	ctx := context.Background()
	level := slog.LevelDebug
	if s.LogQueries {
		level = slog.LevelInfo
	}
	if err != nil || rcode == "SERVFAIL" || rcode == "REFUSED" {
		level = slog.LevelWarn
	}
	if !logger.Enabled(ctx, level) {
		return
	}
	attrs := []any{
		slog.String("proto", proto),
		slog.String("remote", remote),
		slog.String("name", name),
		slog.String("type", qtype),
		slog.String("rcode", rcode),
		slog.Duration("duration", d),
	}
	if err != nil {
		attrs = append(attrs, slog.String("err", err.Error()))
	}
	if explain != nil && name != "" && (s.LogQueries || logger.Enabled(ctx, slog.LevelDebug)) {
		attrs = append(attrs, explain().attrs()...)
	}
	logger.Log(ctx, level, "query", attrs...)
}

func rcodeOf(raw []byte) string {
	if len(raw) < 4 {
		return "UNKNOWN"
	}
	switch raw[3] & 0x0f {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE%d", raw[3]&0x0f)
	}
}

func (s *Server) getGrantsForSource(ctx context.Context, addr string) ([]grants.GrantConfig, error) {
	// Extract IP from address
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("parse address: %w", err)
	}

	fileRules, hasRules := s.fileRules()

	// Get whois info atomically to prevent duplicate lookups.
	// A rules file does not need whois to authorize the query, but the caller is still logged.
	lc := s.currentClient()
	if lc == nil {
		return nil, fmt.Errorf("no local client")
	}
	whois, err := s.WhoisCache.GetOrSet(host, func() (*apitype.WhoIsResponse, error) {
		// Perform whois lookup with timeout
		whoisCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return lc.WhoIs(whoisCtx, host)
	})
	if err != nil {
		if hasRules {
			s.Logf("[v] whois failed for %s (%v), using rules file", host, err)
			s.notePeer(host, nil, nil, "rules", s.RulesOnly)
			return grants.ApplyRules(fileRules, nil, s.RulesOnly), nil
		}
		// For non-Tailscale clients, fall back to server's own grants
		s.Logf("[v] whois failed for %s (%v), using server grants", host, err)
		fallback := s.serverGrantSnapshot(ctx)
		s.notePeer(host, nil, fallback, "default", false)
		return fallback, nil
	}

	identity := s.getIdentity(whois)
	s.Logf("[v] client whois for %s: identity=%s", host, identity)
	if whois.Node != nil {
		s.Logf("[v] client node: name=%s tags=%v addresses=%v", whois.Node.Name, whois.Node.Tags, whois.Node.Addresses)
	}
	if whois.UserProfile != nil {
		s.Logf("[v] client user: login=%s displayName=%s", whois.UserProfile.LoginName, whois.UserProfile.DisplayName)
	}
	s.Logf("[v] client capabilities: %+v", whois.CapMap)

	if hasRules && s.RulesOnly {
		s.Logf("[v] rules-only: using rules file for %s", identity)
		s.notePeer(host, whois, nil, "rules", true)
		return grants.ApplyRules(fileRules, nil, true), nil
	}

	// Cache ACL grants under the capability that produced them.
	// The rules file is merged after the lookup so a reload applies on the next query.
	cacheKey := s.grantCacheKey(identity)
	cachedGrants, cached := s.GrantCache.Get(cacheKey)
	var parsed []grants.GrantConfig
	if cached {
		s.Logf("[v] using cached grants for %s: %d configs", identity, len(cachedGrants))
		parsed = cachedGrants
	} else {
		var parseErr error
		parsed, parseErr = s.GrantParser.ParseGrants(whois.CapMap)
		if parseErr != nil {
			return nil, fmt.Errorf("parse grants: %w", parseErr)
		}
		s.Logf("[v] parsed %d grant configs for client %s from %s", len(parsed), identity, cacheKey.CapName)
		s.GrantCache.Set(cacheKey, parsed)
	}

	if !hasRules {
		s.notePeer(host, whois, parsed, "grant", false)
		return parsed, nil
	}
	s.Logf("[v] merging rules file with %d grant configs for %s", len(parsed), identity)
	s.notePeer(host, whois, parsed, "grant", false)
	return grants.ApplyRules(fileRules, parsed, false), nil
}

func (s *Server) fileRules() (grants.GrantConfig, bool) {
	if s.Rules == nil {
		return nil, false
	}
	return s.Rules.Current()
}

// grantCacheKey scopes cached grants to the capability the parser reads.
func (s *Server) grantCacheKey(identity string) cache.GrantCacheKey {
	capName := grants.DefaultCapName
	if s.GrantParser != nil {
		capName = s.GrantParser.CapName()
	}
	return cache.GrantCacheKey{Identity: identity, CapName: capName}
}

func (s *Server) getIdentity(whois *apitype.WhoIsResponse) string {
	// Use node name as primary identity
	if whois.Node != nil && whois.Node.Name != "" {
		return strings.TrimSuffix(whois.Node.Name, ".")
	}
	// Fall back to user login
	if whois.UserProfile != nil && whois.UserProfile.LoginName != "" {
		return whois.UserProfile.LoginName
	}
	return "unknown"
}

func (s *Server) loadServerGrants(ctx context.Context, status *ipnstate.Status) error {
	// Get the server's own IP for whois lookup
	if status.Self == nil || len(status.Self.TailscaleIPs) == 0 {
		return fmt.Errorf("no self IP found")
	}

	selfIP := status.Self.TailscaleIPs[0].String()

	lc := s.currentClient()
	if lc == nil {
		return fmt.Errorf("whois self: no local client")
	}
	// Do a whois on ourselves to get our capabilities
	whois, err := lc.WhoIs(ctx, selfIP)
	if err != nil {
		return fmt.Errorf("whois self: %w", err)
	}

	s.Logf("[v] server self-whois for IP %s", selfIP)
	s.Logf("[v] server capabilities: %+v", whois.CapMap)

	// Parse grants from our own capabilities
	grants, err := s.GrantParser.ParseGrants(whois.CapMap)
	if err != nil {
		return fmt.Errorf("parse grants: %w", err)
	}

	s.grantsMu.Lock()
	s.serverGrants = grants
	s.grantsLoaded = time.Now()
	s.selfIP = selfIP
	s.grantsMu.Unlock()
	s.Logf("loaded %d grant configs from server capabilities", len(grants))
	for _, gc := range grants {
		for domain := range gc {
			s.Logf("  - grant for domain: %s", domain)
		}
	}

	return nil
}

func (s *Server) serverGrantSnapshot(ctx context.Context) []grants.GrantConfig {
	s.maybeRefreshServerGrants(ctx)
	s.grantsMu.RLock()
	defer s.grantsMu.RUnlock()
	return s.serverGrants
}

func (s *Server) maybeRefreshServerGrants(ctx context.Context) {
	if s == nil || s.GrantParser == nil {
		return
	}
	lc := s.currentClient()
	if lc == nil {
		return
	}
	ttl := 5 * time.Minute
	if s.WhoisCache != nil && s.WhoisCache.TTL() > 0 {
		ttl = s.WhoisCache.TTL()
	}
	s.grantsMu.Lock()
	if s.selfIP == "" || time.Since(s.grantsLoaded) < ttl {
		s.grantsMu.Unlock()
		return
	}
	ip := s.selfIP
	s.grantsLoaded = time.Now()
	s.grantsMu.Unlock()

	whois, err := lc.WhoIs(ctx, ip)
	if err != nil {
		s.Logf("refresh server grants: %v", err)
		return
	}
	parsed, err := s.GrantParser.ParseGrants(whois.CapMap)
	if err != nil {
		s.Logf("refresh server grants: %v", err)
		return
	}
	s.grantsMu.Lock()
	s.serverGrants = parsed
	s.grantsMu.Unlock()
	s.Logf("refreshed %d server grant configs", len(parsed))
}

func sourceAddr(addr net.Addr) netip.Addr {
	if addr == nil {
		return netip.Addr{}
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return netip.Addr{}
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return ip
}

// resolveCached returns a final answer, using the response cache when it is enabled.
// The cached bytes are the message after rewrite and 4via6 synthesis, before UDP truncation.
// A refresh may run after the query returns, so the load uses its own copy of the query.
func (s *Server) resolveCached(ctx context.Context, query *dnsmessage.Message, grantConfigs []grants.GrantConfig, src netip.Addr) ([]byte, cacheResult, error) {
	if s == nil || s.answers == nil {
		raw, err := s.processQuery(ctx, query, grantConfigs, src)
		return raw, cacheMiss, err
	}
	key := newAnswerKey(query, grantConfigs, src)
	own := cloneQuery(query)
	raw, res, err := s.answers.resolve(ctx, query, key, func(ctx context.Context) ([]byte, error) {
		return s.processQuery(ctx, own, grantConfigs, src)
	})
	if res != cacheMiss && s.Logf != nil && len(query.Questions) > 0 {
		s.Logf("[v] answer cache %s %s %s", cacheLabel(true, res), query.Questions[0].Name, query.Questions[0].Type)
	}
	return raw, res, err
}

func cacheLabel(enabled bool, res cacheResult) string {
	if !enabled {
		return "off"
	}
	switch res {
	case cacheHit:
		return "hit"
	case cacheStale:
		return "stale"
	case cacheMiss:
		return "miss"
	default:
		panic(fmt.Sprintf("unknown cache result %d", res))
	}
}

func cloneQuery(q *dnsmessage.Message) *dnsmessage.Message {
	cp := *q
	cp.Questions = append([]dnsmessage.Question(nil), q.Questions...)
	cp.Answers = append([]dnsmessage.Resource(nil), q.Answers...)
	cp.Authorities = append([]dnsmessage.Resource(nil), q.Authorities...)
	cp.Additionals = append([]dnsmessage.Resource(nil), q.Additionals...)
	return &cp
}

func (s *Server) processQuery(ctx context.Context, query *dnsmessage.Message, grantConfigs []grants.GrantConfig, src netip.Addr) ([]byte, error) {
	if len(query.Questions) == 0 {
		return nil, fmt.Errorf("no questions in query")
	}

	question := query.Questions[0]
	originalName := question.Name
	queryName := grants.NormalizeDomain(question.Name.String())

	domain, grant, found := s.GrantParser.FindBestMatch(queryName, grantConfigs)
	if !found {
		if s.RefuseUnmatched {
			s.Logf("[v] refusing %s: no rule matches", queryName)
			return refusedResponse(query)
		}
		return s.forwardQuery(ctx, query, nil, nil, dnsmessage.Name{}, nil)
	}
	if grant.Static != nil {
		return s.handleStatic(query, domain, &grant, src)
	}
	if grant.IPNames != nil {
		return s.handleIPNames(query, domain, &grant, src)
	}
	if grant.HasUpstreamPolicy() {
		ctx = backend.WithPolicy(ctx, grant.UpstreamPolicy())
	}
	if grant.Zone != nil {
		return s.handleZone(ctx, query, domain, &grant, grantConfigs)
	}

	// Omitted and negative translateid values forward the query.
	// An explicit id above the encodable range is rejected.
	// 0 through MaxTranslateID are answered here instead of forwarding.
	if id, ok := grant.ExplicitTranslateID(); ok && id > grants.MaxTranslateID {
		s.Logf("rejecting grant for %s: translateid %d is outside 0-%d", domain, id, grants.MaxTranslateID)
		return nil, fmt.Errorf("translateid %d is outside 0-%d", id, grants.MaxTranslateID)
	}
	if grant.Authoritative() {
		// If no DNS servers specified, the grant will use default backends from BackendManager
		if len(grant.DNS) == 0 {
			s.Logf("[v] authoritative domain: %s (translateID=%d, using default DNS)", domain, *grant.TranslateID)
		} else {
			s.Logf("[v] authoritative domain: %s (translateID=%d)", domain, *grant.TranslateID)
		}
		return s.handleAuthoritative4via6(ctx, query, &grant, domain, grantConfigs)
	}

	var rewrittenQuery *dnsmessage.Message
	if grant.Rewrite != "" {
		var rewriteErr error
		rewrittenQuery, rewriteErr = s.rewriteQuery(query, domain, grant.Rewrite)
		if rewriteErr != nil {
			// An unencodable rewrite is a server failure, not a policy refusal.
			return nil, rewriteErr
		}
	} else {
		rewrittenQuery = query
	}

	// Forward to configured backends
	backends, err := s.BackendMgr.CreateBackends(grant.DNS)
	if err != nil {
		return nil, err
	}
	s.Logf("[v] forwarding %s to backends: %v (rewrite=%q)", queryName, grant.DNS, grant.Rewrite)
	response, err := s.forwardQuery(ctx, rewrittenQuery, backends, &grant, originalName, grantConfigs)
	if err != nil {
		return nil, err
	}

	return response, nil
}

// handleAuthoritative4via6 handles 4via6 domains authoritatively without forwarding to backends
// errSkipTranslate means the address must be returned unchanged.
var errSkipTranslate = errors.New("skip translation")

func (s *Server) handleAuthoritative4via6(ctx context.Context, query *dnsmessage.Message, grant *grants.DNSGrant, domain string, configs []grants.GrantConfig) ([]byte, error) {
	if len(query.Questions) == 0 {
		return nil, fmt.Errorf("no questions in query")
	}

	question := query.Questions[0]
	response := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 query.ID,
			Response:           true,
			OpCode:             query.OpCode,
			Authoritative:      true,
			Truncated:          false,
			RecursionDesired:   query.RecursionDesired,
			RecursionAvailable: false,
			RCode:              dnsmessage.RCodeSuccess,
		},
		Questions: query.Questions,
	}

	// Handle queries based on translateID:
	// - translateID == 0: No translation, return backend A/AAAA records directly
	// - translateID > 0: Translation enabled, return synthetic AAAA records, NODATA for A queries
	siteID, ok := grant.ExplicitTranslateID()
	if !ok || siteID < 0 || siteID > grants.MaxTranslateID {
		s.Logf("rejecting authoritative grant: translateid outside 0-%d", grants.MaxTranslateID)
		response.RCode = dnsmessage.RCodeServerFailure
		return response.Pack()
	}
	if siteID == 0 {
		// No translation mode: serve A and AAAA records directly from backend
		switch question.Type {
		case dnsmessage.TypeA:
			// Resolve backend and return IPv4 directly
			ipv4, err := s.resolveBackendIPv4(ctx, question.Name.String(), domain, grant)
			if err != nil {
				s.Logf("failed to resolve IPv4 for %s: %v", question.Name.String(), err)
				response.RCode = dnsmessage.RCodeServerFailure
			} else {
				// Add A record to response
				response.Answers = []dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{
							Name:  question.Name,
							Type:  dnsmessage.TypeA,
							Class: question.Class,
							TTL:   300, // Default TTL
						},
						Body: &dnsmessage.AResource{
							A: ipv4.As4(),
						},
					},
				}
				s.Logf("[v] authoritative A response for %s: %s", question.Name.String(), ipv4.String())
			}
		case dnsmessage.TypeAAAA:
			// Resolve backend and return IPv6 directly (no 4via6 translation)
			ipv6, err := s.resolveBackendIPv6(ctx, question.Name.String(), domain, grant)
			if err != nil {
				s.Logf("failed to resolve IPv6 for %s: %v", question.Name.String(), err)
				response.RCode = dnsmessage.RCodeServerFailure
			} else {
				// Add AAAA record to response
				response.Answers = []dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{
							Name:  question.Name,
							Type:  dnsmessage.TypeAAAA,
							Class: question.Class,
							TTL:   300, // Default TTL
						},
						Body: &dnsmessage.AAAAResource{
							AAAA: ipv6.As16(),
						},
					},
				}
				s.Logf("[v] authoritative AAAA response for %s: %s", question.Name.String(), ipv6.String())
			}
		default:
			// For other query types, return NODATA (empty answer section)
		}
	} else {
		// Translation mode. Addresses outside the grant's ranges are served unchanged.
		switch question.Type {
		case dnsmessage.TypeA:
			ipv4, err := s.resolveBackendIPv4(ctx, question.Name.String(), domain, grant)
			if err != nil {
				s.Logf("failed to resolve IPv4 for %s: %v", question.Name.String(), err)
				response.RCode = dnsmessage.RCodeServerFailure
				break
			}
			if _, ok := s.translationTarget(ipv4, grant, configs); !ok {
				response.Answers = []dnsmessage.Resource{aRecord(question, ipv4)}
				s.Logf("[v] passthrough A for %s: %s", question.Name.String(), ipv4)
			}
		case dnsmessage.TypeAAAA:
			via6Addr, err := s.createSynthetic4via6Address(ctx, question.Name.String(), domain, grant, configs)
			if errors.Is(err, errSkipTranslate) {
				s.Logf("[v] passthrough AAAA for %s: address excluded from translation", question.Name.String())
			} else if err != nil {
				s.Logf("failed to create synthetic address for %s: %v", question.Name.String(), err)
				response.RCode = dnsmessage.RCodeServerFailure
			} else {
				response.Answers = []dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{
							Name:  question.Name,
							Type:  dnsmessage.TypeAAAA,
							Class: question.Class,
							TTL:   300,
						},
						Body: &dnsmessage.AAAAResource{
							AAAA: via6Addr.As16(),
						},
					},
				}
				s.Logf("[v] translated AAAA for %s: %s", question.Name.String(), via6Addr.String())
			}
		default:
			// Other query types return NODATA.
		}
	}

	return response.Pack()
}

// resolveBackendIPv4 resolves a query domain to its backend IPv4 address
func (s *Server) resolveBackendIPv4(ctx context.Context, queryDomain, grantDomain string, grant *grants.DNSGrant) (netip.Addr, error) {
	// Determine what to resolve - use rewrite if available, otherwise resolve directly via backends
	var targetDomain string
	if grant.Rewrite != "" {
		targetDomain = s.GrantParser.RewriteDomain(queryDomain, grantDomain, grant.Rewrite)
		s.Logf("[v] domain rewrite: %s -> %s", queryDomain, targetDomain)
	} else {
		targetDomain = queryDomain
		s.Logf("[v] no rewrite, using original domain: %s", targetDomain)
	}

	// Ensure target domain has trailing dot for DNS resolution
	if !strings.HasSuffix(targetDomain, ".") {
		targetDomain += "."
	}
	s.Logf("[v] resolving backend domain: %s via DNS servers: %v", targetDomain, grant.DNS)

	// Resolve the target domain to get IPv4 address
	ipv4, err := s.resolveToIPv4(ctx, targetDomain, grant.DNS)
	if err != nil {
		s.Logf("failed to resolve %s via %v: %v", targetDomain, grant.DNS, err)
		return netip.Addr{}, fmt.Errorf("failed to resolve %s: %w", targetDomain, err)
	}
	s.Logf("[v] resolved %s to IPv4: %s", targetDomain, ipv4)

	return ipv4, nil
}

// createSynthetic4via6Address creates a synthetic 4via6 IPv6 address by resolving the backend service
func (s *Server) createSynthetic4via6Address(ctx context.Context, queryDomain, grantDomain string, grant *grants.DNSGrant, configs []grants.GrantConfig) (netip.Addr, error) {
	ipv4, err := s.resolveBackendIPv4(ctx, queryDomain, grantDomain, grant)
	if err != nil {
		return netip.Addr{}, err
	}
	siteID, ok := s.translationTarget(ipv4, grant, configs)
	if !ok {
		return netip.Addr{}, errSkipTranslate
	}
	return s.mapVia6(ipv4, siteID)
}

func (s *Server) mapVia6(ipv4 netip.Addr, siteID uint32) (netip.Addr, error) {
	via, err := via6For(siteID, ipv4)
	if err != nil {
		s.Logf("failed to map address for %s (site %d): %v", ipv4, siteID, err)
		return netip.Addr{}, err
	}
	s.Logf("[v] mapped %s site %d -> %s", ipv4, siteID, via)
	s.Metrics.Translation()
	return via, nil
}

// translationTarget reports the site id to use when ip should be translated.
// A matching CIDR grant overrides the domain grant. Omitted or non-positive
// ids on a CIDR grant leave the address unchanged.
func (s *Server) translationTarget(ip netip.Addr, domainGrant *grants.DNSGrant, configs []grants.GrantConfig) (uint32, bool) {
	if domainGrant == nil || !ip.Is4() {
		return 0, false
	}
	if s.GrantParser == nil {
		s.GrantParser = grants.NewParser()
	}
	if _, ipGrant, found := s.GrantParser.MatchPrefix(ip, configs); found {
		return siteIfPermitted(ip, ipGrant, true)
	}
	return siteIfPermitted(ip, *domainGrant, false)
}

func siteIfPermitted(ip netip.Addr, grant grants.DNSGrant, prefixRule bool) (uint32, bool) {
	policy, err := grant.IPPolicy()
	if err != nil {
		return 0, false
	}
	if prefixRule {
		// The CIDR key itself selects this address, so built-in blocks do not apply.
		policy.ApplyDefaults = false
	}
	if !policy.Permits(ip) {
		return 0, false
	}
	id, ok := grant.ExplicitTranslateID()
	if !ok || id <= 0 || id > grants.MaxTranslateID {
		return 0, false
	}
	return uint32(id), true
}

func aRecord(question dnsmessage.Question, ipv4 netip.Addr) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name:  question.Name,
			Type:  dnsmessage.TypeA,
			Class: question.Class,
			TTL:   300,
		},
		Body: &dnsmessage.AResource{A: ipv4.As4()},
	}
}

// resolveBackendIPv6 resolves a query domain to its backend IPv6 address
func (s *Server) resolveBackendIPv6(ctx context.Context, queryDomain, grantDomain string, grant *grants.DNSGrant) (netip.Addr, error) {
	// Determine what to resolve - use rewrite if available, otherwise resolve directly via backends
	var targetDomain string
	if grant.Rewrite != "" {
		targetDomain = s.GrantParser.RewriteDomain(queryDomain, grantDomain, grant.Rewrite)
		s.Logf("[v] domain rewrite: %s -> %s", queryDomain, targetDomain)
	} else {
		targetDomain = queryDomain
		s.Logf("[v] no rewrite, using original domain: %s", targetDomain)
	}

	// Ensure target domain has trailing dot for DNS resolution
	if !strings.HasSuffix(targetDomain, ".") {
		targetDomain += "."
	}
	s.Logf("[v] resolving backend domain: %s via DNS servers: %v", targetDomain, grant.DNS)

	// Resolve the target domain to get IPv6 address
	ipv6, err := s.resolveToIPv6(ctx, targetDomain, grant.DNS)
	if err != nil {
		s.Logf("failed to resolve %s via %v: %v", targetDomain, grant.DNS, err)
		return netip.Addr{}, fmt.Errorf("failed to resolve %s: %w", targetDomain, err)
	}
	s.Logf("[v] resolved %s to IPv6: %s", targetDomain, ipv6)

	return ipv6, nil
}

// resolveToIPv4 resolves a domain to an IPv4 address using the specified DNS servers
func (s *Server) resolveToIPv4(ctx context.Context, domain string, dnsServers []string) (netip.Addr, error) {
	s.Logf("[v] resolveToIPv4: creating A query for %s", domain)

	qname, err := newDNSName(domain)
	if err != nil {
		return netip.Addr{}, err
	}

	// Create a basic A query
	query := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               1, // Simple ID
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{
			{
				Name:  qname,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
			},
		},
	}

	queryBytes, err := query.Pack()
	if err != nil {
		s.Logf("failed to pack A query for %s: %v", domain, err)
		return netip.Addr{}, fmt.Errorf("failed to pack query: %w", err)
	}

	// If no DNS servers specified, use nil to get default backends from BackendManager
	if len(dnsServers) == 0 {
		s.Logf("[v] packed A query for %s, using default DNS servers", domain)
	} else {
		s.Logf("[v] packed A query for %s, querying backends: %v", domain, dnsServers)
	}

	// Try each DNS server until we get a response
	backends, err := s.BackendMgr.CreateBackends(dnsServers)
	if err != nil {
		return netip.Addr{}, err
	}
	responseBytes, err := s.askUpstream(ctx, backends, queryBytes)
	if err != nil {
		s.Logf("backend query failed for %s: %v", domain, err)
		return netip.Addr{}, fmt.Errorf("DNS resolution failed: %w", err)
	}
	s.Logf("[v] got response for %s (%d bytes)", domain, len(responseBytes))

	// Parse response
	var response dnsmessage.Message
	if err := response.Unpack(responseBytes); err != nil {
		s.Logf("failed to unpack response for %s: %v", domain, err)
		return netip.Addr{}, fmt.Errorf("failed to unpack response: %w", err)
	}
	s.Logf("[v] unpacked response for %s: %d answers, RCode=%v", domain, len(response.Answers), response.RCode)

	// Extract IPv4 address from A records
	for i, answer := range response.Answers {
		s.Logf("[v] answer[%d]: Type=%v", i, answer.Header.Type)
		if a, ok := answer.Body.(*dnsmessage.AResource); ok {
			ipv4 := netip.AddrFrom4(a.A)
			s.Logf("[v] found A record: %s", ipv4)
			if ipv4.IsValid() {
				return ipv4, nil
			}
		}
	}

	s.Logf("no valid IPv4 address found in response for %s", domain)
	return netip.Addr{}, fmt.Errorf("no IPv4 address found in response for %s", domain)
}

// resolveToIPv6 resolves a domain to an IPv6 address using the specified DNS servers
func (s *Server) resolveToIPv6(ctx context.Context, domain string, dnsServers []string) (netip.Addr, error) {
	s.Logf("[v] resolveToIPv6: creating AAAA query for %s", domain)

	qname, err := newDNSName(domain)
	if err != nil {
		return netip.Addr{}, err
	}

	// Create a basic AAAA query
	query := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               1, // Simple ID
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{
			{
				Name:  qname,
				Type:  dnsmessage.TypeAAAA,
				Class: dnsmessage.ClassINET,
			},
		},
	}

	queryBytes, err := query.Pack()
	if err != nil {
		s.Logf("failed to pack AAAA query for %s: %v", domain, err)
		return netip.Addr{}, fmt.Errorf("failed to pack query: %w", err)
	}

	// If no DNS servers specified, use nil to get default backends from BackendManager
	if len(dnsServers) == 0 {
		s.Logf("[v] packed AAAA query for %s, using default DNS servers", domain)
	} else {
		s.Logf("[v] packed AAAA query for %s, querying backends: %v", domain, dnsServers)
	}

	// Try each DNS server until we get a response
	backends, err := s.BackendMgr.CreateBackends(dnsServers)
	if err != nil {
		return netip.Addr{}, err
	}
	responseBytes, err := s.askUpstream(ctx, backends, queryBytes)
	if err != nil {
		s.Logf("backend query failed for %s: %v", domain, err)
		return netip.Addr{}, fmt.Errorf("DNS resolution failed: %w", err)
	}
	s.Logf("[v] got response for %s (%d bytes)", domain, len(responseBytes))

	// Parse response
	var response dnsmessage.Message
	if err := response.Unpack(responseBytes); err != nil {
		s.Logf("failed to unpack response for %s: %v", domain, err)
		return netip.Addr{}, fmt.Errorf("failed to unpack response: %w", err)
	}
	s.Logf("[v] unpacked response for %s: %d answers, RCode=%v", domain, len(response.Answers), response.RCode)

	// Extract IPv6 address from AAAA records
	for i, answer := range response.Answers {
		s.Logf("[v] answer[%d]: Type=%v", i, answer.Header.Type)
		if aaaa, ok := answer.Body.(*dnsmessage.AAAAResource); ok {
			ipv6 := netip.AddrFrom16(aaaa.AAAA)
			s.Logf("[v] found AAAA record: %s", ipv6)
			if ipv6.IsValid() {
				return ipv6, nil
			}
		}
	}

	s.Logf("no valid IPv6 address found in response for %s", domain)
	return netip.Addr{}, fmt.Errorf("no IPv6 address found in response for %s", domain)
}

func (s *Server) rewriteQuery(query *dnsmessage.Message, targetDomain, rewriteDomain string) (*dnsmessage.Message, error) {
	rewritten := *query
	rewritten.Questions = make([]dnsmessage.Question, len(query.Questions))

	for i, q := range query.Questions {
		rewritten.Questions[i] = q
		// Apply rewrite to the question name
		rewrittenName := s.GrantParser.RewriteDomain(q.Name.String(), targetDomain, rewriteDomain)
		// DNS names must end with a dot
		if !strings.HasSuffix(rewrittenName, ".") {
			rewrittenName += "."
		}
		name, err := newDNSName(rewrittenName)
		if err != nil {
			s.Logf("failed to create rewritten name %q: %v", rewrittenName, err)
			return nil, err
		}
		rewritten.Questions[i].Name = name
	}

	return &rewritten, nil
}

func (s *Server) forwardQuery(ctx context.Context, query *dnsmessage.Message, backends []backend.Backend, grant *grants.DNSGrant, originalName dnsmessage.Name, configs []grants.GrantConfig) ([]byte, error) {
	// Pack query for forwarding
	queryBytes, err := query.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack query: %w", err)
	}

	// Forward to backends
	responseBytes, err := s.askUpstream(ctx, backends, queryBytes)
	if err != nil {
		return nil, fmt.Errorf("backend query: %w", err)
	}

	var response dnsmessage.Message
	if err := response.Unpack(responseBytes); err != nil {
		return nil, fmt.Errorf("unpack response: %w", err)
	}

	if grant != nil {
		if id, ok := grant.ExplicitTranslateID(); ok && id > 0 && id <= grants.MaxTranslateID {
			s.translate4via6(&response, query, grant, configs)
		}
	}

	if grant != nil && grant.Rewrite != "" && originalName.String() != "" {
		s.unrewriteResponse(&response, originalName)
	}

	// Pack final response
	return response.Pack()
}

func (s *Server) translate4via6(response *dnsmessage.Message, originalQuery *dnsmessage.Message, grant *grants.DNSGrant, configs []grants.GrantConfig) {
	var queryTypes = make(map[dnsmessage.Type]bool)
	for _, q := range originalQuery.Questions {
		queryTypes[q.Type] = true
	}

	var translatedAnswers []dnsmessage.Resource

	for _, ans := range response.Answers {
		a, isA := ans.Body.(*dnsmessage.AResource)
		if !isA || ans.Header.Type != dnsmessage.TypeA {
			translatedAnswers = append(translatedAnswers, ans)
			continue
		}
		ip4 := netip.AddrFrom4(a.A)
		siteID, ok := s.translationTarget(ip4, grant, configs)
		if !ok {
			translatedAnswers = append(translatedAnswers, ans)
			continue
		}
		via, err := s.mapVia6(ip4, siteID)
		if err != nil {
			translatedAnswers = append(translatedAnswers, ans)
			continue
		}

		if queryTypes[dnsmessage.TypeA] || (!queryTypes[dnsmessage.TypeA] && !queryTypes[dnsmessage.TypeAAAA]) {
			translatedAnswers = append(translatedAnswers, ans)
		}
		if queryTypes[dnsmessage.TypeAAAA] {
			translatedAnswers = append(translatedAnswers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{
					Name:  ans.Header.Name,
					Type:  dnsmessage.TypeAAAA,
					Class: ans.Header.Class,
					TTL:   ans.Header.TTL,
				},
				Body: &dnsmessage.AAAAResource{AAAA: via.As16()},
			})
		}
	}

	response.Answers = translatedAnswers
}

func (s *Server) unrewriteResponse(response *dnsmessage.Message, originalName dnsmessage.Name) {
	if len(response.Questions) > 0 {
		response.Questions[0].Name = originalName
	}

	// Rewrite answer names back to the original query domain
	// This is required for DNS protocol compliance - answers must match the queried domain
	for i := range response.Answers {
		response.Answers[i].Header.Name = originalName
	}
}

func (s *Server) sendError(pc net.PacketConn, addr net.Addr, query *dnsmessage.Message, rcode dnsmessage.RCode) {
	response := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 query.ID,
			Response:           true,
			OpCode:             query.OpCode,
			RecursionDesired:   query.RecursionDesired,
			RecursionAvailable: true,
			RCode:              rcode,
		},
		Questions: query.Questions,
	}

	responseBytes, err := response.Pack()
	if err != nil {
		s.Logf("failed to pack error response: %v", err)
		return
	}

	if _, err := pc.WriteTo(responseBytes, addr); err != nil {
		s.Logf("failed to send error response: %v", err)
	}
}

// newDNSName builds a query name without panicking when the name is too long
// or otherwise not encodable. Callers turn that error into SERVFAIL.
func newDNSName(domain string) (dnsmessage.Name, error) {
	name, err := dnsmessage.NewName(domain)
	if err != nil {
		return dnsmessage.Name{}, fmt.Errorf("invalid DNS name %q: %w", domain, err)
	}
	return name, nil
}

// handleTCPConnection handles a single TCP connection.
// via is "tcp" or "service"; each query is recovered inside handleQuery.
func (s *Server) handleTCPConnection(ctx context.Context, conn net.Conn, via string) {
	defer func() {
		if err := conn.Close(); err != nil {
			s.Logf("failed to close TCP connection: %v", err)
		}
	}()

	lifetime := s.tcpLifetime()
	deadline := time.Now().Add(lifetime)
	if err := conn.SetDeadline(deadline); err != nil {
		s.Logf("failed to set connection deadline for %s: %v", conn.RemoteAddr(), err)
		return
	}

	const maxQueriesPerConn = 128
	for n := 0; n < maxQueriesPerConn; n++ {
		if err := conn.SetReadDeadline(time.Now().Add(s.queryTimeout())); err != nil {
			s.Logf("failed to set read deadline for %s: %v", conn.RemoteAddr(), err)
			return
		}
		// Read DNS message length (2 bytes)
		var length uint16
		if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
			if !errors.Is(err, io.EOF) && !isTimeout(err) {
				s.Logf("failed to read message length from %s: %v", conn.RemoteAddr(), err)
			}
			return
		}

		if length == 0 || int(length) > s.maxMessage() {
			s.Logf("invalid message length %d from %s", length, conn.RemoteAddr())
			return
		}

		// Read DNS message
		packet := make([]byte, length)
		if _, err := io.ReadFull(conn, packet); err != nil {
			s.Logf("failed to read message from %s: %v", conn.RemoteAddr(), err)
			return
		}

		// Process the query
		tcpWriter := &tcpResponseWriter{conn: conn}
		s.handleQuery(ctx, tcpWriter, conn.RemoteAddr(), packet, via)

		if time.Now().After(deadline) {
			return
		}
	}
}

// tcpResponseWriter wraps a TCP connection to implement the minimal net.PacketConn interface needed for DNS responses
type tcpResponseWriter struct {
	conn net.Conn
}

func (w *tcpResponseWriter) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	if len(p) > 65535 {
		return 0, fmt.Errorf("tcp response is %d bytes", len(p))
	}
	// The length check above keeps this conversion inside uint16.
	length := uint16(len(p)) //nolint:gosec // bounded by the check above
	if err := binary.Write(w.conn, binary.BigEndian, length); err != nil {
		return 0, err
	}
	return w.conn.Write(p)
}

// The following methods are required by net.PacketConn but not used for TCP DNS responses
func (w *tcpResponseWriter) ReadFrom(p []byte) (int, net.Addr, error) { return 0, nil, nil }
func (w *tcpResponseWriter) Close() error                             { return nil }
func (w *tcpResponseWriter) LocalAddr() net.Addr                      { return nil }
func (w *tcpResponseWriter) SetDeadline(t time.Time) error            { return nil }
func (w *tcpResponseWriter) SetReadDeadline(t time.Time) error        { return nil }
func (w *tcpResponseWriter) SetWriteDeadline(t time.Time) error       { return nil }
