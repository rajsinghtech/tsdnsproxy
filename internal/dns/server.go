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
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/rajsinghtech/tsdnsproxy/internal/backend"
	"github.com/rajsinghtech/tsdnsproxy/internal/cache"
	"github.com/rajsinghtech/tsdnsproxy/internal/config"
	"github.com/rajsinghtech/tsdnsproxy/internal/constants"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"github.com/rajsinghtech/tsdnsproxy/internal/health"
	"github.com/rajsinghtech/tsdnsproxy/internal/metrics"
	"github.com/rajsinghtech/tsdnsproxy/internal/ui"
	"github.com/rajsinghtech/tsdnsproxy/internal/vip"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/tsnet"
	"tailscale.com/wgengine/filter"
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
	// RefusalLogInterval samples REFUSED log lines per name. Zero logs each at warn.
	RefusalLogInterval time.Duration
	// RefuseDefaultUpstream keeps matched rules off the default upstreams
	// when RefuseUnmatched is also set.
	RefuseDefaultUpstream bool
	// LastGoodPerRule carries over only the failed rules of a bad grant update.
	LastGoodPerRule bool
	// PeerAPIACL is off, log, or enforce for the port 53 check on PeerAPI
	// callers. Empty is off.
	PeerAPIACL string

	// MaxUDP is the largest UDP response written to a client.
	// Zero means 1232 bytes. Clients that send no EDNS OPT still get 512.
	MaxUDP int
	// MaxInflight is the worker pool size. Zero means the built-in default.
	MaxInflight int
	// RatePerSec is the per-client query rate. Zero disables the limit.
	RatePerSec float64
	// RateBurst is the per-client burst size.
	RateBurst int

	// AnswerCacheSize is the answer cache entry limit. Zero leaves the cache
	// off. TTLs are clamped to AnswerMinTTL and AnswerMaxTTL. A hit with less
	// than a tenth of its lifetime left refreshes the answer in the background.
	AnswerCacheSize int
	AnswerMinTTL    time.Duration
	AnswerMaxTTL    time.Duration
	// ServeStale keeps an expired answer this long to return when upstream
	// fails or is slow (RFC 8767). Zero turns it off.
	ServeStale time.Duration

	// TranslateSOA adds a synthetic SOA to an answer that translation left
	// empty, so the answer cache can keep it.
	TranslateSOA bool
	// ValidateReplies uses only the upstream records reached through the
	// CNAME chain from the name that was asked.
	ValidateReplies bool
	// RequireWhois answers SERVFAIL to a tailnet address whose whois lookup
	// fails, unless the rules file alone decides the answer.
	RequireWhois bool
	// DetachWhois runs a shared whois lookup on its own context.
	DetachWhois bool
	// NormalizeQueries sends upstream a query built from the question and
	// the DNSSEC bits in the cache key, and answers NOTIMP to other opcodes.
	NormalizeQueries bool
	// DetachCacheLoad runs a shared answer cache load on its own context.
	DetachCacheLoad bool

	// isTailnet overrides the tailnet address check when set.
	isTailnet func(netip.Addr) bool

	// OnQuery receives a redacted record of each answered question. It may be nil.
	OnQuery func(ui.Query)
	// LogQueries writes each query line at info with the caller identity,
	// matched rule, action, cache state, and upstream that answered.
	LogQueries bool
	// Version is shown on the status site.
	Version string
	// Started is when the process began serving.
	Started time.Time
	// HistoryLimit is the configured query log size. Zero means the log is off.
	HistoryLimit int
	// Unmatched counts names that matched no rule for /api/unmatched. It may be nil.
	Unmatched *ui.UnmatchedTracker

	lastGood lastGoodGrants
	ruleSets ruleSets

	peerACLLog  logSampler
	peerTargets *peerACLTargets
	refusalLog  logSampler
	// peerFilter replaces the node packet filter in tests.
	peerFilter func() *filter.Filter

	limiter *sourceLimiter
	answers *answerCache
	// learn is created by peers on first use.
	learn     *peerBook
	learnOnce sync.Once

	boundMu sync.Mutex
	bound   []boundListener

	// services are the Tailscale Services from the listen addresses.
	services []serviceConfig

	// ServiceVIPs answers service rules from the netmap. It may be nil.
	ServiceVIPs vip.Source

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

	listenAddrs, services := s.parseListenAddresses(listenAddrsStr, status)
	s.boundMu.Lock()
	s.services = services
	s.boundMu.Unlock()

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

		if svc, ok, err := config.ParseServiceListener(a); ok {
			if err != nil {
				s.Logf("warning: skipping listen address: %v", err)
				continue
			}
			services = append(services, serviceConfig{name: svc.Name, port: svc.Port})
			continue
		}

		switch a {
		case "tailscale":
			// Every tailnet address of the node, IPv4 and IPv6.
			if status.Self != nil && len(status.Self.TailscaleIPs) > 0 {
				for _, ip := range status.Self.TailscaleIPs {
					addrs = append(addrs, net.JoinHostPort(ip.String(), "53"))
				}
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
			// A custom address without a port gets 53. IPv6 may be bare or bracketed.
			if _, _, err := net.SplitHostPort(a); err != nil {
				a = net.JoinHostPort(strings.TrimSuffix(strings.TrimPrefix(a, "["), "]"), "53")
			}
			addrs = append(addrs, a)
		}
	}

	s.Logf("parsed listen addresses: %v (services: %v)", addrs, services)
	return addrs, services
}

// RequireServiceTags returns an error when listenAddrs names a Tailscale
// Service and the node has no ACL tags. Only a tagged node can host
// a Service. The tags can come from -advertise-tags, a tagged auth key, or
// workload identity, so the check reads the tags the node actually has.
func RequireServiceTags(listenAddrs string, status *ipnstate.Status) error {
	var names []string
	for _, a := range strings.Split(listenAddrs, ",") {
		if svc, ok, err := config.ParseServiceListener(a); ok && err == nil {
			names = append(names, svc.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	if status != nil && status.Self != nil && status.Self.Tags != nil && status.Self.Tags.Len() > 0 {
		return nil
	}
	return fmt.Errorf("hosting %s needs a tagged node, and this node has no ACL tags; set -advertise-tags or log in with a tagged auth key", strings.Join(names, ", "))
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
	return s.serveUDP(listenerContext(ctx, s.shouldUseTSNet(listenAddr)), pc)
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

		if n < 12 || n > constants.DNSMaxMessageSize {
			s.Logf("[v] invalid DNS message size %d from %s", n, addr)
			continue
		}

		// Handle DNS query in goroutine with rate limiting
		packet := make([]byte, n)
		copy(packet, buf[:n])

		if !s.acquire(metrics.ProtoUDP) {
			s.Logf("dropping UDP query from %s: worker pool full", addr)
			continue
		}
		s.handlerWg.Add(1)
		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					s.Metrics.Dropped(metrics.ProtoUDP, metrics.DropPanic)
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
	return s.serveTCP(listenerContext(ctx, s.shouldUseTSNet(listenAddr)), listener)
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

		if !s.acquire(metrics.ProtoTCP) {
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
					s.Metrics.Dropped(metrics.ProtoTCP, metrics.DropPanic)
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
		if s.answers == nil && s.AnswerCacheSize > 0 {
			s.answers = newAnswerCache(s.AnswerCacheSize, s.AnswerMinTTL, s.AnswerMaxTTL, s.Metrics)
			s.answers.staleFor = s.ServeStale
			s.answers.staleWait = constants.DefaultServeStaleClientTimeout
			s.answers.detach = s.DetachCacheLoad
		}
	})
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

// acquire takes a worker slot. proto is udp, tcp, or peerapi and labels the
// drop when the pool is full.
func (s *Server) acquire(proto string) bool {
	select {
	case s.workerPool <- struct{}{}:
		s.Metrics.Inflight(1)
		return true
	default:
		s.Metrics.Dropped(proto, metrics.DropWorkerPoolFull)
		return false
	}
}

// dropProto maps a listener path to the proto label on dropped queries.
// Tailscale Service listeners are TCP.
func dropProto(via string) string {
	switch via {
	case "udp":
		return metrics.ProtoUDP
	case "peerapi":
		return metrics.ProtoPeerAPI
	default:
		return metrics.ProtoTCP
	}
}

func (s *Server) release() {
	<-s.workerPool
	s.Metrics.Inflight(-1)
}

// queryBudget is the deadline for one query after rule matching. It covers
// every upstream attempt the matched rule can make, clamped to
// MinQueryTimeout through MaxQueryTimeout.
func (s *Server) queryBudget(qname string, cfgs []grants.GrantConfig) time.Duration {
	budgeter, ok := s.BackendMgr.(interface {
		QueryBudget(backend.Policy, int) time.Duration
	})
	if !ok {
		return constants.QueryTimeout
	}
	unset := backend.Policy{Retries: -1}
	var d, floor time.Duration
	_, grant, found := s.findRule(qname, cfgs)
	switch {
	case !found:
		d = budgeter.QueryBudget(unset, 0)
	case grant.NXDomain, grant.Static != nil, grant.IPNames != nil:
		d = constants.MinQueryTimeout
	case grant.Zone != nil:
		d = 2 * grant.Zone.TimeoutValue()
	default:
		servers := 0
		for _, raw := range grant.DNS {
			if strings.TrimSpace(raw) != "" {
				servers++
			}
		}
		d = budgeter.QueryBudget(grant.UpstreamPolicy(), servers)
		floor = grant.UpstreamPolicy().Timeout
	}
	d = min(max(d, constants.MinQueryTimeout), constants.MaxQueryTimeout)
	if capped, ok := s.BackendMgr.(interface{ BudgetCap() time.Duration }); ok {
		if limit := capped.BudgetCap(); limit > 0 && d > limit {
			return min(d, max(limit, floor))
		}
	}
	return d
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
				f.failed = trace.Failed()
				f.upstreamErr = trace.Err()
				facts = &f
			}
			return *facts
		}
		s.recordQuery(via, remote, qname, qtype, rcode, time.Since(start), qerr, explain)
		if match != nil {
			s.Metrics.RuleQuery(match.rule, match.kind, rcode)
			if match.rule == metrics.RuleDefault && (match.kind == metrics.RuleDefault || match.kind == "refuse") {
				s.recordUnmatched(qname, qtype, rcode, host)
			}
		}
		s.emitQuery(start, via, qname, qtype, rcode, host, explain)
	}()

	// The outer bound covers grant lookup. The matched rule sets a tighter
	// deadline before any upstream is asked.
	queryCtx, cancel := context.WithTimeout(ctx, constants.MaxQueryTimeout)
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
		s.Metrics.Dropped(dropProto(via), metrics.DropPanic)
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
		if s.RefusalLogInterval > 0 {
			s.Logf("[v] refusing %s: rate limit", addr)
		} else {
			s.Logf("refusing %s: rate limit", addr)
		}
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
	queryCtx, cancelRule := context.WithTimeout(withRuleMatch(queryCtx, m), s.queryBudget(qname, grantCfgs))
	defer cancelRule()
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
			rcode = "SERVFAIL"
			qerr = ferr
			s.Metrics.Dropped(metrics.ProtoUDP, metrics.DropUDPFit)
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
		s.Metrics.Dropped(dropProto(via), metrics.DropWriteError)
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
	verbose := s.LogQueries || logger.Enabled(ctx, slog.LevelDebug)
	sampled, held := false, 0
	switch {
	case err != nil || rcode == "SERVFAIL":
		level = slog.LevelWarn
	case rcode == "REFUSED" && s.RefusalLogInterval <= 0:
		level = slog.LevelWarn
	case rcode == "REFUSED" && !verbose:
		ok, n := s.refusalLog.allow(strings.ToLower(name), s.RefusalLogInterval, time.Now())
		if !ok {
			return
		}
		level, sampled, held = slog.LevelInfo, true, n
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
	if sampled {
		attrs = append(attrs, slog.Int("suppressed", held))
	}
	if explain != nil && name != "" {
		switch {
		case verbose:
			f := explain()
			attrs = append(attrs, f.attrs()...)
			if rcode == "SERVFAIL" {
				attrs = append(attrs, f.failureAttrs(err != nil)...)
			}
		case rcode == "SERVFAIL":
			f := explain()
			attrs = append(attrs,
				slog.String("zone", f.zone),
				slog.String("action", f.action),
				slog.String("backend", f.backend),
				slog.String("cache", f.cache),
				slog.String("upstream", strings.Join(f.upstreams, ",")),
			)
			attrs = append(attrs, f.failureAttrs(err != nil)...)
		}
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

// getGrantsForSource returns the caller's rules. The result is shared and
// must not be modified.
func (s *Server) getGrantsForSource(ctx context.Context, addr string) ([]grants.GrantConfig, error) {
	// Extract IP from address
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("parse address: %w", err)
	}

	fileRules, fileSum, hasRules := s.Rules.Snapshot()

	// Get whois info atomically to prevent duplicate lookups.
	// A rules file does not need whois to authorize the query, but the caller is still logged.
	lc := s.currentClient()
	if lc == nil {
		s.Metrics.GrantFallback(metrics.FallbackNoLocalClient)
		return nil, fmt.Errorf("no local client")
	}
	var whois *apitype.WhoIsResponse
	if s.DetachWhois {
		hit := s.WhoisCache.Hit(host)
		whois, err = s.WhoisCache.GetOrSetDetached(ctx, host, 5*time.Second, func(whoisCtx context.Context) (*apitype.WhoIsResponse, error) {
			start := time.Now()
			resp, err := lc.WhoIs(whoisCtx, host)
			s.Metrics.WhoisLookup(whoisResult(true, err), time.Since(start))
			return resp, err
		})
		if hit {
			s.Metrics.WhoisLookup(metrics.WhoisHit, 0)
		}
	} else {
		var loaded bool
		var lookup time.Duration
		whois, err = s.WhoisCache.GetOrSet(host, func() (*apitype.WhoIsResponse, error) {
			loaded = true
			start := time.Now()
			whoisCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			resp, err := lc.WhoIs(whoisCtx, host)
			lookup = time.Since(start)
			return resp, err
		})
		s.Metrics.WhoisLookup(whoisResult(loaded, err), lookup)
	}
	if err != nil {
		if s.RequireWhois && (!hasRules || !s.RulesOnly) && !onHostListener(ctx) && s.tailnetSource(host) {
			return nil, fmt.Errorf("whois %s: %w", host, err)
		}
		if hasRules {
			s.Metrics.GrantFallback(metrics.FallbackWhoisRules)
			s.Logf("[v] whois failed for %s (%v), using rules file", host, err)
			s.notePeer(host, nil, nil, "rules", s.RulesOnly)
			return s.applyRules(fileRules, fileSum, nil, s.RulesOnly), nil
		}
		// For non-Tailscale clients, fall back to server's own grants
		s.Metrics.GrantFallback(metrics.FallbackWhoisServerGrants)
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
		s.Logf("[v] grants off: using rules file for %s", identity)
		s.notePeer(host, whois, nil, "rules", true)
		return s.applyRules(fileRules, fileSum, nil, true), nil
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
		var failures []grants.ParseFailure
		parsed, failures = s.GrantParser.ParseGrantsChecked(whois.CapMap)
		if len(failures) > 0 {
			s.Metrics.RulesParseError("grant")
		}
		var carried int
		s.lastGood.setPerRule(s.LastGoodPerRule)
		parsed, carried = s.lastGood.apply(cacheKey.Identity+"|"+cacheKey.CapName, parsed, failures)
		if carried > 0 {
			s.logger().Warn("grant update failed to parse; keeping last good rules", "identity", identity, "kept", carried, "err", failures[0].String())
		}
		s.Logf("[v] parsed %d grant configs for client %s from %s", len(parsed), identity, cacheKey.CapName)
		if len(failures) == 0 {
			parsed = s.ruleSets.share(whois.CapMap[peercap.Cap(s.GrantParser.CapName())], parsed, s.ruleSetTTL())
		} else {
			s.ruleSets.remember(parsed, s.ruleSetTTL())
		}
		s.GrantCache.Set(cacheKey, parsed)
	}

	if !hasRules {
		s.notePeer(host, whois, parsed, "grant", false)
		return parsed, nil
	}
	s.Logf("[v] merging rules file with %d grant configs for %s", len(parsed), identity)
	s.notePeer(host, whois, parsed, "grant", false)
	return s.applyRules(fileRules, fileSum, parsed, false), nil
}

// whoisResult labels a whois for metrics. A lookup the cache answered,
// including a remembered failure or a shared in-flight call, is a hit.
func whoisResult(loaded bool, err error) string {
	switch {
	case !loaded:
		return metrics.WhoisHit
	case err == nil:
		return metrics.WhoisMissOK
	case errors.Is(err, context.DeadlineExceeded):
		return metrics.WhoisTimeout
	default:
		return metrics.WhoisMissErr
	}
}

// recordUnmatched counts a query that matched no rule, in the metrics and
// in the /api/unmatched tracker.
func (s *Server) recordUnmatched(qname, qtype, rcode, host string) {
	if qname == "" {
		return
	}
	s.Metrics.UnmatchedQuery(qname, qtype, rcode)
	if s.Unmatched == nil {
		return
	}
	identity := ""
	if s.WhoisCache != nil && host != "" {
		if whois, ok := s.WhoisCache.Get(host); ok && whois != nil {
			if id := s.getIdentity(whois); id != "unknown" {
				identity = id
			}
		}
	}
	s.Unmatched.Record(qname, metrics.UnmatchedSuffix(qname), strings.TrimPrefix(qtype, "Type"), rcode, host, identity)
}

// AnswerCacheUsage reports the answer cache entries and entry limit for
// metrics. Both are 0 while the cache is off.
func (s *Server) AnswerCacheUsage() (entries, capacity int) {
	if s == nil {
		return 0, 0
	}
	// The cache is created once by ensureRuntime; going through it orders
	// this read after that write.
	s.ensureRuntime()
	if s.answers == nil {
		return 0, 0
	}
	st := s.answers.stats()
	return st.Entries, st.Limit
}

type hostListenerKey struct{}

// listenerContext marks queries from a listener on the host network, where
// a 100.64.0.0/10 source need not be a tailnet node.
func listenerContext(ctx context.Context, tailnet bool) context.Context {
	if tailnet {
		return ctx
	}
	return context.WithValue(ctx, hostListenerKey{}, true)
}

func onHostListener(ctx context.Context) bool {
	v, _ := ctx.Value(hostListenerKey{}).(bool)
	return v
}

// tailnetSource reports whether host is a tailnet address.
func (s *Server) tailnetSource(host string) bool {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap().WithZone("")
	if s.isTailnet != nil {
		return s.isTailnet(ip)
	}
	return inTailnetRange(ip)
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

	s.ruleSets.remember(grants, s.ruleSetTTL())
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
	s.ruleSets.remember(parsed, s.ruleSetTTL())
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
	if s == nil || !s.NormalizeQueries {
		return s.resolveShared(ctx, query, grantConfigs, src)
	}
	// The opcode is not in the cache key, so other opcodes stop here.
	if query.OpCode != 0 {
		raw, err := notImplementedResponse(query)
		return raw, cacheMiss, err
	}
	raw, res, err := s.resolveShared(ctx, query, grantConfigs, src)
	if err == nil && len(raw) >= dnsHeaderSize {
		raw = echoRecursionDesired(raw, query.RecursionDesired)
		if !hasOPT(query) {
			raw = withoutOPT(raw)
		}
	}
	return raw, res, err
}

func (s *Server) resolveShared(ctx context.Context, query *dnsmessage.Message, grantConfigs []grants.GrantConfig, src netip.Addr) ([]byte, cacheResult, error) {
	if s == nil || s.answers == nil {
		raw, err := s.processQuery(ctx, query, grantConfigs, src)
		return raw, cacheMiss, err
	}
	set := s.ruleSets.lookup(grantConfigs)
	if set == nil {
		set = &ruleSet{hash: policyHash(grantConfigs), bindsSource: policyBindsSource(grantConfigs), hasService: policyHasService(grantConfigs)}
	}
	key := answerKeyFor(query, set.hash, set.bindsSource, src)
	if set.hasService {
		if s.ServiceVIPs != nil {
			key.vips = s.ServiceVIPs.Generation()
		}
		key.maxAge = s.serviceCacheLimit(query, grantConfigs)
	}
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

	domain, grant, found := s.findRule(queryName, grantConfigs)
	if !found {
		if s.RefuseUnmatched {
			s.Logf("[v] refusing %s: no rule matches", queryName)
			return refusedResponse(query)
		}
		return s.forwardQuery(ctx, query, nil, nil, dnsmessage.Name{})
	}
	kind := ruleKind(grant)
	switch kind {
	case kindNXDomain:
		return s.handleNXDomain(query, domain, grant.Reason)
	case kindStatic:
		return s.handleStatic(query, domain, &grant, src)
	case kindIPNames:
		return s.handleIPNames(query, domain, &grant, src)
	case kindService:
		return s.handleService(ctx, query, domain, &grant)
	}
	if grant.HasUpstreamPolicy() {
		ctx = backend.WithPolicy(ctx, grant.UpstreamPolicy())
	}

	// Omitted and negative translateid values forward the query.
	// An explicit id above the encodable range is rejected.
	// 0 through MaxTranslateID are answered here instead of forwarding.
	if id, ok := grant.ExplicitTranslateID(); ok && id > grants.MaxTranslateID {
		s.Logf("rejecting grant for %s: translateid %d is outside 0-%d", domain, id, grants.MaxTranslateID)
		return nil, fmt.Errorf("translateid %d is outside 0-%d", id, grants.MaxTranslateID)
	}
	if kind != kindZone && s.noDefaultUpstream() && !hasServers(grant.DNS) {
		s.Logf("[v] refusing %s: rule %s has no upstreams", queryName, domain)
		return refusedResponse(query)
	}
	switch kind {
	case kindZone:
		return s.handleZone(ctx, query, domain, &grant, grantConfigs)
	case kindVia6, kindAuthoritative:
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
	response, err := s.forwardQuery(ctx, rewrittenQuery, backends, &grant, originalName)
	if err != nil {
		return nil, err
	}
	if grant.StrictFilter {
		var msg dnsmessage.Message
		if err := msg.Unpack(response); err != nil {
			return nil, fmt.Errorf("unpack response: %w", err)
		}
		strictFilter(&msg, &grant, domain)
		return msg.Pack()
	}

	return response, nil
}

// handleAuthoritative4via6 answers a translateid rule from one upstream ask.
// With translateid 0 the upstream A or AAAA records are returned as is. With
// a positive id an AAAA query asks for A and each translated address becomes
// a 4via6 AAAA, and an A query keeps only the addresses that are not
// translated. Records keep the upstream TTL. NXDOMAIN and NODATA pass through
// with the upstream SOA. Only a failed upstream is SERVFAIL.
func (s *Server) handleAuthoritative4via6(ctx context.Context, query *dnsmessage.Message, grant *grants.DNSGrant, domain string, configs []grants.GrantConfig) ([]byte, error) {
	if len(query.Questions) == 0 {
		return nil, fmt.Errorf("no questions in query")
	}

	question := query.Questions[0]
	response := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               query.ID,
			Response:         true,
			OpCode:           query.OpCode,
			Authoritative:    true,
			RecursionDesired: query.RecursionDesired,
			RCode:            dnsmessage.RCodeSuccess,
		},
		Questions: query.Questions,
	}

	siteID, ok := grant.ExplicitTranslateID()
	if !ok || siteID < 0 || siteID > grants.MaxTranslateID {
		s.Logf("rejecting authoritative grant: translateid outside 0-%d", grants.MaxTranslateID)
		response.RCode = dnsmessage.RCodeServerFailure
		return response.Pack()
	}
	extra := false
	if question.Type != dnsmessage.TypeA && question.Type != dnsmessage.TypeAAAA {
		if !grant.ForwardsType(question.Type) {
			return response.Pack()
		}
		extra = true
	}
	askType := question.Type
	if siteID > 0 && !extra {
		askType = dnsmessage.TypeA
	}
	upstream, err := s.authoritativeAsk(ctx, question.Name.String(), domain, grant, askType)
	if err != nil {
		s.Logf("authoritative %s %v: %v", question.Name, question.Type, err)
		backend.NoteError(ctx, err.Error())
		response.RCode = dnsmessage.RCodeServerFailure
		return response.Pack()
	}
	switch upstream.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		response.RCode = dnsmessage.RCodeNameError
		response.Authorities = soaRecords(upstream.Authorities)
		return response.Pack()
	default:
		s.Logf("authoritative %s %v: upstream answered %v", question.Name, question.Type, upstream.RCode)
		backend.NoteError(ctx, "upstream answered "+strings.TrimPrefix(upstream.RCode.String(), "RCode"))
		response.RCode = dnsmessage.RCodeServerFailure
		return response.Pack()
	}

	if extra {
		// Only records of the asked type survive, so no address record in
		// any section reaches the client.
		for _, ans := range upstream.Answers {
			if ans.Header.Type == askType {
				ans.Header.Name = question.Name
				ans.Header.Class = question.Class
				response.Answers = append(response.Answers, ans)
			}
		}
		if len(response.Answers) == 0 {
			response.Authorities = soaRecords(upstream.Authorities)
		}
		return response.Pack()
	}

	found := false
	var upstreamTTL uint32
	filtered := false
	chainTTL, chained := uint32(0), false
	for _, ans := range upstream.Answers {
		if ans.Header.Type == dnsmessage.TypeCNAME && (!chained || ans.Header.TTL < chainTTL) {
			chainTTL, chained = ans.Header.TTL, true
		}
	}
	for _, ans := range upstream.Answers {
		ttl := ans.Header.TTL
		if grant.StrictFilter && !strictKeeps(ans, askType, grant) {
			filtered = true
			continue
		}
		switch body := ans.Body.(type) {
		case *dnsmessage.AResource:
			if askType != dnsmessage.TypeA {
				continue
			}
			if !found || ttl < upstreamTTL {
				upstreamTTL = ttl
			}
			found = true
			ip := netip.AddrFrom4(body.A)
			if siteID == 0 {
				response.Answers = append(response.Answers, aRecord(question, ip, ttl))
				continue
			}
			site, translate := s.translationTarget(ip, grant, configs)
			if grant.StrictFilter && !translate {
				filtered = true
				continue
			}
			if question.Type == dnsmessage.TypeA {
				if !translate {
					response.Answers = append(response.Answers, aRecord(question, ip, ttl))
				}
				continue
			}
			if !translate {
				continue
			}
			via, err := s.mapVia6(ip, site)
			if err != nil {
				continue
			}
			response.Answers = append(response.Answers, aaaaRecord(question, via, ttl))
		case *dnsmessage.AAAAResource:
			if askType != dnsmessage.TypeAAAA {
				continue
			}
			found = true
			response.Answers = append(response.Answers, aaaaRecord(question, netip.AddrFrom16(body.AAAA), ttl))
		}
	}
	if chained && chainTTL < upstreamTTL {
		upstreamTTL = chainTTL
	}
	if !found {
		response.Authorities = soaRecords(upstream.Authorities)
	}
	switch {
	case filtered && len(response.Answers) == 0 && len(response.Authorities) == 0:
		response.Authorities = strictSOA(domain)
	case found && s.TranslateSOA && len(response.Answers) == 0:
		s.Logf("[v] authoritative %s %v: empty answer with synthetic SOA", question.Name, question.Type)
		return staticNODATA(query, staticZone(domain), upstreamTTL)
	}
	s.Logf("[v] authoritative %s %v: %d answers", question.Name, question.Type, len(response.Answers))
	return response.Pack()
}

// authoritativeAsk sends one qtype query for the rule's target name, after
// rewrite, to the rule's upstreams.
func (s *Server) authoritativeAsk(ctx context.Context, queryDomain, grantDomain string, grant *grants.DNSGrant, qtype dnsmessage.Type) (*dnsmessage.Message, error) {
	target := queryDomain
	if grant.Rewrite != "" {
		target = s.GrantParser.RewriteDomain(queryDomain, grantDomain, grant.Rewrite)
	}
	if !strings.HasSuffix(target, ".") {
		target += "."
	}
	qname, err := newDNSName(target)
	if err != nil {
		return nil, err
	}
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 1, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: qname, Type: qtype, Class: dnsmessage.ClassINET}},
	}
	raw, err := query.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack query: %w", err)
	}
	backends, err := s.BackendMgr.CreateBackends(grant.DNS)
	if err != nil {
		return nil, err
	}
	respRaw, err := s.askUpstream(ctx, backends, raw)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", target, err)
	}
	var resp dnsmessage.Message
	if err := resp.Unpack(respRaw); err != nil {
		return nil, fmt.Errorf("unpack response for %s: %w", target, err)
	}
	if s.ValidateReplies {
		if err := keepChain(query.Questions[0], &resp); err != nil {
			return nil, fmt.Errorf("resolve %s: %w", target, err)
		}
	}
	return &resp, nil
}

// maxCNAMEChain bounds the CNAME hops followed in one reply.
const maxCNAMEChain = 16

// keepChain drops the answers in a successful resp that the CNAME chain from
// q does not reach. It keeps each CNAME on the chain, the address records at
// its end, and other record types owned by a name on the chain. A loop or an
// overlong chain is an error.
func keepChain(q dnsmessage.Question, resp *dnsmessage.Message) error {
	if resp.RCode != dnsmessage.RCodeSuccess {
		return nil
	}
	owned := func(rr dnsmessage.Resource, name dnsmessage.Name) bool {
		return rr.Header.Class == q.Class && backend.SameName(rr.Header.Name, name)
	}
	var kept []dnsmessage.Resource
	name := q.Name
	seen := []dnsmessage.Name{name}
	for {
		next, hop := dnsmessage.Name{}, false
		for _, rr := range resp.Answers {
			cname, ok := rr.Body.(*dnsmessage.CNAMEResource)
			if ok && owned(rr, name) {
				kept = append(kept, rr)
				next, hop = cname.CNAME, true
				break
			}
		}
		if !hop {
			break
		}
		for _, prior := range seen {
			if backend.SameName(prior, next) {
				return fmt.Errorf("CNAME loop at %s", next)
			}
		}
		if len(seen) > maxCNAMEChain {
			return fmt.Errorf("CNAME chain is longer than %d", maxCNAMEChain)
		}
		seen = append(seen, next)
		name = next
	}
	for _, rr := range resp.Answers {
		switch rr.Header.Type {
		case dnsmessage.TypeCNAME:
		case dnsmessage.TypeA, dnsmessage.TypeAAAA:
			if rr.Header.Type == q.Type && owned(rr, name) {
				kept = append(kept, rr)
			}
		default:
			for _, hop := range seen {
				if owned(rr, hop) {
					kept = append(kept, rr)
					break
				}
			}
		}
	}
	resp.Answers = kept
	return nil
}

// upstreamQuery is the message sent upstream for query. With
// NormalizeQueries it holds only the ID, the question, RD set, the CD bit,
// and an OPT record of its own that carries the DO bit.
func (s *Server) upstreamQuery(query *dnsmessage.Message) *dnsmessage.Message {
	if !s.NormalizeQueries {
		return query
	}
	opt := dnsmessage.Resource{Body: &dnsmessage.OPTResource{}}
	_ = opt.Header.SetEDNS0(defaultMaxUDP, dnsmessage.RCodeSuccess, queryDO(query))
	return &dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               query.ID,
			OpCode:           0,
			RecursionDesired: true,
			CheckingDisabled: query.CheckingDisabled,
		},
		Questions:   append([]dnsmessage.Question(nil), query.Questions...),
		Additionals: []dnsmessage.Resource{opt},
	}
}

// echoRecursionDesired returns raw with the RD bit set to rd.
func echoRecursionDesired(raw []byte, rd bool) []byte {
	const bit = 0x01
	if (raw[2]&bit != 0) == rd {
		return raw
	}
	out := append([]byte(nil), raw...)
	out[2] ^= bit
	return out
}

// withoutOPT removes OPT records from raw. RFC 6891 forbids sending one to
// a client that sent none.
func withoutOPT(raw []byte) []byte {
	if raw[10] == 0 && raw[11] == 0 {
		return raw
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil || !hasOPT(&msg) {
		return raw
	}
	kept := msg.Additionals[:0]
	for _, rr := range msg.Additionals {
		if rr.Header.Type != dnsmessage.TypeOPT {
			kept = append(kept, rr)
		}
	}
	msg.Additionals = kept
	out, err := msg.Pack()
	if err != nil {
		return raw
	}
	return out
}

func notImplementedResponse(query *dnsmessage.Message) ([]byte, error) {
	resp := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               query.ID,
			Response:         true,
			OpCode:           query.OpCode,
			RecursionDesired: query.RecursionDesired,
			RCode:            dnsmessage.RCodeNotImplemented,
		},
		Questions: query.Questions,
	}
	return resp.Pack()
}

// soaRecords returns the SOA records in rs, so a negative answer can be cached.
func soaRecords(rs []dnsmessage.Resource) []dnsmessage.Resource {
	var out []dnsmessage.Resource
	for _, rr := range rs {
		if rr.Header.Type == dnsmessage.TypeSOA {
			out = append(out, rr)
		}
	}
	return out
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
	parser := s.GrantParser
	if parser == nil {
		parser = grants.NewParser()
	}
	if set := s.ruleSets.lookup(configs); set != nil {
		configs = set.index.Prefixes()
	}
	if _, ipGrant, found := parser.MatchPrefix(ip, configs); found {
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

func aRecord(question dnsmessage.Question, ipv4 netip.Addr, ttl uint32) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: question.Class, TTL: ttl},
		Body:   &dnsmessage.AResource{A: ipv4.As4()},
	}
}

func aaaaRecord(question dnsmessage.Question, ipv6 netip.Addr, ttl uint32) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeAAAA, Class: question.Class, TTL: ttl},
		Body:   &dnsmessage.AAAAResource{AAAA: ipv6.As16()},
	}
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

// forwardQuery sends query upstream and restores the original name after a rewrite.
// Translating rules never reach it: processQuery answers them authoritatively.
func (s *Server) forwardQuery(ctx context.Context, query *dnsmessage.Message, backends []backend.Backend, grant *grants.DNSGrant, originalName dnsmessage.Name) ([]byte, error) {
	// Pack query for forwarding
	queryBytes, err := s.upstreamQuery(query).Pack()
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

	if grant != nil && grant.Rewrite != "" && originalName.String() != "" {
		s.unrewriteResponse(&response, originalName)
	}

	// Pack final response
	return response.Pack()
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

	deadline := time.Now().Add(constants.TCPConnectionLifetime)
	if err := conn.SetDeadline(deadline); err != nil {
		s.Logf("failed to set connection deadline for %s: %v", conn.RemoteAddr(), err)
		return
	}

	const maxQueriesPerConn = 128
	for n := 0; n < maxQueriesPerConn; n++ {
		if err := conn.SetReadDeadline(time.Now().Add(constants.TCPConnectionTimeout)); err != nil {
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

		if length == 0 || int(length) > constants.DNSMaxMessageSize {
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

// GrantParseErrors is the number of peers serving last good grant rules
// because their current grant failed to parse, and one of the failures.
func (s *Server) GrantParseErrors() (int, string) {
	if s == nil {
		return 0, ""
	}
	return s.lastGood.staleCount()
}
