package main

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/backend"
	"github.com/rajsinghtech/tsdnsproxy/internal/cache"
	"github.com/rajsinghtech/tsdnsproxy/internal/capcheck"
	"github.com/rajsinghtech/tsdnsproxy/internal/config"
	"github.com/rajsinghtech/tsdnsproxy/internal/constants"
	"github.com/rajsinghtech/tsdnsproxy/internal/dns"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"github.com/rajsinghtech/tsdnsproxy/internal/health"
	"github.com/rajsinghtech/tsdnsproxy/internal/logging"
	"github.com/rajsinghtech/tsdnsproxy/internal/metrics"
	"github.com/rajsinghtech/tsdnsproxy/internal/ui"
	"github.com/rajsinghtech/tsdnsproxy/internal/wif"
	"tailscale.com/client/local"
	"tailscale.com/hostinfo"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store"
	_ "tailscale.com/ipn/store/kubestore" // registers the kube: state store; no build tag, so -tags netgo keeps it
	"tailscale.com/tsnet"

	// Links tsnet's workload identity federation (ClientID + IDToken).
	_ "tailscale.com/feature/identityfederation"
)

// version is set with -ldflags "-X main.version=..." at release build time.
var version = "dev"

// resolvConfPath is where the host resolvers are read from when
// -override-dns is empty.
const resolvConfPath = "/etc/resolv.conf"

// readResolvConf returns the nameserver addresses in path, each with a port.
// A missing file or one with no nameserver line is an error, so the proxy
// never guesses resolvers.
func readResolvConf(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read host resolvers: %w; set -override-dns", err)
	}
	defer func() { _ = file.Close() }()
	var servers []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 && fields[0] == "nameserver" {
			servers = appendDNSServer(servers, fields[1])
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("%s has no nameserver line; set -override-dns", path)
	}
	return servers, nil
}

func appendDNSServer(servers []string, host string) []string {
	host = strings.TrimSpace(host)
	if host == "" {
		return servers
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(host, "53")
	}
	return append(servers, host)
}

func retryWithBackoff(ctx context.Context, maxRetries int, fn func() error) error {
	return retry(ctx, maxRetries, time.Second, func(i int) time.Duration {
		return time.Duration(1<<uint(i)) * time.Second
	}, fn)
}

func retryWithFixedDelay(ctx context.Context, maxRetries int, delay time.Duration, fn func() error) error {
	return retry(ctx, maxRetries, delay, nil, fn)
}

// retry executes fn with configurable backoff strategy
func retry(ctx context.Context, maxRetries int, delay time.Duration, backoffFunc func(int) time.Duration, fn func() error) error {
	var err error
	for i := 0; i < maxRetries; i++ {
		if err = fn(); err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return fmt.Errorf("context cancelled: %w", ctx.Err())
		}
		if i < maxRetries-1 {
			backoff := delay
			if backoffFunc != nil {
				backoff = backoffFunc(i)
			}
			log.Printf("attempt %d/%d failed, retrying in %v: %v", i+1, maxRetries, backoff, err)
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return fmt.Errorf("context cancelled: %w", ctx.Err())
			case <-timer.C:
			}
		}
	}
	return fmt.Errorf("failed after %d attempts: %w", maxRetries, err)
}

func main() {
	hostinfo.SetApp("tsdnsproxy")

	cfg, err := config.Parse(os.Args[1:], os.Getenv)
	if err != nil {
		log.Fatal(err)
	}
	logLevel, err := config.ParseLogLevel(cfg.LogLevel)
	if err != nil {
		log.Fatal(err)
	}
	slog.SetDefault(slog.New(logging.NewHandler(os.Stderr, logLevel)))
	log.SetFlags(0)
	log.SetPrefix("")
	log.SetOutput(logging.Writer(slog.LevelInfo))
	verbose := logLevel <= slog.LevelDebug
	slog.Info("starting", "version", version, "log_level", cfg.LogLevel)

	grantParser, err := grants.NewParserWithName(cfg.CapName)
	if err != nil {
		log.Fatalf("invalid cap-name: %v", err)
	}
	dialMode, err := backend.ParseDialMode(cfg.Dial)
	if err != nil {
		log.Fatal(err)
	}

	// Log configuration for debugging
	hostedService, err := dns.ParseHostedService(cfg.Service)
	if err != nil {
		log.Fatalf("service: %v", err)
	}
	if hostedService.Name != "" && !hasAdvertiseTag(cfg.AdvertiseTags) {
		log.Fatal("advertise-tags is required to host a Tailscale Service (set -advertise-tags or TSDNSPROXY_ADVERTISE_TAGS)")
	}

	slog.Info("configuration",
		"accept_routes", cfg.AcceptRoutes,
		"dial", string(dialMode),
		"log_level", cfg.LogLevel,
		"log_queries", cfg.LogQueries,
		"listen", cfg.ListenAddrs,
		"service", hostedService.Name,
		"cap_name", grantParser.CapName(),
		"rules_file", cfg.RulesFile,
		"rules_only", cfg.RulesOnly,
		"refuse_unmatched", cfg.RefuseUnmatched,
		"dns_cache", cfg.DNSCache,
		"cache_size", cfg.AnswerCacheSize,
		"cache_min_ttl", cfg.AnswerMinTTL.String(),
		"cache_max_ttl", cfg.AnswerMaxTTL.String(),
		"ui_addr", cfg.UIAddr,
		"ui_local_addr", cfg.UILocalAddr,
		"ui_history", cfg.UIHistory,
	)

	if cfg.AuthKey == "" && cfg.ClientID == "" {
		log.Fatal("auth key or client id is required (set TS_AUTHKEY, or TS_CLIENT_ID with an ID token source)")
	}
	if cfg.RulesOnly && cfg.RulesFile == "" {
		log.Fatal("-rules-only requires -rules-file")
	}

	var rules *grants.RulesFile
	if cfg.RulesFile != "" {
		loaded, err := grants.OpenRulesFile(cfg.RulesFile)
		if err != nil {
			log.Fatalf("rules file: %v", err)
		}
		rules = loaded
		logLoadedRules(rules)
	}
	logGrantCap(grantParser.CapName(), cfg.RulesOnly)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	grantCheck := &capcheck.Checker{
		Parser:    grantParser,
		Rules:     rules,
		RulesOnly: cfg.RulesOnly,
		Logger:    slog.Default(),
	}
	ready := &health.State{Grants: func() health.GrantStatus {
		st := grantCheck.Status()
		return health.GrantStatus{CapName: st.CapName, Checked: st.Checked, Granted: st.Granted, GrantRules: st.GrantRules, FileRules: st.FileRules}
	}}
	proxyMetrics := metrics.New(metrics.Options{RuleLimit: cfg.MetricsRuleLimit, CallerWindow: cfg.MetricsCallerWindow})
	proxyMetrics.WatchGrants(func() metrics.GrantView {
		st := grantCheck.Status()
		return metrics.GrantView{CapName: st.CapName, Granted: st.Granted, GrantRules: st.GrantRules, FileRules: st.FileRules}
	})
	httpServer := health.Start(ctx, cfg.HTTPAddr, ready, proxyMetrics.Handler())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)
	go func() {
		for sig := range sigCh {
			if sig == syscall.SIGHUP {
				if rules == nil {
					log.Print("SIGHUP ignored, no rules file configured")
					continue
				}
				changed, err := rules.Reload()
				if err != nil {
					log.Printf("SIGHUP: rules reload failed: %v", err)
					continue
				}
				if changed {
					log.Printf("SIGHUP: reloaded rules from %s", rules.Path())
					continue
				}
				log.Print("SIGHUP: rules file unchanged")
				continue
			}
			slog.Info("shutting down", "signal", sig.String())
			ready.ShuttingDown()
			cancel()
			return
		}
	}()
	if rules != nil {
		go rules.Watch(ctx, grants.RulesPollInterval)
	}

	cfg.Hostname = expandEnvRefs(cfg.Hostname)
	cfg.State = expandEnvRefs(cfg.State)
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		log.Printf("state dir %s: %v", cfg.StateDir, err)
	}

	defaultServers, err := hostOrOverrideDNS(cfg.OverrideDNS, resolvConfPath)
	if err != nil {
		log.Fatalf("default DNS servers: %v", err)
	}
	needRoutes, err := needsTailnetRoutes(cfg.AcceptRoutes, explicitDialTailnet(dialMode, cfg.DialSet), defaultServers, rules)
	if err != nil {
		log.Fatalf("backend dial: %v", err)
	}
	log.Printf("using DNS servers: %v (dial=%s, tailnet-routes=%v)", defaultServers, dialMode, needRoutes)

	s := &tsnet.Server{
		Dir:      cfg.StateDir,
		Hostname: cfg.Hostname,
		Logf:     logf(verbose),
	}

	if cfg.AdvertiseTags != "" {
		s.AdvertiseTags = strings.Split(cfg.AdvertiseTags, ",")
	}

	if cfg.ControlURL != "" {
		s.ControlURL = cfg.ControlURL
	}

	if cfg.State != "" {
		log.Printf("available store: awsstore: %v kube:%v", store.HasKnownProviderPrefix("arn:"), store.HasKnownProviderPrefix("kube:"))
		if strings.HasPrefix(cfg.State, "kube:") && !store.HasKnownProviderPrefix(cfg.State) {
			log.Fatal("kube: state store provider is not registered")
		}

		stateStore, err := store.New(log.Printf, cfg.State)
		if err != nil {
			log.Fatalf("failed to create state store: %v", err)
		}
		s.Store = stateStore
		log.Printf("using state store: %s", cfg.State)
	}

	auth, err := resolveTSNetAuth(ctx, cfg, s.Store, wif.Token)
	if err != nil {
		log.Fatalf("workload identity: %v", err)
	}
	auth.apply(s)
	if err := clearTSNetAuthEnv(); err != nil {
		log.Fatal(err)
	}

	defer func() {
		if err := s.Close(); err != nil {
			log.Printf("tsnet server close error: %v", err)
		}
	}()

	log.Printf("starting tsnet server as %q", cfg.Hostname)

	if err := retryWithBackoff(ctx, constants.StartupMaxRetries, func() error {
		return s.Start()
	}); err != nil {
		log.Fatalf("failed to start tsnet: %v", err)
	}

	// Get LocalClient, but don't fail if it's not immediately available
	lc, err := s.LocalClient()
	if err != nil {
		log.Printf("warning: LocalClient not available: %v", err)
		// LocalClient might become available later, but we'll continue
	}

	routes := &routeGate{}
	if lc != nil {
		routes.SetClient(lc)
	}
	// Enable RouteAll BEFORE calling Up() so subnet routes are accepted
	// in the initial WireGuard configuration. A failure here is retried after Up.
	if needRoutes && lc != nil {
		log.Print("enabling accept-routes before tailnet up...")
		if err := enableAcceptRoutes(ctx, lc); err != nil {
			log.Printf("warning: failed to enable routes early: %v", err)
		}
	}

	whoisCache := cache.NewWhoisCache(cfg.CacheTTL)
	grantCache := cache.NewGrantCache(cfg.CacheTTL)
	defer whoisCache.Close()
	defer grantCache.Close()

	// Bare addresses use the default dialer. An explicit tailnet:// address
	// uses the same tsnet dialer and also accepts subnet routes.
	backendMgr, err := backend.NewManager(defaultServers, backend.Dialers{
		Direct:        backend.HostDialer(),
		Tailnet:       s,
		TailnetRoutes: backend.NewEnsuringDialer(s, routes.Ensure),
		Default:       dialMode,
	}, logf(verbose))
	if err != nil {
		log.Fatalf("backend dial: %v", err)
	}
	defer backendMgr.Close()
	backendMgr.SetRecorder(proxyMetrics)
	backendMgr.SetPolicy(backend.Policy{Timeout: cfg.UpstreamTimeout, Retries: cfg.UpstreamRetries})

	// Publish the DNS server before Up. Start may already be serving PeerAPI,
	// and MagicDNS sends split-DNS for this node's tailnet address to
	// /dns-query instead of port 53. The prefix is installed at init; until
	// this publish, those queries are refused rather than answered by tsnet.
	var localClient dns.LocalClient
	if lc != nil {
		localClient = lc
	}
	dnsServer := &dns.Server{
		TSServer:                s,
		LocalClient:             localClient,
		WhoisCache:              whoisCache,
		GrantCache:              grantCache,
		GrantParser:             grantParser,
		BackendMgr:              backendMgr,
		Logf:                    logf(verbose),
		Logger:                  slog.Default(),
		LogQueries:              cfg.LogQueries,
		Metrics:                 proxyMetrics,
		Ready:                   ready,
		Rules:                   rules,
		RulesOnly:               cfg.RulesOnly,
		RefuseUnmatched:         cfg.RefuseUnmatched,
		Service:                 cfg.Service,
		QueryTimeout:            cfg.QueryTimeout,
		MaxUDP:                  cfg.MaxUDPBytes,
		MaxInflight:             cfg.MaxInflight,
		MaxMessage:              cfg.MaxMessageBytes,
		RatePerSec:              cfg.RateLimit,
		RateBurst:               cfg.RateBurst,
		DNSCache:                cfg.DNSCache,
		AnswerCacheSize:         cfg.AnswerCacheSize,
		AnswerMinTTL:            cfg.AnswerMinTTL,
		AnswerMaxTTL:            cfg.AnswerMaxTTL,
		ServeStale:              cfg.ServeStale,
		CachePrefetch:           cfg.CachePrefetch,
		ServeStaleClientTimeout: cfg.ServeStaleClient,
		Version:                 version,
		Image:                   os.Getenv("TSDNSPROXY_IMAGE"),
		Started:                 time.Now(),
		HistoryLimit:            cfg.UIHistory,
	}
	var queryLog *ui.Ring
	if cfg.UIHistory > 0 {
		queryLog = ui.NewRing(cfg.UIHistory)
		dnsServer.OnQuery = queryLog.Add
	}
	if lc != nil {
		dnsServer.SetLocalClient(lc)
	}
	dnsServer.UsePeerAPI()
	slog.Info("handling peerapi dns queries")

	log.Printf("waiting for tailnet...")

	var status *ipnstate.Status
	err = retryWithFixedDelay(ctx, constants.TailnetMaxRetries, constants.TailnetRetryDelay, func() error {
		upCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		var upErr error
		status, upErr = s.Up(upCtx)
		if upErr != nil {
			return upErr
		}
		if status == nil {
			return fmt.Errorf("status is nil")
		}
		return nil
	})
	if err != nil {
		log.Fatalf("tailnet failed to come up: %v", err)
	}

	// Try to get LocalClient again if we didn't have it before
	if lc == nil {
		lc, err = s.LocalClient()
		if err != nil {
			log.Fatalf("LocalClient still not available after Up: %v", err)
		}
	}
	dnsServer.SetLocalClient(lc)
	routes.SetClient(lc)
	// Up returns once the backend is Running, so the first netmap is in.
	grantCheck.Fetch = lc.DebugPacketFilterRules
	go grantCheck.Run(ctx)
	if cfg.UIAddr != "" || cfg.UILocalAddr != "" {
		statusUI := &ui.Server{
			Snapshot:          dnsServer.UISnapshot,
			Peers:             dnsServer.UIPeers,
			Lookup:            dnsServer.Explain,
			History:           queryLog,
			ViewCap:           cfg.UICap,
			AuditCap:          cfg.UIAuditCap,
			ViewGroups:        cfg.UIGroups,
			AuditGroups:       cfg.UIAuditGroups,
			TrustedProxyTags:  cfg.UITrustedProxyTags,
			TrustedProxyCIDRs: cfg.UITrustedProxyCIDRs,
			UserHeader:        cfg.UIUserHeader,
			NameHeader:        cfg.UINameHeader,
			GroupsHeader:      cfg.UIGroupsHeader,
			Logf: func(format string, args ...any) {
				slog.Info(fmt.Sprintf(format, args...))
			},
			WhoIs: func(ctx context.Context, ip string) (*ui.Caller, error) {
				resp, err := lc.WhoIs(ctx, ip)
				if err != nil || resp == nil {
					return nil, err
				}
				caller := &ui.Caller{}
				for name := range resp.CapMap {
					caller.Caps = append(caller.Caps, string(name))
				}
				if resp.Node != nil {
					caller.Tags = append([]string(nil), resp.Node.Tags...)
					caller.Node = strings.TrimSuffix(resp.Node.Name, ".")
				}
				if resp.UserProfile != nil {
					caller.Login = resp.UserProfile.LoginName
					caller.Name = resp.UserProfile.DisplayName
				}
				return caller, nil
			},
		}
		if cfg.UIAddr != "" {
			go func() {
				slog.Info("status ui", "addr", cfg.UIAddr)
				err := statusUI.Serve(ctx, func() (net.Listener, error) {
					return s.Listen("tcp", cfg.UIAddr)
				})
				if err != nil && ctx.Err() == nil {
					slog.Error("status ui stopped", "err", err.Error())
				}
			}()
		}
		if cfg.UILocalAddr != "" {
			go func() {
				slog.Info("status ui", "local_addr", cfg.UILocalAddr)
				err := statusUI.ServeLocal(ctx, func() (net.Listener, error) {
					return net.Listen("tcp", cfg.UILocalAddr)
				})
				if err != nil && ctx.Err() == nil {
					slog.Error("status ui stopped", "addr", cfg.UILocalAddr, "err", err.Error())
				}
			}()
		}
	}

	if needRoutes {
		log.Print("accepting subnet routes...")
		if err := routes.Ensure(ctx); err != nil {
			log.Fatalf("failed to enable accepting routes: %v", err)
		}
	}

	// Log peer status to help diagnose subnet route issues
	if verbose {
		peerStatus, err := lc.Status(ctx)
		if err != nil {
			log.Printf("[DEBUG] failed to get peer status: %v", err)
		} else {
			log.Printf("[DEBUG] self: %s (%v)", peerStatus.Self.HostName, peerStatus.Self.TailscaleIPs)
			for _, peer := range peerStatus.Peer {
				if peer.PrimaryRoutes != nil && peer.PrimaryRoutes.Len() > 0 {
					log.Printf("[DEBUG] peer %s (%s): routes=%v, online=%v, relay=%s",
						peer.HostName, peer.TailscaleIPs, peer.PrimaryRoutes.AsSlice(), peer.Online, peer.Relay)
				}
			}
		}
	}

	ready.Tailnet = func(ctx context.Context) (bool, string) {
		client, err := s.LocalClient()
		if err != nil {
			return false, s.Hostname
		}
		st, err := client.Status(ctx)
		if err != nil || st == nil || st.BackendState != "Running" {
			return false, s.Hostname
		}
		return true, s.Hostname
	}

	slog.Info("starting DNS server", "listen", cfg.ListenAddrs, "service", cfg.Service)
	if err := dnsServer.RunWithAddrs(ctx, cfg.ListenAddrs, status); err != nil && ctx.Err() == nil {
		ready.Fail()
		slog.Error("DNS server stopped", "err", err.Error())
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), constants.HealthShutdownTimeout)
	defer cancel2()
	if err := httpServer.Shutdown(ctx2); err != nil {
		slog.Error("http shutdown", "err", err.Error())
	}
}

// hostOrOverrideDNS returns the default upstreams: -override-dns when set,
// otherwise the nameservers in resolvConf.
func hostOrOverrideDNS(override, resolvConf string) ([]string, error) {
	if strings.TrimSpace(override) == "" {
		servers, err := readResolvConf(resolvConf)
		if err != nil {
			return nil, err
		}
		log.Printf("using host DNS servers: %v", servers)
		return servers, nil
	}
	var servers []string
	for _, server := range strings.Split(override, ",") {
		server = strings.TrimSpace(server)
		if server != "" {
			servers = append(servers, server)
		}
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("override-dns %q lists no servers", override)
	}
	log.Printf("using override DNS servers: %v", servers)
	return servers, nil
}

// explicitDialTailnet reports whether the operator set -dial or
// TSDNSPROXY_DIAL to tailnet. The built-in default does not count.
func explicitDialTailnet(mode backend.DialMode, flagSet bool) bool {
	if mode != backend.DialTailnet {
		return false
	}
	if flagSet {
		return true
	}
	_, ok := os.LookupEnv("TSDNSPROXY_DIAL")
	return ok
}

func needsTailnetRoutes(accept, explicitDial bool, defaults []string, rules *grants.RulesFile) (bool, error) {
	if accept || explicitDial {
		return true, nil
	}
	need, err := backend.ExplicitTailnet(defaults)
	if err != nil || need || rules == nil {
		return need, err
	}
	cfg, ok := rules.Current()
	if !ok {
		return false, nil
	}
	var dns []string
	for _, grant := range cfg {
		dns = append(dns, grant.DNS...)
	}
	return backend.ExplicitTailnet(dns)
}

// routeGate turns on subnet routes once, and retries when a previous attempt failed.
type routeGate struct {
	mu sync.Mutex
	lc *local.Client
	on bool
}

func (g *routeGate) SetClient(lc *local.Client) {
	g.mu.Lock()
	g.lc = lc
	g.mu.Unlock()
}

func (g *routeGate) Ensure(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.on {
		return nil
	}
	if g.lc == nil {
		return fmt.Errorf("tailnet local client is not available")
	}
	if err := enableAcceptRoutes(ctx, g.lc); err != nil {
		return err
	}
	g.on = true
	return nil
}

// Enable --accept-routes to be able to route DNS traffic via subnet routes in tailnet
func enableAcceptRoutes(ctx context.Context, lc *local.Client) error {
	prefs, err := lc.GetPrefs(ctx)
	if err != nil {
		return err
	}

	log.Printf("current RouteAll preference: %v", prefs.RouteAll)

	if !prefs.RouteAll {
		log.Print("setting RouteAll=true via EditPrefs...")
		newPrefs, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{
			Prefs: ipn.Prefs{
				RouteAll: true,
			},
			RouteAllSet: true,
		})
		if err != nil {
			return err
		}
		log.Printf("EditPrefs succeeded, new RouteAll: %v", newPrefs.RouteAll)
	} else {
		log.Print("RouteAll already enabled, skipping EditPrefs")
	}

	return nil
}

func logLoadedRules(rules *grants.RulesFile) {
	cfg, ok := rules.Current()
	if !ok {
		return
	}
	names := make([]string, 0, len(cfg))
	for domain := range cfg {
		names = append(names, domain)
	}
	sort.Strings(names)
	log.Printf("loaded %d rules from %s", len(names), rules.Path())
	for _, name := range names {
		log.Printf("  - rule for %s", name)
	}
}

func logGrantCap(name string, rulesOnly bool) {
	slog.Info("grant capability", "cap_name", name, "default", name == grants.DefaultCapName, "rules_only", rulesOnly)
	if rulesOnly {
		slog.Info("rules-only: ACL grants under the capability are ignored", "cap_name", name)
	}
}

func hasAdvertiseTag(raw string) bool {
	for _, part := range strings.Split(raw, ",") {
		if strings.TrimSpace(part) != "" {
			return true
		}
	}
	return false
}

func logf(debug bool) func(format string, args ...any) {
	return func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		if strings.Contains(format, "[v]") || strings.Contains(format, "[DEBUG]") {
			if debug {
				slog.Debug(msg)
			}
			return
		}
		slog.Info(msg)
	}
}
