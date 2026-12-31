package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync/atomic"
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
	"github.com/rajsinghtech/tsdnsproxy/internal/vip"
	"github.com/rajsinghtech/tsdnsproxy/internal/wif"
	"tailscale.com/hostinfo"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store"
	_ "tailscale.com/ipn/store/kubestore" // registers the kube: state store; no build tag, so -tags netgo keeps it
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"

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
	if len(os.Args) > 1 && os.Args[1] == "validate" {
		os.Exit(runValidate(os.Args[2:], os.Getenv, os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "check-config" {
		os.Exit(runCheckConfig(os.Args[2:], os.Getenv, os.Environ(), os.Stdout, os.Stderr))
	}
	hostinfo.SetApp("tsdnsproxy")

	cfg, err := config.Parse(os.Args[1:], os.Getenv)
	switch {
	case errors.Is(err, config.ErrHelp), errors.Is(err, config.ErrHelpAll):
		config.Usage(os.Stdout, errors.Is(err, config.ErrHelpAll))
		return
	case err != nil:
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
	if err := checkUnknownEnv(cfg.UnknownEnv, os.Environ()); err != nil {
		log.Fatal(err)
	}

	grantParser, err := grants.NewParserWithName(cfg.CapName)
	if err != nil {
		log.Fatalf("invalid cap-name: %v", err)
	}

	slog.Info("configuration",
		"log_level", cfg.LogLevel,
		"log_queries", cfg.LogQueries,
		"listen", cfg.ListenAddrs,
		"cap_name", grantParser.CapName(),
		"rules_file", cfg.RulesFile,
		"grants", cfg.Grants,
		"unmatched", cfg.Unmatched,
		"cache_size", cfg.AnswerCacheSize,
		"cache_min_ttl", cfg.AnswerMinTTL.String(),
		"cache_max_ttl", cfg.AnswerMaxTTL.String(),
		"ui_addr", cfg.UIAddr,
		"ui_history", cfg.UIHistory,
	)
	slog.Info("query handling",
		"upstream_budget", cfg.UpstreamBudget.String(),
		"refuse_default_upstream", cfg.RefuseDefaultUpstream,
		"last_good_per_rule", cfg.LastGoodPerRule,
		"failover_on_rcode", cfg.FailoverOnRCode,
		"translate_soa", cfg.TranslateSOA,
		"validate_replies", cfg.ValidateReplies,
		"require_whois", cfg.RequireWhois,
		"normalize_queries", cfg.NormalizeQueries,
	)

	var rules *grants.RulesFile
	if cfg.RulesFile != "" {
		loaded, err := grants.OpenRulesFile(cfg.RulesFile)
		if err != nil {
			log.Fatalf("rules file: %v", err)
		}
		rules = loaded
		logLoadedRules(rules)
	}
	logGrantCap(grantParser.CapName(), cfg.Grants)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	grantCheck := &capcheck.Checker{
		Parser:    grantParser,
		Rules:     rules,
		RulesOnly: !cfg.Grants,
		Logger:    slog.Default(),
	}
	// grantErrors reads the DNS server's last good grant state once it exists.
	var grantErrors atomic.Pointer[func() (int, string)]
	grantParseErrors := func() (int, string) {
		if f := grantErrors.Load(); f != nil {
			return (*f)()
		}
		return 0, ""
	}
	ready := &health.State{Grants: func() health.GrantStatus {
		st := grantCheck.Status()
		fileErr, _ := rules.LastError()
		peers, grantErr := grantParseErrors()
		return health.GrantStatus{CapName: st.CapName, Checked: st.Checked, Granted: st.Granted, GrantRules: st.GrantRules, FileRules: st.FileRules,
			FileError: fileErr, GrantErrorPeers: peers, GrantError: grantErr}
	}}
	proxyMetrics := metrics.New(metrics.Options{RuleLimit: cfg.MetricsRuleLimit, Version: version})
	maxInflight := cfg.MaxInflight
	if maxInflight <= 0 {
		maxInflight = constants.WorkerPoolSize
	}
	proxyMetrics.SetConfig(metrics.ConfigView{RefuseUnmatched: cfg.RefuseUnmatched(), GrantsEnabled: cfg.Grants, MaxInflight: maxInflight})
	proxyMetrics.WatchGrants(func() metrics.GrantView {
		st := grantCheck.Status()
		fileErr, _ := rules.LastError()
		peers, _ := grantParseErrors()
		return metrics.GrantView{CapName: st.CapName, Granted: st.Granted, GrantRules: st.GrantRules, FileRules: st.FileRules,
			FileError: fileErr != "", GrantErrorPeers: peers,
			InvalidRules: st.InvalidRules, UnknownFieldRules: st.UnknownFieldRules}
	})
	if rules != nil {
		rules.OnError = func(error) { proxyMetrics.RulesParseError("file") }
	}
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
	log.Printf("using DNS servers: %v", defaultServers)

	s := &tsnet.Server{
		Dir:      cfg.StateDir,
		Hostname: cfg.Hostname,
		Logf:     tsnetLogf(verbose),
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

	// tsnet starts every boot with RouteAll=false on Linux, and grant
	// upstreams are only known per query. Accept routes before Up so the
	// first netmap already routes tailnet:// upstreams, including 4via6.
	// A failure here is retried after Up.
	if lc != nil {
		log.Print("accepting subnet routes before tailnet up...")
		if err := acceptRoutes(ctx, lc); err != nil {
			log.Printf("warning: failed to accept subnet routes before up: %v", err)
		}
	}

	whoisCache := cache.NewWhoisCacheWithNegative(cfg.PeerCacheTTL, constants.WhoisNegativeTTL)
	grantCache := cache.NewGrantCache(cfg.PeerCacheTTL)
	defer whoisCache.Close()
	defer grantCache.Close()

	// Bare and tailnet:// addresses dial with tsnet, which reaches tailnet
	// nodes and subnet routes over the tailnet and other addresses over the
	// host network. direct:// always uses the host network.
	backendMgr, err := backend.NewManager(defaultServers, backend.Dialers{
		Direct:  backend.HostDialer(),
		Tailnet: s,
	}, logf(verbose))
	if err != nil {
		log.Fatalf("backend dial: %v", err)
	}
	defer backendMgr.Close()
	backendMgr.SetRecorder(proxyMetrics)
	proxyMetrics.WatchUpstreams(backendMgr.BackoffState)
	backendMgr.SetPolicy(backend.Policy{Timeout: cfg.UpstreamTimeout, Retries: cfg.UpstreamRetries})
	backendMgr.SetOptions(backend.Options{
		RCodeFailover:   cfg.FailoverOnRCode,
		Budget:          cfg.UpstreamBudget,
		ValidateReplies: cfg.ValidateReplies,
	})

	// Publish the DNS server before Up. Start may already be serving PeerAPI,
	// and MagicDNS sends split-DNS for this node's tailnet address to
	// /dns-query instead of port 53. The prefix is installed at init; until
	// this publish, those queries are refused rather than answered by tsnet.
	var localClient dns.LocalClient
	if lc != nil {
		localClient = lc
	}
	serviceVIPs := &vip.Table{}
	dnsServer := &dns.Server{
		ServiceVIPs:           serviceVIPs,
		TSServer:              s,
		LocalClient:           localClient,
		WhoisCache:            whoisCache,
		GrantCache:            grantCache,
		GrantParser:           grantParser,
		BackendMgr:            backendMgr,
		Logf:                  logf(verbose),
		Logger:                slog.Default(),
		LogQueries:            cfg.LogQueries,
		Metrics:               proxyMetrics,
		Ready:                 ready,
		Rules:                 rules,
		RulesOnly:             !cfg.Grants,
		RefuseUnmatched:       cfg.RefuseUnmatched(),
		RefusalLogInterval:    cfg.RefusalLogInterval,
		RefuseDefaultUpstream: cfg.RefuseDefaultUpstream,
		LastGoodPerRule:       cfg.LastGoodPerRule,
		PeerAPIACL:            cfg.PeerAPIACL,
		MaxUDP:                cfg.MaxUDPBytes,
		MaxInflight:           cfg.MaxInflight,
		RatePerSec:            cfg.RateLimit,
		RateBurst:             cfg.RateBurst,
		AnswerCacheSize:       cfg.AnswerCacheSize,
		AnswerMinTTL:          cfg.AnswerMinTTL,
		AnswerMaxTTL:          cfg.AnswerMaxTTL,
		ServeStale:            cfg.ServeStale,
		Version:               version,
		Started:               time.Now(),
		HistoryLimit:          cfg.UIHistory,
	}
	dnsServer.TranslateSOA = cfg.TranslateSOA
	dnsServer.ValidateReplies = cfg.ValidateReplies
	dnsServer.RequireWhois = cfg.RequireWhois
	dnsServer.DetachWhois = true
	dnsServer.NormalizeQueries = cfg.NormalizeQueries
	dnsServer.DetachCacheLoad = true
	if cfg.UIAddr != "" || cfg.LogUnmatched > 0 {
		dnsServer.Unmatched = ui.NewUnmatchedTracker(constants.UnmatchedTrackerLimit)
		if cfg.UIHistory == 0 {
			dnsServer.Unmatched.WithoutCallers()
		}
	}
	if cfg.LogUnmatched > 0 {
		go dnsServer.Unmatched.LogEvery(ctx, slog.Default(), cfg.LogUnmatched)
	}
	proxyMetrics.WatchAnswerCache(dnsServer.AnswerCacheUsage)
	grantErrorsFn := dnsServer.GrantParseErrors
	grantErrors.Store(&grantErrorsFn)
	var queryLog *ui.Ring
	if cfg.UIHistory > 0 {
		queryLog = ui.NewRing(cfg.UIHistory)
		dnsServer.OnQuery = queryLog.Add
	}
	if lc != nil {
		dnsServer.SetLocalClient(lc)
	}
	if cfg.PeerAPIACL != config.PeerAPIACLOff {
		proxyMetrics.InitPeerAPIACL(cfg.PeerAPIACL)
	}
	dnsServer.SetPeerACLListeners(cfg.ListenAddrs)
	dnsServer.UsePeerAPI()
	slog.Info("handling peerapi dns queries", "peerapi_acl", cfg.PeerAPIACL)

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
	if err := dns.RequireServiceTags(cfg.ListenAddrs, status); err != nil {
		log.Fatal(err)
	}

	// Try to get LocalClient again if we didn't have it before
	if lc == nil {
		lc, err = s.LocalClient()
		if err != nil {
			log.Fatalf("LocalClient still not available after Up: %v", err)
		}
	}
	dnsServer.SetLocalClient(lc)
	proxyMetrics.WatchTailnet(func(ctx context.Context) (metrics.TailnetView, error) {
		st, err := lc.Status(ctx)
		if err != nil {
			return metrics.TailnetView{}, err
		}
		prefs, err := lc.GetPrefs(ctx)
		if err != nil {
			return metrics.TailnetView{}, err
		}
		return metrics.TailnetViewFrom(st, prefs), nil
	})
	// Up returns once the backend is Running, so the first netmap is in.
	grantCheck.Fetch = lc.DebugPacketFilterRules
	go grantCheck.Run(ctx)
	go vip.Watch(ctx, vip.LocalBus(lc), serviceVIPs, logf(verbose))
	if cfg.UIAddr != "" {
		statusUI := &ui.Server{
			Snapshot:          dnsServer.UISnapshot,
			Peers:             dnsServer.UIPeers,
			Lookup:            dnsServer.Explain,
			History:           queryLog,
			Unmatched:         dnsServer.Unmatched,
			Viewers:           cfg.UIViewers,
			Auditors:          cfg.UIAuditors,
			TrustedProxyTags:  cfg.UITrustedProxyTags,
			TrustedProxyCIDRs: cfg.UITrustedProxyCIDRs,
			LoginHeader:       cfg.UIProxyLoginHeader,
			NameHeader:        cfg.UIProxyNameHeader,
			GroupsHeader:      cfg.UIProxyGroupsHeader,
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
		go func() {
			slog.Info("status ui", "addr", cfg.UIAddr)
			err := statusUI.Serve(ctx, func() (net.Listener, error) {
				return s.Listen("tcp", cfg.UIAddr)
			})
			if err != nil && ctx.Err() == nil {
				slog.Error("status ui stopped", "err", err.Error())
			}
		}()
		if len(cfg.UITrustedProxyCIDRs) > 0 {
			slog.Info("status ui", "http_addr", cfg.HTTPAddr, "trusted_proxies", len(cfg.UITrustedProxyCIDRs))
			httpServer.SetFallback(statusUI.LocalHandler())
		}
	}

	if err := acceptRoutes(ctx, lc); err != nil {
		log.Fatalf("failed to accept subnet routes: %v", err)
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
		st, err := client.StatusWithoutPeers(ctx)
		if err != nil || st == nil || st.BackendState != "Running" {
			return false, s.Hostname
		}
		return true, s.Hostname
	}

	slog.Info("starting DNS server", "listen", cfg.ListenAddrs)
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
// otherwise the nameservers in resolvConf. Host nameservers get direct://,
// since subnet routes are always accepted and one could cover a host
// resolver such as the cluster DNS service.
func hostOrOverrideDNS(override, resolvConf string) ([]string, error) {
	if strings.TrimSpace(override) == "" {
		servers, err := readResolvConf(resolvConf)
		if err != nil {
			return nil, err
		}
		for i, server := range servers {
			servers[i] = string(backend.DialDirect) + "://" + server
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

// prefsEditor is the part of the LocalAPI client that acceptRoutes uses.
type prefsEditor interface {
	GetPrefs(ctx context.Context) (*ipn.Prefs, error)
	EditPrefs(ctx context.Context, mp *ipn.MaskedPrefs) (*ipn.Prefs, error)
}

// acceptRoutes sets RouteAll so upstreams behind subnet routers, including
// 4via6 routes, are dialed over the tailnet. It does nothing when RouteAll is
// already set.
func acceptRoutes(ctx context.Context, lc prefsEditor) error {
	prefs, err := lc.GetPrefs(ctx)
	if err != nil {
		return err
	}
	if prefs.RouteAll {
		log.Print("RouteAll already enabled")
		return nil
	}
	log.Print("setting RouteAll=true via EditPrefs...")
	newPrefs, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{
		Prefs:       ipn.Prefs{RouteAll: true},
		RouteAllSet: true,
	})
	if err != nil {
		return err
	}
	if !newPrefs.RouteAll {
		return fmt.Errorf("RouteAll is still false after EditPrefs")
	}
	log.Print("RouteAll=true")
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

func logGrantCap(name string, useGrants bool) {
	slog.Info("grant capability", "cap_name", name, "default", name == grants.DefaultCapName, "grants", useGrants)
	if !useGrants {
		slog.Info("grants=false: ACL grants under the capability are ignored", "cap_name", name)
	}
}

func logf(debug bool) func(format string, args ...any) {
	return func(format string, args ...any) {
		level := logfLevel(format)
		if level == slog.LevelDebug && !debug {
			return
		}
		slog.Log(context.Background(), level, fmt.Sprintf(format, args...))
	}
}

// logfLevel picks the level of a printf-style line from its format.
func logfLevel(format string) slog.Level {
	switch {
	case strings.Contains(format, "[v]") || strings.Contains(format, "[v1]") || strings.Contains(format, "[v2]") || strings.Contains(format, "[DEBUG]"):
		return slog.LevelDebug
	case strings.HasPrefix(format, "panic "):
		return slog.LevelError
	case strings.HasPrefix(format, "authoritative "):
		// The SERVFAIL query line carries the same error with its rule.
		return slog.LevelDebug
	}
	if strings.HasPrefix(format, "failed to close ") {
		// Listeners are closed twice on shutdown.
		return slog.LevelInfo
	}
	for _, prefix := range []string{"warning:", "failed ", "dropping ", "query timeout", "rejecting ", "timeout ", "read packet:",
		"refresh server grants:", "invalid message length", "peerapi write ", "%s accept:", "service vips: watch:"} {
		if strings.HasPrefix(format, prefix) {
			return slog.LevelWarn
		}
	}
	return slog.LevelInfo
}

// tsnetLogf sends tsnet's verbose backend logs to debug. Lines Tailscale
// marks [unexpected] stay visible, rate limited.
func tsnetLogf(debug bool) func(format string, args ...any) {
	warn := logger.RateLimitedFn(func(format string, args ...any) {
		slog.Warn(fmt.Sprintf(format, args...))
	}, time.Minute, 3, 100)
	return func(format string, args ...any) {
		if !debug && strings.Contains(format, "[unexpected]") {
			warn(format, args...)
			return
		}
		if debug {
			slog.Debug(fmt.Sprintf(format, args...))
		}
	}
}
