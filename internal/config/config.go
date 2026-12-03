// Package config loads tsdnsproxy settings from flags and environment variables.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/backend"
	"github.com/rajsinghtech/tsdnsproxy/internal/constants"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"tailscale.com/tailcfg"
)

// Config is the process configuration.
type Config struct {
	AuthKey             string
	ClientID            string
	IDToken             string
	IDTokenFile         string
	IDTokenAudience     string
	SPIFFEAgent         string
	SPIFFEAgentCA       string
	SPIFFEAgentToken    string
	Hostname            string
	StateDir            string
	State               string
	ControlURL          string
	AdvertiseTags       string
	OverrideDNS         string
	CacheTTL            time.Duration
	HTTPAddr            string
	ListenAddrs         string
	AcceptRoutes        bool
	Dial                string
	DialSet             bool
	LogLevel            string
	LogQueries          bool
	CapName             string
	RulesFile           string
	RulesOnly           bool
	RefuseUnmatched     bool
	MaxInflight         int
	MaxMessageBytes     int
	MaxUDPBytes         int
	RateLimit           float64
	RateBurst           int
	QueryTimeout        time.Duration
	UpstreamTimeout     time.Duration
	UpstreamRetries     int
	ServeStale          time.Duration
	ServeStaleClient    time.Duration
	CachePrefetch       bool
	DNSCache            bool
	AnswerCacheSize     int
	AnswerMinTTL        time.Duration
	AnswerMaxTTL        time.Duration
	UIAddr              string
	UIHistory           int
	UICap               string
	UIAuditCap          string
	UITrustedProxyTags  []string
	UIUserHeader        string
	UINameHeader        string
	UIGroupsHeader      string
	UIGroups            []string
	UIAuditGroups       []string
	UILocalAddr         string
	UITrustedProxyCIDRs []netip.Prefix
	MetricsRuleLimit    int
	MetricsCallerWindow time.Duration
}

// Parse reads args as flags. Environment variables supply the defaults.
// getenv may be nil, in which case every variable is unset.
func Parse(args []string, getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	var cfg Config
	fs := flag.NewFlagSet("tsdnsproxy", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	env := &envParser{getenv: getenv, errs: map[string]error{}}

	var raw rawFlags
	registerFlags(fs, &cfg, &raw, getenv, env)

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	cfg.UITrustedProxyTags = splitList(raw.proxyTags)
	cfg.UIGroups = splitList(raw.viewGroups)
	cfg.UIAuditGroups = splitList(raw.auditGroups)
	cfg.UIUserHeader = strings.TrimSpace(raw.userHeader)
	cfg.UINameHeader = strings.TrimSpace(raw.nameHeader)
	cfg.UIGroupsHeader = strings.TrimSpace(raw.groupsHeader)
	cfg.UILocalAddr = strings.TrimSpace(cfg.UILocalAddr)
	cfg.CapName = strings.TrimSpace(cfg.CapName)
	cidrs, err := parsePrefixes(raw.proxyCIDRs)
	if err != nil {
		return Config{}, err
	}
	cfg.UITrustedProxyCIDRs = cidrs
	if cfg.UIAddr == "-" {
		cfg.UIAddr = ""
	}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "dial" {
			cfg.DialSet = true
		}
		delete(env.errs, f.Name)
	})
	if err := env.err(); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// rawFlags holds flag values that Parse turns into typed Config fields.
type rawFlags struct {
	proxyTags, userHeader, nameHeader, groupsHeader, viewGroups, auditGroups, proxyCIDRs string
}

// registerFlags defines every flag on fs, with environment defaults from
// getenv and env.
func registerFlags(fs *flag.FlagSet, cfg *Config, raw *rawFlags, getenv func(string) string, env *envParser) {
	fs.StringVar(&cfg.AuthKey, "auth-key", getenv("TS_AUTHKEY"), "tailscale auth key (TS_AUTHKEY)")
	fs.StringVar(&cfg.ClientID, "client-id", getenv("TS_CLIENT_ID"), "workload identity federation client ID; key attributes may follow as a query string, for example ?preauthorized=true")
	fs.StringVar(&cfg.IDToken, "id-token", getenv("TS_ID_TOKEN"), "ID token to exchange for an auth key with -client-id")
	fs.StringVar(&cfg.IDTokenFile, "id-token-file", getenv("TSDNSPROXY_ID_TOKEN_FILE"), "file holding the ID token for -client-id, read at first login")
	fs.StringVar(&cfg.IDTokenAudience, "id-token-audience", getenv("TSDNSPROXY_ID_TOKEN_AUDIENCE"), "audience for a SPIFFE JWT-SVID; default api.tailscale.com/<client id>")
	fs.StringVar(&cfg.SPIFFEAgent, "spiffe-agent", getenv("TSDNSPROXY_SPIFFE_AGENT"), "SPIFFE Workload API address (TLS) to fetch a JWT-SVID for -client-id, for example spiffe-agent.example.svc:8443")
	fs.StringVar(&cfg.SPIFFEAgentCA, "spiffe-agent-ca", envOr(getenv, "TSDNSPROXY_SPIFFE_AGENT_CA", "/etc/agent-ca/ca.crt"), "CA bundle for -spiffe-agent")
	fs.StringVar(&cfg.SPIFFEAgentToken, "spiffe-agent-token", envOr(getenv, "TSDNSPROXY_SPIFFE_AGENT_TOKEN", "/var/run/secrets/tokens/agent-token"), "bearer token file (projected ServiceAccount token) for -spiffe-agent")
	fs.StringVar(&cfg.Hostname, "hostname", envOr(getenv, "TSDNSPROXY_HOSTNAME", "tsdnsproxy"), "hostname on the tailnet")
	fs.StringVar(&cfg.StateDir, "state-dir", envOr(getenv, "TSDNSPROXY_STATE_DIR", "/var/lib/tsdnsproxy"), "state directory")
	fs.StringVar(&cfg.State, "state", getenv("TSDNSPROXY_STATE"), "state store, for example kube:tsdnsproxy-state")
	fs.StringVar(&cfg.ControlURL, "control-url", getenv("TS_CONTROLURL"), "alternate control server URL")
	fs.StringVar(&cfg.AdvertiseTags, "advertise-tags", getenv("TSDNSPROXY_ADVERTISE_TAGS"), "comma-separated ACL tags")
	fs.StringVar(&cfg.OverrideDNS, "override-dns", getenv("TSDNSPROXY_OVERRIDE_DNS"), "comma-separated default DNS servers")
	fs.DurationVar(&cfg.CacheTTL, "cache-ttl", env.duration("cache-ttl", "TSDNSPROXY_CACHE_TTL", constants.DefaultCacheExpiry), "whois and grant cache TTL")
	fs.StringVar(&cfg.HTTPAddr, "http-addr", envOr(getenv, "TSDNSPROXY_HTTP_ADDR", ":8080"), "address for /health, /ready, and /metrics")
	fs.StringVar(&cfg.ListenAddrs, "listen-addrs", envOr(getenv, "TSDNSPROXY_LISTEN_ADDRS", "tailscale"), "comma-separated DNS listen addresses; svc:dns or svc:dns@5353 also hosts a Tailscale Service")
	fs.BoolVar(&cfg.AcceptRoutes, "accept-routes", env.bool("accept-routes", "TSDNSPROXY_ACCEPT_ROUTES"), "accept subnet routes")
	fs.StringVar(&cfg.Dial, "dial", envOr(getenv, "TSDNSPROXY_DIAL", "tailnet"), "default backend dial mode: tailnet or direct")
	fs.StringVar(&cfg.LogLevel, "log-level", envOr(getenv, "TSDNSPROXY_LOG_LEVEL", "info"), "log level: debug, info, warn, or error")
	fs.BoolVar(&cfg.LogQueries, "log-queries", env.bool("log-queries", "TSDNSPROXY_LOG_QUERIES"), "log every query at info with the caller, matched rule, cache state, and upstream")
	fs.StringVar(&cfg.CapName, "cap-name", envOr(getenv, "TSDNSPROXY_CAP_NAME", grants.DefaultCapName), "capability name for DNS grants")
	fs.StringVar(&cfg.RulesFile, "rules-file", getenv("TSDNSPROXY_RULES_FILE"), "JSON or HuJSON rules file")
	fs.BoolVar(&cfg.RulesOnly, "rules-only", env.bool("rules-only", "TSDNSPROXY_RULES_ONLY"), "ignore ACL grants and use only the rules file")
	fs.BoolVar(&cfg.RefuseUnmatched, "refuse-unmatched", env.bool("refuse-unmatched", "TSDNSPROXY_REFUSE_UNMATCHED"), "answer REFUSED for names that match no rule instead of forwarding")
	fs.IntVar(&cfg.MaxInflight, "max-inflight", env.int("max-inflight", "TSDNSPROXY_MAX_INFLIGHT", constants.WorkerPoolSize), "maximum queries handled at once")
	fs.IntVar(&cfg.MaxMessageBytes, "max-message-bytes", env.int("max-message-bytes", "TSDNSPROXY_MAX_MESSAGE_BYTES", constants.DNSMaxMessageSize), "maximum accepted DNS message size")
	fs.IntVar(&cfg.MaxUDPBytes, "max-udp-bytes", env.int("max-udp-bytes", "TSDNSPROXY_MAX_UDP_BYTES", constants.DefaultMaxUDP), "maximum UDP response size")
	fs.Float64Var(&cfg.RateLimit, "rate-limit", env.float("rate-limit", "TSDNSPROXY_RATE_LIMIT", 0), "queries per second per client, 0 disables")
	fs.IntVar(&cfg.RateBurst, "rate-burst", env.int("rate-burst", "TSDNSPROXY_RATE_BURST", 50), "per-client rate limit burst")
	fs.DurationVar(&cfg.QueryTimeout, "query-timeout", env.duration("query-timeout", "TSDNSPROXY_QUERY_TIMEOUT", constants.QueryTimeout), "timeout for one DNS query")
	fs.DurationVar(&cfg.UpstreamTimeout, "upstream-timeout", env.duration("upstream-timeout", "TSDNSPROXY_UPSTREAM_TIMEOUT", backend.DefaultTimeout), "timeout for one attempt against one upstream")
	fs.IntVar(&cfg.UpstreamRetries, "upstream-retries", env.int("upstream-retries", "TSDNSPROXY_UPSTREAM_RETRIES", backend.DefaultRetries), "extra passes over the upstreams after every upstream failed")
	fs.DurationVar(&cfg.ServeStale, "serve-stale", env.duration("serve-stale", "TSDNSPROXY_SERVE_STALE", constants.DefaultServeStale), "how long an expired answer may be served when upstream fails, 0 disables")
	fs.DurationVar(&cfg.ServeStaleClient, "serve-stale-client-timeout", env.duration("serve-stale-client-timeout", "TSDNSPROXY_SERVE_STALE_CLIENT_TIMEOUT", constants.DefaultServeStaleClientTimeout), "how long to wait on a refresh before serving the stale answer, 0 waits for the refresh")
	fs.BoolVar(&cfg.CachePrefetch, "cache-prefetch", env.bool("cache-prefetch", "TSDNSPROXY_CACHE_PREFETCH"), "refresh a cached answer in the background when a hit finds under 10% of its TTL left")
	fs.BoolVar(&cfg.DNSCache, "dns-cache", env.boolDefault("dns-cache", "TSDNSPROXY_DNS_CACHE", true), "cache DNS answers")
	fs.IntVar(&cfg.AnswerCacheSize, "cache-size", env.int("cache-size", "TSDNSPROXY_CACHE_SIZE", constants.DefaultAnswerCacheSize), "maximum cached DNS answers, 0 disables")
	fs.DurationVar(&cfg.AnswerMinTTL, "cache-min-ttl", env.duration("cache-min-ttl", "TSDNSPROXY_CACHE_MIN_TTL", constants.DefaultAnswerMinTTL), "shortest time to keep a cached DNS answer")
	fs.DurationVar(&cfg.AnswerMaxTTL, "cache-max-ttl", env.duration("cache-max-ttl", "TSDNSPROXY_CACHE_MAX_TTL", constants.DefaultAnswerMaxTTL), "longest time to keep a cached DNS answer")
	fs.StringVar(&cfg.UIAddr, "ui-addr", envOr(getenv, "TSDNSPROXY_UI_ADDR", ":80"), "tailnet address for the status UI; empty or - disables it")
	fs.IntVar(&cfg.UIHistory, "ui-history", env.int("ui-history", "TSDNSPROXY_UI_HISTORY", 1000), "recent DNS queries to keep; 0 disables the log")
	fs.StringVar(&cfg.UICap, "ui-cap", getenv("TSDNSPROXY_UI_CAP"), "capability required to open the UI; empty allows any identified tailnet peer")
	fs.StringVar(&cfg.UIAuditCap, "ui-audit-cap", getenv("TSDNSPROXY_UI_AUDIT_CAP"), "capability a direct viewer needs to see peers, queries, and access; empty means no direct viewer can")
	fs.IntVar(&cfg.MetricsRuleLimit, "metrics-rule-limit", env.int("metrics-rule-limit", "TSDNSPROXY_METRICS_RULE_LIMIT", constants.DefaultMetricsRuleLimit), "rule keys with their own metrics label; later keys are labeled other")
	fs.DurationVar(&cfg.MetricsCallerWindow, "metrics-caller-window", env.duration("metrics-caller-window", "TSDNSPROXY_METRICS_CALLER_WINDOW", constants.DefaultMetricsCallerWindow), "window for the distinct caller gauge")
	fs.StringVar(&cfg.UILocalAddr, "ui-local-addr", getenv("TSDNSPROXY_UI_LOCAL_ADDR"), "optional pod address for the status UI, for example 0.0.0.0:8081")
	fs.StringVar(&raw.proxyCIDRs, "ui-trusted-proxy-cidrs", getenv("TSDNSPROXY_UI_TRUSTED_PROXY_CIDRS"), "comma-separated CIDRs whose connections may forward UI identity headers")
	fs.StringVar(&raw.proxyTags, "ui-trusted-proxy-tags", getenv("TSDNSPROXY_UI_TRUSTED_PROXY_TAGS"), "comma-separated tags whose nodes may forward UI identity headers")
	fs.StringVar(&raw.userHeader, "ui-user-header", envOr(getenv, "TSDNSPROXY_UI_USER_HEADER", "Tailscale-User-Login"), "header with the proxied user login")
	fs.StringVar(&raw.nameHeader, "ui-name-header", envOr(getenv, "TSDNSPROXY_UI_NAME_HEADER", "Tailscale-User-Name"), "header with the proxied display name")
	fs.StringVar(&raw.groupsHeader, "ui-groups-header", envOr(getenv, "TSDNSPROXY_UI_GROUPS_HEADER", "X-Tailscale-Groups"), "header with comma-separated proxied groups")
	fs.StringVar(&raw.viewGroups, "ui-groups", getenv("TSDNSPROXY_UI_GROUPS"), "comma-separated groups allowed to open the UI")
	fs.StringVar(&raw.auditGroups, "ui-audit-groups", getenv("TSDNSPROXY_UI_AUDIT_GROUPS"), "comma-separated groups a proxied user needs to see peers, queries, and access; empty means no proxied user can")
}

// Validate checks the values that can be rejected before the process starts.
func (c Config) Validate() error {
	if c.AuthKey == "" && c.ClientID == "" {
		return fmt.Errorf("auth-key or client-id is required (set TS_AUTHKEY, or TS_CLIENT_ID with an ID token source)")
	}
	if err := grants.ValidateCapName(c.CapName); err != nil {
		return fmt.Errorf("cap-name: %w", err)
	}
	if _, err := backend.ParseDialMode(c.Dial); err != nil {
		return err
	}
	if c.CacheTTL <= 0 {
		return fmt.Errorf("cache-ttl must be positive")
	}
	if c.QueryTimeout <= 0 {
		return fmt.Errorf("query-timeout must be positive")
	}
	if err := backend.CheckTimeout(c.UpstreamTimeout); err != nil {
		return fmt.Errorf("upstream-timeout: %w", err)
	}
	if err := backend.CheckRetries(c.UpstreamRetries); err != nil {
		return fmt.Errorf("upstream-retries: %w", err)
	}
	if c.ServeStale < 0 || c.ServeStale > constants.MaxServeStale {
		return fmt.Errorf("serve-stale must be from 0 through %s", constants.MaxServeStale)
	}
	if c.ServeStaleClient < 0 {
		return fmt.Errorf("serve-stale-client-timeout must be zero or positive")
	}
	if c.MaxInflight < 1 {
		return fmt.Errorf("max-inflight must be at least 1")
	}
	if c.MaxMessageBytes < 12 || c.MaxMessageBytes > constants.DNSMaxMessageSize {
		return fmt.Errorf("max-message-bytes must be between 12 and %d", constants.DNSMaxMessageSize)
	}
	if c.MaxUDPBytes < 512 || c.MaxUDPBytes > constants.DNSMaxMessageSize {
		return fmt.Errorf("max-udp-bytes must be between 512 and %d", constants.DNSMaxMessageSize)
	}
	if c.RateLimit < 0 {
		return fmt.Errorf("rate-limit must be zero or positive")
	}
	if c.RateBurst < 1 {
		return fmt.Errorf("rate-burst must be at least 1")
	}
	if c.AnswerCacheSize < 0 {
		return fmt.Errorf("cache-size must be zero or positive")
	}
	if c.AnswerMinTTL < 0 {
		return fmt.Errorf("cache-min-ttl must be zero or positive")
	}
	if c.AnswerMaxTTL <= 0 {
		return fmt.Errorf("cache-max-ttl must be positive")
	}
	if c.AnswerMinTTL > c.AnswerMaxTTL {
		return fmt.Errorf("cache-min-ttl must not exceed cache-max-ttl")
	}
	if c.MetricsRuleLimit < 1 {
		return fmt.Errorf("metrics-rule-limit must be at least 1")
	}
	if c.MetricsCallerWindow <= 0 {
		return fmt.Errorf("metrics-caller-window must be positive")
	}
	if c.UIHistory < 0 {
		return fmt.Errorf("ui-history must be zero or positive")
	}
	if c.UIAddr != "" {
		if _, err := net.ResolveTCPAddr("tcp", c.UIAddr); err != nil {
			return fmt.Errorf("ui-addr: %w", err)
		}
	}
	if c.UILocalAddr != "" {
		if _, err := net.ResolveTCPAddr("tcp", c.UILocalAddr); err != nil {
			return fmt.Errorf("ui-local-addr: %w", err)
		}
		if len(c.UITrustedProxyCIDRs) == 0 {
			return fmt.Errorf("ui-local-addr requires ui-trusted-proxy-cidrs")
		}
	}
	if err := validHeaderName("ui-user-header", c.UIUserHeader); err != nil {
		return err
	}
	if err := validHeaderName("ui-name-header", c.UINameHeader); err != nil {
		return err
	}
	if err := validHeaderName("ui-groups-header", c.UIGroupsHeader); err != nil {
		return err
	}
	if err := validList("ui-trusted-proxy-tags", c.UITrustedProxyTags); err != nil {
		return err
	}
	if err := validList("ui-groups", c.UIGroups); err != nil {
		return err
	}
	if err := validList("ui-audit-groups", c.UIAuditGroups); err != nil {
		return err
	}
	if _, err := ServiceListeners(c.ListenAddrs); err != nil {
		return fmt.Errorf("listen-addrs: %w", err)
	}
	if _, err := ParseLogLevel(c.LogLevel); err != nil {
		return err
	}
	if c.HTTPAddr != "" {
		if _, err := net.ResolveTCPAddr("tcp", c.HTTPAddr); err != nil {
			return fmt.Errorf("http-addr: %w", err)
		}
	}
	if c.RulesOnly && c.RulesFile == "" {
		return fmt.Errorf("rules-only requires rules-file")
	}
	if err := c.validateIdentity(); err != nil {
		return err
	}
	return nil
}

// validateIdentity checks the workload identity federation settings: one
// token source at most, and a client ID whenever a token source is set.
func (c Config) validateIdentity() error {
	sources := 0
	for _, v := range []string{c.IDToken, c.IDTokenFile, c.SPIFFEAgent} {
		if v != "" {
			sources++
		}
	}
	if sources > 1 {
		return fmt.Errorf("set only one of id-token, id-token-file, and spiffe-agent")
	}
	if sources == 1 && c.ClientID == "" {
		return fmt.Errorf("id-token, id-token-file, and spiffe-agent require client-id")
	}
	if c.ClientID != "" && sources == 0 {
		return fmt.Errorf("client-id requires id-token, id-token-file, or spiffe-agent")
	}
	if c.ClientID != "" && c.AuthKey != "" {
		return fmt.Errorf("set auth-key or client-id, not both")
	}
	if c.IDTokenAudience != "" && c.SPIFFEAgent == "" {
		return fmt.Errorf("id-token-audience requires spiffe-agent")
	}
	return nil
}

// ClientIDBase is the client ID without the optional key attribute query
// string.
func (c Config) ClientIDBase() string {
	id, _, _ := strings.Cut(c.ClientID, "?")
	return id
}

// Audience is the JWT-SVID audience requested from the SPIFFE agent. Tailscale
// expects api.tailscale.com/<client id> unless the federated identity says
// otherwise.
func (c Config) Audience() string {
	if c.IDTokenAudience != "" {
		return c.IDTokenAudience
	}
	return "api.tailscale.com/" + c.ClientIDBase()
}

// ParseLogLevel accepts debug, info, warn, and error.
func ParseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("log level %q is not debug, info, warn, or error", raw)
	}
}

func parsePrefixes(raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	seen := map[netip.Prefix]struct{}{}
	for _, part := range strings.Split(raw, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		p, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, fmt.Errorf("ui-trusted-proxy-cidrs %q: %w", item, err)
		}
		p = p.Masked()
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out, nil
}

func splitList(raw string) []string {
	var out []string
	seen := map[string]struct{}{}
	for _, part := range strings.Split(raw, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

func validHeaderName(flagName, name string) error {
	if name == "" {
		return fmt.Errorf("%s is empty", flagName)
	}
	if len(name) > 128 || !tokenString(name) {
		return fmt.Errorf("%s %q is not a header name", flagName, name)
	}
	return nil
}

func validList(flagName string, items []string) error {
	for _, item := range items {
		if len(item) > 128 || strings.ContainsAny(item, " \t\r\n") {
			return fmt.Errorf("%s entry %q is invalid", flagName, item)
		}
	}
	return nil
}

func tokenString(name string) bool {
	for _, r := range name {
		if r <= ' ' || r >= 127 || r == ':' {
			return false
		}
	}
	return true
}

func envOr(getenv func(string) string, key, fallback string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return fallback
}

// envParser reads typed environment defaults for flags. A value that does
// not parse is recorded against its flag, and Parse reports it unless the
// flag was also set on the command line.
type envParser struct {
	getenv func(string) string
	errs   map[string]error
}

func (e *envParser) fail(flagName, key, raw string, err error) {
	e.errs[flagName] = fmt.Errorf("%s=%q is not valid for -%s: %w", key, raw, flagName, err)
}

func (e *envParser) bool(flagName, key string) bool {
	return e.boolDefault(flagName, key, false)
}

func (e *envParser) boolDefault(flagName, key string, fallback bool) bool {
	raw := strings.TrimSpace(e.getenv(key))
	switch strings.ToLower(raw) {
	case "":
		return fallback
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		e.fail(flagName, key, raw, errors.New("want true or false"))
		return fallback
	}
}

func (e *envParser) duration(flagName, key string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(e.getenv(key))
	if raw == "" {
		return fallback
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		e.fail(flagName, key, raw, err)
		return fallback
	}
	return d
}

func (e *envParser) int(flagName, key string, fallback int) int {
	raw := strings.TrimSpace(e.getenv(key))
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		e.fail(flagName, key, raw, errors.New("want a whole number"))
		return fallback
	}
	return n
}

func (e *envParser) float(flagName, key string, fallback float64) float64 {
	raw := strings.TrimSpace(e.getenv(key))
	if raw == "" {
		return fallback
	}
	n, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		e.fail(flagName, key, raw, errors.New("want a number"))
		return fallback
	}
	return n
}

// err reports the remaining bad values in flag name order.
func (e *envParser) err() error {
	names := make([]string, 0, len(e.errs))
	for name := range e.errs {
		names = append(names, name)
	}
	sort.Strings(names)
	errs := make([]error, 0, len(names))
	for _, name := range names {
		errs = append(errs, e.errs[name])
	}
	return errors.Join(errs...)
}

// ServiceListener is one Tailscale Service named in -listen-addrs. Name is
// "svc:<label>". Port is the TCP port advertised to the tailnet.
type ServiceListener struct {
	Name string
	Port uint16
}

// ParseServiceListener reads one -listen-addrs entry. ok is false when the
// entry is not a Service. "service:" is accepted as "svc:", and a trailing
// @port replaces TCP port 53.
func ParseServiceListener(entry string) (svc ServiceListener, ok bool, err error) {
	entry = strings.TrimSpace(entry)
	var label string
	switch {
	case strings.HasPrefix(entry, "svc:"):
		label = entry[len("svc:"):]
	case strings.HasPrefix(entry, "service:"):
		label = entry[len("service:"):]
	default:
		return ServiceListener{}, false, nil
	}
	name := "svc:" + strings.TrimSpace(label)
	port := uint16(constants.DNSDefaultPort)
	if at := strings.LastIndex(name, "@"); at >= 0 {
		portStr := name[at+1:]
		name = name[:at]
		p, perr := strconv.Atoi(portStr)
		if perr != nil || p <= 0 || p > 65535 {
			return ServiceListener{}, true, fmt.Errorf("service %q has invalid port %q", entry, portStr)
		}
		port = uint16(p)
	}
	if verr := tailcfg.ServiceName(name).Validate(); verr != nil {
		return ServiceListener{}, true, fmt.Errorf("service %q: %w", entry, verr)
	}
	return ServiceListener{Name: name, Port: port}, true, nil
}

// ServiceListeners returns the Services named in a -listen-addrs value.
func ServiceListeners(listenAddrs string) ([]ServiceListener, error) {
	var out []ServiceListener
	for _, entry := range strings.Split(listenAddrs, ",") {
		svc, ok, err := ParseServiceListener(entry)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, svc)
		}
	}
	return out, nil
}
