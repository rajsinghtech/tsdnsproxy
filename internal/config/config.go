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
	"golang.org/x/net/http/httpguts"
	"tailscale.com/tailcfg"
)

// Config is the process configuration.
type Config struct {
	AuthKey               string
	ClientID              string
	IDToken               string
	IDTokenFile           string
	IDTokenAudience       string
	SPIFFEAgent           string
	SPIFFEAgentCA         string
	SPIFFEAgentToken      string
	Hostname              string
	StateDir              string
	State                 string
	ControlURL            string
	AdvertiseTags         string
	OverrideDNS           string
	PeerCacheTTL          time.Duration
	HTTPAddr              string
	ListenAddrs           string
	LogLevel              string
	LogQueries            bool
	CapName               string
	RulesFile             string
	Grants                bool
	Unmatched             string
	MaxInflight           int
	MaxUDPBytes           int
	RateLimit             float64
	RateBurst             int
	UpstreamTimeout       time.Duration
	UpstreamRetries       int
	ServeStale            time.Duration
	AnswerCacheSize       int
	AnswerMinTTL          time.Duration
	AnswerMaxTTL          time.Duration
	UIAddr                string
	UIHistory             int
	UIViewers             []string
	UIAuditors            []string
	UITrustedProxyTags    []string
	UITrustedProxyCIDRs   []netip.Prefix
	UIProxyLoginHeader    string
	UIProxyNameHeader     string
	UIProxyGroupsHeader   string
	PeerAPIACL            string
	LastGoodPerRule       bool
	RefuseDefaultUpstream bool
	UnknownEnv            string
	LogUnmatched          time.Duration
	RefusalLogInterval    time.Duration
	MetricsRuleLimit      int

	UpstreamBudget   time.Duration
	FailoverOnRCode  bool
	TranslateSOA     bool
	ValidateReplies  bool
	RequireWhois     bool
	DetachWhois      bool
	NormalizeQueries bool
	DetachCacheLoad  bool
}

// proxyHeaderPresets maps -ui-proxy-headers to the login, name, and groups
// header names a trusted proxy sends.
var proxyHeaderPresets = map[string][3]string{
	"tailscale": {"Tailscale-User-Login", "Tailscale-User-Name", "X-Tailscale-Groups"},
	"caddy":     {"X-Tailscale-Login", "X-Tailscale-Name", "X-Tailscale-Groups"},
}

// Values of -unmatched.
const (
	UnmatchedForward = "forward"
	UnmatchedRefuse  = "refuse"
)

// RefuseUnmatched reports whether names that match no rule get REFUSED.
func (c Config) RefuseUnmatched() bool {
	return c.Unmatched == UnmatchedRefuse
}

// Parse reads args as flags. Environment variables supply the defaults.
// getenv may be nil, in which case every variable is unset.
func Parse(args []string, getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	if err := helpArg(args); err != nil {
		return Config{}, err
	}
	if err := removedFlagArg(args); err != nil {
		return Config{}, err
	}
	if err := removedEnv(getenv); err != nil {
		return Config{}, err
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
	cfg.normalizeExtra()
	cfg.CapName = strings.TrimSpace(cfg.CapName)
	cfg.Unmatched = strings.ToLower(strings.TrimSpace(cfg.Unmatched))
	cfg.UIViewers = splitList(raw.viewers)
	cfg.UIAuditors = splitList(raw.auditors)
	cidrs, tags, err := parseTrustedProxies(raw.trustedProxies)
	if err != nil {
		return Config{}, err
	}
	cfg.UITrustedProxyCIDRs = cidrs
	cfg.UITrustedProxyTags = tags
	if err := cfg.applyProxyHeaders(raw.proxyHeaders); err != nil {
		return Config{}, err
	}
	if cfg.UIAddr == "-" {
		cfg.UIAddr = ""
	}
	fs.Visit(func(f *flag.Flag) {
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
	viewers, auditors, trustedProxies, proxyHeaders string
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
	fs.DurationVar(&cfg.PeerCacheTTL, "peer-cache-ttl", env.duration("peer-cache-ttl", "TSDNSPROXY_PEER_CACHE_TTL", constants.DefaultCacheExpiry), "whois and grant cache TTL")
	fs.StringVar(&cfg.HTTPAddr, "http-addr", envOr(getenv, "TSDNSPROXY_HTTP_ADDR", ":8080"), "address for /health, /ready, and /metrics")
	fs.StringVar(&cfg.ListenAddrs, "listen-addrs", envOr(getenv, "TSDNSPROXY_LISTEN_ADDRS", "tailscale"), "comma-separated DNS listen addresses; svc:dns or svc:dns@5353 also hosts a Tailscale Service")
	fs.StringVar(&cfg.LogLevel, "log-level", envOr(getenv, "TSDNSPROXY_LOG_LEVEL", "info"), "log level: debug, info, warn, or error")
	fs.BoolVar(&cfg.LogQueries, "log-queries", env.bool("log-queries", "TSDNSPROXY_LOG_QUERIES"), "log every query at info with the caller, matched rule, cache state, and upstream")
	fs.StringVar(&cfg.CapName, "cap-name", envOr(getenv, "TSDNSPROXY_CAP_NAME", grants.DefaultCapName), "capability name for DNS grants")
	fs.StringVar(&cfg.RulesFile, "rules-file", getenv("TSDNSPROXY_RULES_FILE"), "JSON or HuJSON rules file")
	fs.BoolVar(&cfg.Grants, "grants", env.boolDefault("grants", "TSDNSPROXY_GRANTS", true), "read DNS rules from ACL grants; false uses only the rules file")
	fs.StringVar(&cfg.Unmatched, "unmatched", envOr(getenv, "TSDNSPROXY_UNMATCHED", UnmatchedForward), "names that match no rule: forward to the default upstreams, or refuse")
	fs.IntVar(&cfg.MaxInflight, "max-inflight", env.int("max-inflight", "TSDNSPROXY_MAX_INFLIGHT", constants.WorkerPoolSize), "maximum queries handled at once")
	fs.IntVar(&cfg.MaxUDPBytes, "max-udp-bytes", env.int("max-udp-bytes", "TSDNSPROXY_MAX_UDP_BYTES", constants.DefaultMaxUDP), "maximum UDP response size")
	fs.Float64Var(&cfg.RateLimit, "rate-limit", env.float("rate-limit", "TSDNSPROXY_RATE_LIMIT", 0), "queries per second per client, 0 disables")
	fs.IntVar(&cfg.RateBurst, "rate-burst", env.int("rate-burst", "TSDNSPROXY_RATE_BURST", 50), "per-client rate limit burst")
	fs.DurationVar(&cfg.UpstreamTimeout, "upstream-timeout", env.duration("upstream-timeout", "TSDNSPROXY_UPSTREAM_TIMEOUT", backend.DefaultTimeout), "timeout for one attempt against one upstream")
	fs.IntVar(&cfg.UpstreamRetries, "upstream-retries", env.int("upstream-retries", "TSDNSPROXY_UPSTREAM_RETRIES", backend.DefaultRetries), "extra passes over the upstreams after every upstream failed")
	fs.DurationVar(&cfg.ServeStale, "serve-stale", env.duration("serve-stale", "TSDNSPROXY_SERVE_STALE", constants.DefaultServeStale), "how long an expired answer may be served when upstream fails, 0 disables")
	fs.IntVar(&cfg.AnswerCacheSize, "cache-size", env.int("cache-size", "TSDNSPROXY_CACHE_SIZE", constants.DefaultAnswerCacheSize), "maximum cached DNS answers, 0 disables")
	fs.DurationVar(&cfg.AnswerMinTTL, "cache-min-ttl", env.duration("cache-min-ttl", "TSDNSPROXY_CACHE_MIN_TTL", constants.DefaultAnswerMinTTL), "shortest time to keep a cached DNS answer")
	fs.DurationVar(&cfg.AnswerMaxTTL, "cache-max-ttl", env.duration("cache-max-ttl", "TSDNSPROXY_CACHE_MAX_TTL", constants.DefaultAnswerMaxTTL), "longest time to keep a cached DNS answer")
	fs.StringVar(&cfg.UIAddr, "ui-addr", envOr(getenv, "TSDNSPROXY_UI_ADDR", ":80"), "tailnet address for the status UI; empty or - disables it")
	fs.StringVar(&raw.viewers, "ui-viewers", getenv("TSDNSPROXY_UI_VIEWERS"), "comma-separated capabilities (containing /) and groups allowed to open the UI; empty allows any identified viewer")
	fs.StringVar(&raw.auditors, "ui-auditors", getenv("TSDNSPROXY_UI_AUDITORS"), "comma-separated capabilities and groups allowed to see recent queries and look up any peer; empty allows nobody")
	fs.StringVar(&raw.trustedProxies, "ui-trusted-proxies", getenv("TSDNSPROXY_UI_TRUSTED_PROXIES"), "comma-separated CIDRs and tag: names whose connections may forward UI identity headers; CIDRs also reach the UI on -http-addr")
	fs.StringVar(&raw.proxyHeaders, "ui-proxy-headers", envOr(getenv, "TSDNSPROXY_UI_PROXY_HEADERS", "tailscale"), "identity header names a trusted proxy sends: tailscale (Tailscale-User-Login) or caddy (X-Tailscale-Login)")
	fs.StringVar(&cfg.UIProxyLoginHeader, "ui-proxy-login-header", getenv("TSDNSPROXY_UI_PROXY_LOGIN_HEADER"), "login header from a trusted proxy; overrides -ui-proxy-headers")
	fs.StringVar(&cfg.UIProxyNameHeader, "ui-proxy-name-header", getenv("TSDNSPROXY_UI_PROXY_NAME_HEADER"), "display name header from a trusted proxy; overrides -ui-proxy-headers")
	fs.StringVar(&cfg.UIProxyGroupsHeader, "ui-proxy-groups-header", getenv("TSDNSPROXY_UI_PROXY_GROUPS_HEADER"), "comma-separated groups header from a trusted proxy; overrides -ui-proxy-headers")
	fs.IntVar(&cfg.UIHistory, "ui-history", env.int("ui-history", "TSDNSPROXY_UI_HISTORY", 1000), "recent DNS queries to keep; 0 disables the log")
	fs.IntVar(&cfg.MetricsRuleLimit, "metrics-rule-limit", env.int("metrics-rule-limit", "TSDNSPROXY_METRICS_RULE_LIMIT", constants.DefaultMetricsRuleLimit), "rule keys with their own metrics label; later keys are labeled other")
	fs.DurationVar(&cfg.UpstreamBudget, "upstream-budget", env.duration("upstream-budget", "TSDNSPROXY_UPSTREAM_BUDGET", 0), "cap on the total time one query spends on upstreams, 0 disables")
	fs.BoolVar(&cfg.FailoverOnRCode, "failover-on-rcode", env.bool("failover-on-rcode", "TSDNSPROXY_FAILOVER_ON_RCODE"), "try the next upstream after a SERVFAIL or REFUSED reply")
	fs.BoolVar(&cfg.TranslateSOA, "translate-soa", env.bool("translate-soa", "TSDNSPROXY_TRANSLATE_SOA"), "add a synthetic SOA to an answer that translation left empty, so it can be cached")
	fs.BoolVar(&cfg.ValidateReplies, "validate-replies", env.bool("validate-replies", "TSDNSPROXY_VALIDATE_REPLIES"), "use a random ID per upstream query and accept only replies for the name asked")
	fs.BoolVar(&cfg.RequireWhois, "require-whois", env.bool("require-whois", "TSDNSPROXY_REQUIRE_WHOIS"), "answer SERVFAIL when the whois lookup for a tailnet client fails")
	fs.BoolVar(&cfg.DetachWhois, "detach-whois", env.bool("detach-whois", "TSDNSPROXY_DETACH_WHOIS"), "run a shared whois lookup independently of the client that started it")
	fs.BoolVar(&cfg.NormalizeQueries, "normalize-queries", env.bool("normalize-queries", "TSDNSPROXY_NORMALIZE_QUERIES"), "send upstream a query with RD set, its own EDNS record, and the standard opcode")
	fs.BoolVar(&cfg.DetachCacheLoad, "detach-cache-load", env.bool("detach-cache-load", "TSDNSPROXY_DETACH_CACHE_LOAD"), "run a shared answer cache load independently of the client that started it")
	registerExtraFlags(fs, cfg, getenv, env)
}

// Validate checks the values that can be rejected before the process starts.
func (c Config) Validate() error {
	if c.AuthKey == "" && c.ClientID == "" {
		return fmt.Errorf("auth-key or client-id is required (set TS_AUTHKEY, or TS_CLIENT_ID with an ID token source)")
	}
	if err := grants.ValidateCapName(c.CapName); err != nil {
		return fmt.Errorf("cap-name: %w", err)
	}
	if c.PeerCacheTTL <= 0 {
		return fmt.Errorf("peer-cache-ttl must be positive")
	}
	if err := backend.CheckTimeout(c.UpstreamTimeout); err != nil {
		return fmt.Errorf("upstream-timeout: %w", err)
	}
	if err := backend.CheckRetries(c.UpstreamRetries); err != nil {
		return fmt.Errorf("upstream-retries: %w", err)
	}
	if c.UpstreamBudget != 0 && (c.UpstreamBudget < backend.MinTimeout || c.UpstreamBudget > constants.MaxQueryTimeout) {
		return fmt.Errorf("upstream-budget must be 0 or from %s through %s", backend.MinTimeout, constants.MaxQueryTimeout)
	}
	if c.ServeStale < 0 || c.ServeStale > constants.MaxServeStale {
		return fmt.Errorf("serve-stale must be from 0 through %s", constants.MaxServeStale)
	}
	if c.MaxInflight < 1 {
		return fmt.Errorf("max-inflight must be at least 1")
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
	if c.UIHistory < 0 {
		return fmt.Errorf("ui-history must be zero or positive")
	}
	if c.UIAddr != "" {
		if _, err := net.ResolveTCPAddr("tcp", c.UIAddr); err != nil {
			return fmt.Errorf("ui-addr: %w", err)
		}
	}
	if err := validAccess("ui-viewers", c.UIViewers); err != nil {
		return err
	}
	if err := validAccess("ui-auditors", c.UIAuditors); err != nil {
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
	if !c.Grants && c.RulesFile == "" {
		return fmt.Errorf("grants=false requires rules-file")
	}
	if c.Unmatched != UnmatchedForward && c.Unmatched != UnmatchedRefuse {
		return fmt.Errorf("unmatched %q is not forward or refuse", c.Unmatched)
	}
	if err := c.validateExtra(); err != nil {
		return err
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

// parseTrustedProxies splits -ui-trusted-proxies into prefixes and tags.
func parseTrustedProxies(raw string) ([]netip.Prefix, []string, error) {
	var cidrs []netip.Prefix
	var tags []string
	seen := map[netip.Prefix]struct{}{}
	for _, item := range splitList(raw) {
		if strings.HasPrefix(item, "tag:") {
			if len(item) == len("tag:") || len(item) > 128 || strings.ContainsAny(item, " \t\r\n") {
				return nil, nil, fmt.Errorf("ui-trusted-proxies tag %q is invalid", item)
			}
			tags = append(tags, item)
			continue
		}
		p, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, nil, fmt.Errorf("ui-trusted-proxies %q is not a CIDR or a tag: name", item)
		}
		p = p.Masked()
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		cidrs = append(cidrs, p)
	}
	return cidrs, tags, nil
}

// applyProxyHeaders fills the proxy identity header names left empty from
// the -ui-proxy-headers preset and checks every name.
func (c *Config) applyProxyHeaders(preset string) error {
	names, ok := proxyHeaderPresets[strings.ToLower(strings.TrimSpace(preset))]
	if !ok {
		return fmt.Errorf("ui-proxy-headers %q is not tailscale or caddy", preset)
	}
	for i, h := range []struct {
		flag  string
		value *string
	}{
		{"ui-proxy-login-header", &c.UIProxyLoginHeader},
		{"ui-proxy-name-header", &c.UIProxyNameHeader},
		{"ui-proxy-groups-header", &c.UIProxyGroupsHeader},
	} {
		*h.value = strings.TrimSpace(*h.value)
		if *h.value == "" {
			*h.value = names[i]
		}
		if !httpguts.ValidHeaderFieldName(*h.value) {
			return fmt.Errorf("%s %q is not a valid header name", h.flag, *h.value)
		}
	}
	return nil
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

// validAccess checks -ui-viewers or -ui-auditors. An entry containing "/"
// must be a capability name.
func validAccess(flagName string, items []string) error {
	for _, item := range items {
		if len(item) > 128 || strings.ContainsAny(item, " \t\r\n") {
			return fmt.Errorf("%s entry %q is invalid", flagName, item)
		}
		if strings.Contains(item, "/") {
			if err := grants.ValidateCapName(item); err != nil {
				return fmt.Errorf("%s entry %q: %w", flagName, item, err)
			}
		}
	}
	return nil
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
