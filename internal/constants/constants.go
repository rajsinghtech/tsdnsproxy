package constants

import "time"

// DNS protocol constants
const (
	DNSMinMessageSize = 12 // DNS header size
	DNSMaxMessageSize = 65535
	DNSDefaultPort    = 53
	// DefaultMaxUDP is the largest UDP response unless configured. It stays
	// under a typical internet MTU once IP and UDP headers are counted.
	DefaultMaxUDP = 1232
)

// Server configuration
const (
	WorkerPoolSize = 100
	// QueryTimeout bounds a query when the upstream budget cannot be derived.
	QueryTimeout = 10 * time.Second
	// MinQueryTimeout and MaxQueryTimeout clamp the derived per-query deadline.
	MinQueryTimeout = time.Second
	MaxQueryTimeout = 30 * time.Second
	// DefaultUpstreamBudget caps the time one query spends on upstreams.
	// It stays under the 10 seconds Tailscale's resolver waits.
	DefaultUpstreamBudget = 8 * time.Second
	// DefaultRateLimit bounds queries per second per client.
	DefaultRateLimit = 500
	// TCPConnectionLifetime bounds one client TCP connection.
	TCPConnectionLifetime  = 30 * time.Second
	TCPConnectionTimeout   = 10 * time.Second
	UDPReadTimeout         = 100 * time.Millisecond
	HandlerShutdownTimeout = 5 * time.Second
)

// Startup and retry configuration
const (
	StartupMaxRetries     = 5
	TailnetMaxRetries     = 30
	TailnetRetryDelay     = time.Second
	DefaultCacheExpiry    = time.Minute
	HealthShutdownTimeout = 5 * time.Second
	// DefaultAnswerCacheSize is the number of DNS responses kept in memory.
	DefaultAnswerCacheSize = 4096
	// DefaultAnswerMinTTL is the shortest time a cached response is kept.
	DefaultAnswerMinTTL = 5 * time.Second
	// DefaultAnswerMaxTTL is the longest time a cached response is kept.
	DefaultAnswerMaxTTL = time.Hour
	// ServfailAnswerTTL is how long a server failure is remembered.
	ServfailAnswerTTL = 5 * time.Second
	// DefaultServeStale is how long an expired answer may be served while upstream fails.
	DefaultServeStale = time.Hour
	// MaxServeStale bounds -serve-stale. RFC 8767 suggests one to three days.
	MaxServeStale = 7 * 24 * time.Hour
	// DefaultServeStaleClientTimeout is how long a query waits on a refresh
	// before the stale answer is returned. RFC 8767 suggests 1.8 seconds.
	DefaultServeStaleClientTimeout = 1800 * time.Millisecond
)

// Backend configuration
const (
	BackendMaxBackoffSeconds = 300
	BackendCleanupInterval   = 10 * time.Second
)

// Metrics configuration
const (
	// DefaultMetricsRuleLimit is the number of rule keys given their own label value.
	DefaultMetricsRuleLimit = 100
	// DefaultMetricsCallerWindow is how long a client address counts as a caller.
	DefaultMetricsCallerWindow = 5 * time.Minute
	// MetricsCallerLimit caps the addresses held for the caller gauge.
	MetricsCallerLimit = 10000
	// DefaultMetricsUnmatchedSuffixLimit is the number of unmatched name
	// suffixes given their own label value.
	DefaultMetricsUnmatchedSuffixLimit = 64
	// TailnetMetricsCacheTTL is how long a tailnet status read is reused
	// across scrapes.
	TailnetMetricsCacheTTL = 10 * time.Second
	// TailnetMetricsTimeout bounds one tailnet status read during a scrape.
	TailnetMetricsTimeout = 2 * time.Second
	// UnmatchedTrackerLimit caps the names and suffixes kept for /api/unmatched.
	UnmatchedTrackerLimit = 256
	// WhoisNegativeTTL is how long a failed whois for an address outside
	// the tailnet ranges is remembered.
	WhoisNegativeTTL = 30 * time.Second
)
