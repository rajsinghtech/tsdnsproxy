// Package metrics records DNS proxy counters and latency.
package metrics

import (
	"net/http"
	"net/netip"
	"runtime"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rajsinghtech/tsdnsproxy/internal/constants"
)

// Metrics is a private Prometheus registry for one process.
type Metrics struct {
	reg          *prometheus.Registry
	queries      *prometheus.CounterVec
	latency      *prometheus.HistogramVec
	upstreamErrs *prometheus.CounterVec
	translations prometheus.Counter
	inflight     prometheus.Gauge
	refused      prometheus.Counter
	dropped      *prometheus.CounterVec
	cacheHits    prometheus.Counter
	cacheHitKind *prometheus.CounterVec
	cacheMisses  prometheus.Counter
	cacheEvicts  prometheus.Counter
	cacheStale   prometheus.Counter
	parseErrs    *prometheus.CounterVec

	buildInfo   *prometheus.GaugeVec
	configInfo  *prometheus.GaugeVec
	maxInflight prometheus.Gauge

	whoisLookups  *prometheus.CounterVec
	whoisDuration prometheus.Histogram
	grantFallback *prometheus.CounterVec

	suffixes  *cappedLabels
	unmatched *prometheus.CounterVec

	rules            *ruleLabels
	callers          *callerSet
	ruleHits         *prometheus.CounterVec
	ruleNXDomain     *prometheus.CounterVec
	ruleResponses    *prometheus.CounterVec
	ruleUpstreamErrs *prometheus.CounterVec
	ruleUpstreamDur  *prometheus.HistogramVec

	extra extraMetrics
}

// Options bounds the per-rule and caller metrics. Zero values use the defaults.
type Options struct {
	// RuleLimit is the number of distinct rule keys that get their own
	// label value. Further keys are labeled RuleOther.
	RuleLimit int
	// CallerWindow is how long a client address counts toward tsdnsproxy_callers.
	CallerWindow time.Duration
	// UnmatchedSuffixLimit is the number of distinct suffixes that get their
	// own label value on tsdnsproxy_unmatched_suffix_queries_total. Further
	// suffixes are labeled SuffixOther.
	UnmatchedSuffixLimit int
	// Version is reported on tsdnsproxy_build_info. Empty means "dev".
	Version string
}

// New registers the proxy metrics.
func New(opts Options) *Metrics {
	if opts.RuleLimit <= 0 {
		opts.RuleLimit = constants.DefaultMetricsRuleLimit
	}
	if opts.CallerWindow <= 0 {
		opts.CallerWindow = constants.DefaultMetricsCallerWindow
	}
	if opts.UnmatchedSuffixLimit <= 0 {
		opts.UnmatchedSuffixLimit = constants.DefaultMetricsUnmatchedSuffixLimit
	}
	if opts.Version == "" {
		opts.Version = "dev"
	}
	reg := prometheus.NewRegistry()
	ruleLabelNames := []string{"rule", "kind"}
	m := &Metrics{
		reg:      reg,
		rules:    newRuleLabels(opts.RuleLimit),
		suffixes: newCappedLabels(opts.UnmatchedSuffixLimit),
		callers:  newCallerSet(opts.CallerWindow, constants.MetricsCallerLimit),
		ruleHits: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tsdnsproxy_rule_hits_total",
			Help: "Queries answered under each rule. rule is the configured key, default when nothing matched, or other past the rule limit.",
		}, ruleLabelNames),
		ruleNXDomain: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tsdnsproxy_rule_nxdomain_total",
			Help: "NXDOMAIN answers under each rule.",
		}, ruleLabelNames),
		ruleResponses: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tsdnsproxy_rule_responses_total",
			Help: "Answers under each rule by rcode: NOERROR, NXDOMAIN, SERVFAIL, REFUSED, FORMERR, or OTHER.",
		}, []string{"rule", "kind", "rcode"}),
		unmatched: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tsdnsproxy_unmatched_suffix_queries_total",
			Help: "Queries that matched no rule, by the last two labels of the name, qtype, and rcode. suffix is other past the suffix limit.",
		}, []string{"suffix", "qtype", "rcode"}),
		ruleUpstreamErrs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tsdnsproxy_rule_upstream_errors_total",
			Help: "Upstream asks under each rule where every upstream failed.",
		}, ruleLabelNames),
		ruleUpstreamDur: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "tsdnsproxy_rule_upstream_duration_seconds",
			Help:    "Time for one upstream ask under each rule, including failures.",
			Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
		}, ruleLabelNames),
		queries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tsdnsproxy_queries_total",
			Help: "DNS queries by protocol, type, and result.",
		}, []string{"proto", "qtype", "rcode"}),
		latency: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "tsdnsproxy_query_duration_seconds",
			Help:    "Time to answer a DNS query.",
			Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
		}, []string{"proto"}),
		upstreamErrs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tsdnsproxy_upstream_errors_total",
			Help: "Failed queries to an upstream DNS server, by dial_mode (tailnet or direct) and reason.",
		}, []string{"upstream", "dial_mode", "reason"}),
		translations: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tsdnsproxy_translations_total",
			Help: "Answers rewritten to a 4via6 address or an encoded-name AAAA.",
		}),
		inflight: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "tsdnsproxy_inflight",
			Help: "Queries being handled.",
		}),
		refused: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tsdnsproxy_refused_total",
			Help: "Queries refused by the rate limit.",
		}),
		dropped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tsdnsproxy_dropped_total",
			Help: "Queries dropped or not answered as sent, by proto (udp, tcp, peerapi) and reason (worker_pool_full, udp_fit_error, write_error, panic).",
		}, []string{"proto", "reason"}),
		cacheHits: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tsdnsproxy_cache_hits_total",
			Help: "DNS answers served from the response cache.",
		}),
		cacheHitKind: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tsdnsproxy_cache_hits_by_kind_total",
			Help: "DNS answers served from the response cache, by kind: positive, negative (NXDOMAIN or no data), or servfail.",
		}, []string{"kind"}),
		cacheMisses: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tsdnsproxy_cache_misses_total",
			Help: "DNS answers that were not in the response cache.",
		}),
		cacheEvicts: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tsdnsproxy_cache_evictions_total",
			Help: "DNS answers removed to stay within the cache size.",
		}),
		cacheStale: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tsdnsproxy_cache_stale_total",
			Help: "Expired DNS answers served because a refresh failed or was slow.",
		}),
		buildInfo: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "tsdnsproxy_build_info",
			Help: "Build version and Go version. The value is always 1.",
		}, []string{"version", "go_version"}),
		configInfo: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "tsdnsproxy_config_info",
			Help: "Configuration that changes query handling. The value is always 1.",
		}, []string{"refuse_unmatched", "grants_enabled"}),
		maxInflight: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "tsdnsproxy_max_inflight",
			Help: "Worker pool size: queries handled at once before new ones are dropped.",
		}),
		whoisLookups: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tsdnsproxy_whois_lookups_total",
			Help: "Caller whois lookups by result: hit (served from cache, including a remembered failure), miss_ok, miss_err, or timeout.",
		}, []string{"result"}),
		whoisDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "tsdnsproxy_whois_duration_seconds",
			Help:    "Time for one whois call to the tailnet client, on a cache miss.",
			Buckets: []float64{0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5},
		}),
		grantFallback: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tsdnsproxy_grant_fallback_total",
			Help: "Queries whose caller rules could not come from whois, by reason: whois_err_rules (rules file used), whois_err_server_grants (proxy's own grants used), or no_local_client.",
		}, []string{"reason"}),
	}
	m.parseErrs = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "tsdnsproxy_rules_parse_errors_total",
		Help: "Rule updates that failed to parse. source is grant or file. The last good rules stay in use.",
	}, []string{"source"})
	callers := prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "tsdnsproxy_callers",
		Help: "Distinct client addresses that sent a query within the caller window. Capped at 10000 addresses.",
	}, func() float64 { return float64(m.callers.count()) })
	reg.MustRegister(m.queries, m.latency, m.upstreamErrs, m.translations, m.inflight, m.refused, m.dropped, m.cacheHits, m.cacheHitKind, m.cacheMisses, m.cacheEvicts, m.cacheStale,
		m.ruleHits, m.ruleNXDomain, m.ruleResponses, m.ruleUpstreamErrs, m.ruleUpstreamDur, m.parseErrs, callers, m.unmatched,
		m.buildInfo, m.configInfo, m.maxInflight, m.whoisLookups, m.whoisDuration, m.grantFallback)
	m.extra = newExtraMetrics(reg)
	m.buildInfo.WithLabelValues(opts.Version, runtime.Version()).Set(1)
	m.preinit()
	return m
}

// preinit creates the labeled series that dashboards expect, so they read 0
// instead of no data before the first event.
func (m *Metrics) preinit() {
	for _, source := range []string{"grant", "file"} {
		m.parseErrs.WithLabelValues(source)
	}
	for _, proto := range []string{ProtoUDP, ProtoTCP, ProtoPeerAPI} {
		for _, reason := range []string{DropWorkerPoolFull, DropUDPFit, DropWriteError, DropPanic} {
			m.dropped.WithLabelValues(proto, reason)
		}
	}
	for _, kind := range []string{CacheHitPositive, CacheHitNegative, CacheHitServfail} {
		m.cacheHitKind.WithLabelValues(kind)
	}
	for _, result := range []string{WhoisHit, WhoisMissOK, WhoisMissErr, WhoisTimeout} {
		m.whoisLookups.WithLabelValues(result)
	}
	for _, reason := range []string{FallbackWhoisRules, FallbackWhoisServerGrants, FallbackNoLocalClient} {
		m.grantFallback.WithLabelValues(reason)
	}
}

// GrantView is the grant capability and rule counts read at scrape time.
type GrantView struct {
	CapName    string
	Granted    bool
	GrantRules int
	FileRules  int
	// FileError is true while the rules file serves its last good rules
	// after a failed reload.
	FileError bool
	// GrantErrorPeers is the number of peers serving last good grant rules.
	GrantErrorPeers int
	// InvalidRules and UnknownFieldRules count distinct bad grant rules.
	InvalidRules      int
	UnknownFieldRules int
}

var (
	capInfoDesc = prometheus.NewDesc("tsdnsproxy_cap_info",
		"Capability read from ACL grants. The value is always 1.", []string{"cap_name"}, nil)
	capGrantedDesc = prometheus.NewDesc("tsdnsproxy_cap_granted",
		"1 when an ACL grant for the capability reaches this node, otherwise 0. It is 0 until the first check.", nil, nil)
	lastGoodDesc = prometheus.NewDesc("tsdnsproxy_rules_last_good",
		"Rules served from the last good update because the current one failed to parse: 1 for the rules file, or the number of peers for grants.", []string{"source"}, nil)
	rulesDesc = prometheus.NewDesc("tsdnsproxy_rules",
		"Loaded DNS rules by source: grant (ACL grants reaching this node) or file (rules file).", []string{"source"}, nil)
)

type grantCollector struct {
	view func() GrantView
}

func (c grantCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- capInfoDesc
	ch <- capGrantedDesc
	ch <- rulesDesc
	ch <- lastGoodDesc
	ch <- invalidRulesDesc
}

func (c grantCollector) Collect(ch chan<- prometheus.Metric) {
	v := c.view()
	granted := 0.0
	if v.Granted {
		granted = 1
	}
	ch <- prometheus.MustNewConstMetric(capInfoDesc, prometheus.GaugeValue, 1, v.CapName)
	ch <- prometheus.MustNewConstMetric(capGrantedDesc, prometheus.GaugeValue, granted)
	ch <- prometheus.MustNewConstMetric(rulesDesc, prometheus.GaugeValue, float64(v.GrantRules), "grant")
	ch <- prometheus.MustNewConstMetric(rulesDesc, prometheus.GaugeValue, float64(v.FileRules), "file")
	fileErr := 0.0
	if v.FileError {
		fileErr = 1
	}
	ch <- prometheus.MustNewConstMetric(lastGoodDesc, prometheus.GaugeValue, float64(v.GrantErrorPeers), "grant")
	ch <- prometheus.MustNewConstMetric(invalidRulesDesc, prometheus.GaugeValue, float64(v.InvalidRules), "invalid")
	ch <- prometheus.MustNewConstMetric(invalidRulesDesc, prometheus.GaugeValue, float64(v.UnknownFieldRules), "unknown_field")
	ch <- prometheus.MustNewConstMetric(lastGoodDesc, prometheus.GaugeValue, fileErr, "file")
}

// RulesParseError counts a rule update from source that failed to parse.
func (m *Metrics) RulesParseError(source string) {
	if m == nil {
		return
	}
	m.parseErrs.WithLabelValues(source).Inc()
}

// WatchGrants registers the cap and rules gauges. view is called on each
// scrape. Call it at most once.
func (m *Metrics) WatchGrants(view func() GrantView) {
	if m == nil || view == nil {
		return
	}
	m.reg.MustRegister(grantCollector{view: view})
}

// Handler serves the registry in Prometheus text format.
func (m *Metrics) Handler() http.Handler {
	if m == nil {
		return http.NotFoundHandler()
	}
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}

// Query records one answered or rejected query.
func (m *Metrics) Query(proto, qtype, rcode string, d time.Duration) {
	if m == nil {
		return
	}
	qtype = queryTypeLabel(qtype)
	if rcode == "" {
		rcode = "none"
	}
	m.queries.WithLabelValues(proto, qtype, rcode).Inc()
	m.latency.WithLabelValues(proto).Observe(d.Seconds())
}

// UpstreamError records one failed upstream exchange. dialMode is tailnet
// or direct, and reason is one of the backend error classes.
func (m *Metrics) UpstreamError(upstream, dialMode, reason string) {
	if m == nil || upstream == "" {
		return
	}
	if dialMode == "" {
		dialMode = "direct"
	}
	if reason == "" {
		reason = "other"
	}
	m.upstreamErrs.WithLabelValues(upstream, dialMode, reason).Inc()
}

// Translation records one synthesized or translated address.
func (m *Metrics) Translation() {
	if m == nil {
		return
	}
	m.translations.Inc()
}

// Inflight adds delta to the in-flight gauge. delta is 1 or -1.
func (m *Metrics) Inflight(delta int) {
	if m == nil {
		return
	}
	m.inflight.Add(float64(delta))
}

// Refused records one rate-limited query.
func (m *Metrics) Refused() {
	if m == nil {
		return
	}
	m.refused.Inc()
}

// Drop protocols and reasons for Dropped.
const (
	ProtoUDP     = "udp"
	ProtoTCP     = "tcp"
	ProtoPeerAPI = "peerapi"

	DropWorkerPoolFull = "worker_pool_full"
	DropUDPFit         = "udp_fit_error"
	DropWriteError     = "write_error"
	DropPanic          = "panic"
)

// Dropped records one query that was dropped, or not answered as sent.
// proto is udp, tcp, or peerapi, and reason is one of the Drop constants.
func (m *Metrics) Dropped(proto, reason string) {
	if m == nil {
		return
	}
	m.dropped.WithLabelValues(proto, reason).Inc()
}

// Cache hit kinds for CacheHit.
const (
	CacheHitPositive = "positive"
	CacheHitNegative = "negative"
	CacheHitServfail = "servfail"
)

// CacheHit records one answer served from the response cache. kind is
// positive, negative, or servfail.
func (m *Metrics) CacheHit(kind string) {
	if m == nil {
		return
	}
	m.cacheHits.Inc()
	if kind == "" {
		kind = CacheHitPositive
	}
	m.cacheHitKind.WithLabelValues(kind).Inc()
}

// CacheMiss records one answer that was not already cached.
func (m *Metrics) CacheMiss() {
	if m == nil {
		return
	}
	m.cacheMisses.Inc()
}

// CacheEviction records one answer dropped to stay within the cache size.
func (m *Metrics) CacheEviction(n int) {
	if m == nil || n <= 0 {
		return
	}
	m.cacheEvicts.Add(float64(n))
}

// RuleQuery records one query answered under rule. kind is the rule type,
// for example forward or zone. An empty rule means no rule matched.
func (m *Metrics) RuleQuery(rule, kind, rcode string) {
	if m == nil {
		return
	}
	rule = m.rules.label(rule)
	if kind == "" {
		kind = RuleDefault
	}
	m.ruleHits.WithLabelValues(rule, kind).Inc()
	if rcode == "NXDOMAIN" {
		m.ruleNXDomain.WithLabelValues(rule, kind).Inc()
	}
	m.ruleResponses.WithLabelValues(rule, kind, RcodeBucket(rcode)).Inc()
}

// UnmatchedQuery records one query that matched no rule, under the bounded
// suffix of qname.
func (m *Metrics) UnmatchedQuery(qname, qtype, rcode string) {
	if m == nil {
		return
	}
	suffix := m.suffixes.label(UnmatchedSuffix(qname))
	m.unmatched.WithLabelValues(suffix, QTypeBucket(qtype), RcodeBucket(rcode)).Inc()
}

// ConfigView is the configuration reported on tsdnsproxy_config_info and
// tsdnsproxy_max_inflight.
type ConfigView struct {
	RefuseUnmatched bool
	GrantsEnabled   bool
	MaxInflight     int
}

// SetConfig records the running configuration. A later call replaces it.
func (m *Metrics) SetConfig(c ConfigView) {
	if m == nil {
		return
	}
	m.configInfo.Reset()
	m.configInfo.WithLabelValues(boolLabel(c.RefuseUnmatched), boolLabel(c.GrantsEnabled)).Set(1)
	m.maxInflight.Set(float64(c.MaxInflight))
}

func boolLabel(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// Whois lookup results for WhoisLookup.
const (
	WhoisHit     = "hit"
	WhoisMissOK  = "miss_ok"
	WhoisMissErr = "miss_err"
	WhoisTimeout = "timeout"
)

// WhoisLookup records one caller whois. d is the time spent in the tailnet
// client and is only observed when the lookup was not served from cache.
func (m *Metrics) WhoisLookup(result string, d time.Duration) {
	if m == nil {
		return
	}
	m.whoisLookups.WithLabelValues(result).Inc()
	if result != WhoisHit {
		m.whoisDuration.Observe(d.Seconds())
	}
}

// Grant fallback reasons for GrantFallback.
const (
	FallbackWhoisRules        = "whois_err_rules"
	FallbackWhoisServerGrants = "whois_err_server_grants"
	FallbackNoLocalClient     = "no_local_client"
)

// GrantFallback records one query whose rules did not come from the
// caller's whois.
func (m *Metrics) GrantFallback(reason string) {
	if m == nil {
		return
	}
	m.grantFallback.WithLabelValues(reason).Inc()
}

// RuleUpstream records one upstream ask made for rule.
func (m *Metrics) RuleUpstream(rule, kind string, d time.Duration, failed bool) {
	if m == nil {
		return
	}
	rule = m.rules.label(rule)
	if kind == "" {
		kind = RuleDefault
	}
	m.ruleUpstreamDur.WithLabelValues(rule, kind).Observe(d.Seconds())
	if failed {
		m.ruleUpstreamErrs.WithLabelValues(rule, kind).Inc()
	}
}

// Caller records a query from ip for the distinct caller gauge.
func (m *Metrics) Caller(ip netip.Addr) {
	if m == nil {
		return
	}
	m.callers.add(ip)
}

// CacheStale records one expired answer served while upstream failed or was slow.
func (m *Metrics) CacheStale() {
	if m == nil {
		return
	}
	m.cacheStale.Inc()
}
