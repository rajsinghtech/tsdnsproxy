// Package metrics records DNS proxy counters and latency.
package metrics

import (
	"net/http"
	"net/netip"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rajsinghtech/tsdnsproxy/internal/constants"
)

// Metrics is a private Prometheus registry for one process.
type Metrics struct {
	reg          *prometheus.Registry
	extra        extraMetrics
	queries      *prometheus.CounterVec
	latency      *prometheus.HistogramVec
	upstreamErrs *prometheus.CounterVec
	translations prometheus.Counter
	inflight     prometheus.Gauge
	refused      prometheus.Counter
	dropped      prometheus.Counter
	cacheHits    prometheus.Counter
	cacheMisses  prometheus.Counter
	cacheEvicts  prometheus.Counter
	cacheStale   prometheus.Counter
	parseErrs    *prometheus.CounterVec

	rules            *ruleLabels
	callers          *callerSet
	ruleHits         *prometheus.CounterVec
	ruleNXDomain     *prometheus.CounterVec
	ruleUpstreamErrs *prometheus.CounterVec
	ruleUpstreamDur  *prometheus.HistogramVec
}

// Options bounds the per-rule and caller metrics. Zero values use the defaults.
type Options struct {
	// RuleLimit is the number of distinct rule keys that get their own
	// label value. Further keys are labeled RuleOther.
	RuleLimit int
	// CallerWindow is how long a client address counts toward tsdnsproxy_callers.
	CallerWindow time.Duration
}

// New registers the proxy metrics.
func New(opts Options) *Metrics {
	if opts.RuleLimit <= 0 {
		opts.RuleLimit = constants.DefaultMetricsRuleLimit
	}
	if opts.CallerWindow <= 0 {
		opts.CallerWindow = constants.DefaultMetricsCallerWindow
	}
	reg := prometheus.NewRegistry()
	ruleLabelNames := []string{"rule", "kind"}
	m := &Metrics{
		reg:     reg,
		rules:   newRuleLabels(opts.RuleLimit),
		callers: newCallerSet(opts.CallerWindow, constants.MetricsCallerLimit),
		ruleHits: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tsdnsproxy_rule_hits_total",
			Help: "Queries answered under each rule. rule is the configured key, default when nothing matched, or other past the rule limit.",
		}, ruleLabelNames),
		ruleNXDomain: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tsdnsproxy_rule_nxdomain_total",
			Help: "NXDOMAIN answers under each rule.",
		}, ruleLabelNames),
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
			Help: "Failed queries to an upstream DNS server.",
		}, []string{"upstream"}),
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
		dropped: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tsdnsproxy_dropped_total",
			Help: "Queries dropped because the worker pool was full.",
		}),
		cacheHits: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tsdnsproxy_cache_hits_total",
			Help: "DNS answers served from the response cache.",
		}),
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
	}
	m.parseErrs = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "tsdnsproxy_rules_parse_errors_total",
		Help: "Rule updates that failed to parse. source is grant or file. The last good rules stay in use.",
	}, []string{"source"})
	callers := prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "tsdnsproxy_callers",
		Help: "Distinct client addresses that sent a query within the caller window. Capped at 10000 addresses.",
	}, func() float64 { return float64(m.callers.count()) })
	reg.MustRegister(m.queries, m.latency, m.upstreamErrs, m.translations, m.inflight, m.refused, m.dropped, m.cacheHits, m.cacheMisses, m.cacheEvicts, m.cacheStale,
		m.ruleHits, m.ruleNXDomain, m.ruleUpstreamErrs, m.ruleUpstreamDur, m.parseErrs, callers)
	m.extra = newExtraMetrics(reg)
	return m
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
	if qtype == "" {
		qtype = "none"
	}
	if rcode == "" {
		rcode = "none"
	}
	m.queries.WithLabelValues(proto, qtype, rcode).Inc()
	m.latency.WithLabelValues(proto).Observe(d.Seconds())
}

// UpstreamError records one failed upstream exchange.
func (m *Metrics) UpstreamError(upstream string) {
	if m == nil || upstream == "" {
		return
	}
	m.upstreamErrs.WithLabelValues(upstream).Inc()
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

// Dropped records one query that found the worker pool full.
func (m *Metrics) Dropped() {
	if m == nil {
		return
	}
	m.dropped.Inc()
}

// CacheHit records one answer served from the response cache.
func (m *Metrics) CacheHit() {
	if m == nil {
		return
	}
	m.cacheHits.Inc()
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
