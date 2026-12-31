package metrics

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/rajsinghtech/tsdnsproxy/internal/constants"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
)

var (
	cacheEntriesDesc = prometheus.NewDesc("tsdnsproxy_cache_entries",
		"Answers held in the response cache, including expired answers kept for serve-stale.", nil, nil)
	cacheCapacityDesc = prometheus.NewDesc("tsdnsproxy_cache_capacity",
		"Response cache entry limit. 0 when the cache is off.", nil, nil)
)

type answerCacheCollector struct {
	usage func() (entries, capacity int)
}

func (c answerCacheCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- cacheEntriesDesc
	ch <- cacheCapacityDesc
}

func (c answerCacheCollector) Collect(ch chan<- prometheus.Metric) {
	entries, capacity := c.usage()
	ch <- prometheus.MustNewConstMetric(cacheEntriesDesc, prometheus.GaugeValue, float64(entries))
	ch <- prometheus.MustNewConstMetric(cacheCapacityDesc, prometheus.GaugeValue, float64(capacity))
}

// WatchAnswerCache registers the cache size gauges. usage is called on each
// scrape. Call it at most once.
func (m *Metrics) WatchAnswerCache(usage func() (entries, capacity int)) {
	if m == nil || usage == nil {
		return
	}
	m.reg.MustRegister(answerCacheCollector{usage: usage})
}

var (
	upstreamsUnhealthyDesc = prometheus.NewDesc("tsdnsproxy_upstreams_unhealthy",
		"Upstreams in failure backoff. They are still asked, but last.", nil, nil)
	upstreamBackoffDesc = prometheus.NewDesc("tsdnsproxy_upstream_in_backoff",
		"1 while the upstream is in failure backoff, otherwise 0. Lists the default upstreams and any upstream that failed recently.", []string{"upstream"}, nil)
)

type upstreamCollector struct {
	state func() map[string]bool
}

func (c upstreamCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- upstreamsUnhealthyDesc
	ch <- upstreamBackoffDesc
}

func (c upstreamCollector) Collect(ch chan<- prometheus.Metric) {
	state := c.state()
	unhealthy := 0
	for upstream, backoff := range state {
		v := 0.0
		if backoff {
			v = 1
			unhealthy++
		}
		ch <- prometheus.MustNewConstMetric(upstreamBackoffDesc, prometheus.GaugeValue, v, upstream)
	}
	ch <- prometheus.MustNewConstMetric(upstreamsUnhealthyDesc, prometheus.GaugeValue, float64(unhealthy))
}

// WatchUpstreams registers the upstream backoff gauges. state maps each
// known upstream to whether it is in backoff and is called on each scrape.
// Call it at most once.
func (m *Metrics) WatchUpstreams(state func() map[string]bool) {
	if m == nil || state == nil {
		return
	}
	m.reg.MustRegister(upstreamCollector{state: state})
}

// TailnetView is the tailnet node state read at scrape time.
type TailnetView struct {
	RouteAll     bool
	BackendState string
	// HomeDERP is the home DERP region code, empty when unknown.
	HomeDERP       string
	PeersOnline    int
	PeersOffline   int
	AcceptedRoutes int
}

// TailnetViewFrom builds a TailnetView from a status and prefs read.
// AcceptedRoutes counts the distinct subnet routes peers advertise as
// primary, excluding exit routes, and is 0 unless RouteAll is set.
// Either argument may be nil.
func TailnetViewFrom(st *ipnstate.Status, prefs *ipn.Prefs) TailnetView {
	var v TailnetView
	if prefs != nil {
		v.RouteAll = prefs.RouteAll
	}
	if st == nil {
		return v
	}
	v.BackendState = st.BackendState
	if st.Self != nil {
		v.HomeDERP = st.Self.Relay
	}
	routes := map[netip.Prefix]struct{}{}
	for _, p := range st.Peer {
		if p == nil {
			continue
		}
		if p.Online {
			v.PeersOnline++
		} else {
			v.PeersOffline++
		}
		if !v.RouteAll || p.PrimaryRoutes == nil {
			continue
		}
		for _, r := range p.PrimaryRoutes.All() {
			if r.Bits() == 0 {
				continue
			}
			routes[r] = struct{}{}
		}
	}
	v.AcceptedRoutes = len(routes)
	return v
}

var (
	tailnetRouteAllDesc = prometheus.NewDesc("tsdnsproxy_tailnet_route_all",
		"1 when the node accepts subnet routes (RouteAll), otherwise 0.", nil, nil)
	tailnetInfoDesc = prometheus.NewDesc("tsdnsproxy_tailnet_info",
		"Tailnet backend state and home DERP region. The value is always 1.", []string{"backend_state", "home_derp"}, nil)
	tailnetPeersDesc = prometheus.NewDesc("tsdnsproxy_tailnet_peers",
		"Tailnet peers in the netmap, by state: online or offline.", []string{"state"}, nil)
	tailnetRoutesDesc = prometheus.NewDesc("tsdnsproxy_tailnet_accepted_routes",
		"Distinct subnet routes from peers that this node accepts.", nil, nil)
)

// tailnetCollector reads the tailnet state at most once per ttl, so a scrape
// storm does not turn into LocalAPI calls. A failed read keeps the last good
// view. Nothing is exported until the first read succeeds.
type tailnetCollector struct {
	fetch   func(ctx context.Context) (TailnetView, error)
	ttl     time.Duration
	timeout time.Duration
	now     func() time.Time

	mu      sync.Mutex
	view    TailnetView
	have    bool
	fetched time.Time
}

func (c *tailnetCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- tailnetRouteAllDesc
	ch <- tailnetInfoDesc
	ch <- tailnetPeersDesc
	ch <- tailnetRoutesDesc
}

func (c *tailnetCollector) current() (TailnetView, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.fetched.IsZero() || now.Sub(c.fetched) >= c.ttl {
		ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
		v, err := c.fetch(ctx)
		cancel()
		c.fetched = now
		if err == nil {
			c.view, c.have = v, true
		}
	}
	return c.view, c.have
}

func (c *tailnetCollector) Collect(ch chan<- prometheus.Metric) {
	v, ok := c.current()
	if !ok {
		return
	}
	routeAll := 0.0
	if v.RouteAll {
		routeAll = 1
	}
	state := v.BackendState
	if state == "" {
		state = "unknown"
	}
	ch <- prometheus.MustNewConstMetric(tailnetRouteAllDesc, prometheus.GaugeValue, routeAll)
	ch <- prometheus.MustNewConstMetric(tailnetInfoDesc, prometheus.GaugeValue, 1, state, v.HomeDERP)
	ch <- prometheus.MustNewConstMetric(tailnetPeersDesc, prometheus.GaugeValue, float64(v.PeersOnline), "online")
	ch <- prometheus.MustNewConstMetric(tailnetPeersDesc, prometheus.GaugeValue, float64(v.PeersOffline), "offline")
	ch <- prometheus.MustNewConstMetric(tailnetRoutesDesc, prometheus.GaugeValue, float64(v.AcceptedRoutes))
}

// WatchTailnet registers the tailnet state gauges. fetch is called during a
// scrape with a short timeout, at most once every few seconds.
// Call it at most once.
func (m *Metrics) WatchTailnet(fetch func(ctx context.Context) (TailnetView, error)) {
	if m == nil || fetch == nil {
		return
	}
	m.reg.MustRegister(newTailnetCollector(fetch, constants.TailnetMetricsCacheTTL, constants.TailnetMetricsTimeout))
}

func newTailnetCollector(fetch func(ctx context.Context) (TailnetView, error), ttl, timeout time.Duration) *tailnetCollector {
	return &tailnetCollector{fetch: fetch, ttl: ttl, timeout: timeout, now: time.Now}
}
