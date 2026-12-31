package metrics

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// extraMetrics are registered alongside the collectors in metrics.go.
type extraMetrics struct {
	peerACL      *prometheus.CounterVec
	upstreamReqs *prometheus.CounterVec
	upstreamDur  *prometheus.HistogramVec
}

func newExtraMetrics(reg *prometheus.Registry) extraMetrics {
	e := extraMetrics{
		peerACL: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tsdnsproxy_peerapi_acl_checks_total",
			Help: "PeerAPI queries checked against the port 53 ACL, by mode (log or enforce) and result (allowed or denied). In log mode a denied query is still answered.",
		}, []string{"mode", "result"}),
		upstreamReqs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tsdnsproxy_upstream_requests_total",
			Help: "Attempts against an upstream DNS server, by dial_mode and result: the reply rcode (NOERROR, NXDOMAIN, SERVFAIL, REFUSED, FORMERR, OTHER) or error.",
		}, []string{"upstream", "dial_mode", "result"}),
		upstreamDur: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "tsdnsproxy_upstream_duration_seconds",
			Help:    "Time for one attempt against an upstream DNS server, including failures.",
			Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
		}, []string{"upstream", "dial_mode"}),
	}
	reg.MustRegister(e.peerACL, e.upstreamReqs, e.upstreamDur)
	return e
}

var invalidRulesDesc = prometheus.NewDesc("tsdnsproxy_rules_invalid",
	"Distinct bad rules in the ACL grants reaching this node, by reason: invalid (dropped) or unknown_field (field ignored).", []string{"reason"}, nil)

// InitPeerAPIACL creates the series for mode at 0.
func (m *Metrics) InitPeerAPIACL(mode string) {
	if m == nil {
		return
	}
	m.extra.peerACL.WithLabelValues(mode, "allowed")
	m.extra.peerACL.WithLabelValues(mode, "denied")
}

// PeerAPIACL records one port 53 access check for a PeerAPI caller.
func (m *Metrics) PeerAPIACL(mode string, allowed bool) {
	if m == nil {
		return
	}
	result := "denied"
	if allowed {
		result = "allowed"
	}
	m.extra.peerACL.WithLabelValues(mode, result).Inc()
}

// UpstreamRequest records one attempt against an upstream.
func (m *Metrics) UpstreamRequest(upstream, dialMode string, resp []byte, err error, d time.Duration) {
	if m == nil || upstream == "" {
		return
	}
	if dialMode == "" {
		dialMode = "direct"
	}
	m.extra.upstreamReqs.WithLabelValues(upstream, dialMode, upstreamResult(resp, err)).Inc()
	m.extra.upstreamDur.WithLabelValues(upstream, dialMode).Observe(d.Seconds())
}

func upstreamResult(resp []byte, err error) string {
	if err != nil {
		return "error"
	}
	if len(resp) < 4 {
		return "OTHER"
	}
	switch resp[3] & 0x0f {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 5:
		return "REFUSED"
	default:
		return "OTHER"
	}
}
