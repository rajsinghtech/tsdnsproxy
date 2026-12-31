package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
)

// extraMetrics are registered alongside the collectors in metrics.go.
type extraMetrics struct {
	peerACL *prometheus.CounterVec
}

func newExtraMetrics(reg *prometheus.Registry) extraMetrics {
	e := extraMetrics{
		peerACL: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tsdnsproxy_peerapi_acl_checks_total",
			Help: "PeerAPI queries checked against the port 53 ACL, by mode (log or enforce) and result (allowed or denied). In log mode a denied query is still answered.",
		}, []string{"mode", "result"}),
	}
	reg.MustRegister(e.peerACL)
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
