package dns

import (
	"context"
	"testing"

	"github.com/rajsinghtech/tsdnsproxy/internal/backend"
	"github.com/rajsinghtech/tsdnsproxy/internal/metrics"
	"golang.org/x/net/dns/dnsmessage"
)

func TestPerUpstreamRequestMetrics(t *testing.T) {
	up := serveZoneDNS(t, func(dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource, bool) {
		return dnsmessage.RCodeServerFailure, nil, false
	})
	dead := serveZoneDNS(t, func(dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource, bool) {
		return 0, nil, true
	})
	s := zoneTestServer(t, nil)
	mgr := s.BackendMgr.(*backend.Manager)
	mgr.SetPolicy(backend.Policy{Timeout: backend.MinTimeout, Retries: 0})
	m := metrics.New(metrics.Options{})
	mgr.SetRecorder(m)
	backends, err := mgr.CreateBackends([]string{"direct://" + dead.addr, "direct://" + up.addr})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Query(context.Background(), backends, packQuestion(t, 1, "a.example.com.", dnsmessage.TypeA)); err != nil {
		t.Fatal(err)
	}
	wantMetrics(t, m,
		`tsdnsproxy_upstream_requests_total{dial_mode="direct",result="error",upstream="direct://`+dead.addr+`"} 1`,
		`tsdnsproxy_upstream_requests_total{dial_mode="direct",result="SERVFAIL",upstream="direct://`+up.addr+`"} 1`,
		`tsdnsproxy_upstream_duration_seconds_count{dial_mode="direct",upstream="direct://`+up.addr+`"} 1`)
}
