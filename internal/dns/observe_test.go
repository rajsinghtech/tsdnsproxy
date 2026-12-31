package dns

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/config"
	"github.com/rajsinghtech/tsdnsproxy/internal/metrics"
	"github.com/rajsinghtech/tsdnsproxy/internal/ui"
	"golang.org/x/net/dns/dnsmessage"
)

func TestLogSamplerOverflow(t *testing.T) {
	var l logSampler
	now := time.Now()
	for i := range logSamplerKeys {
		l.allow(fmt.Sprint(i), time.Minute, now)
	}
	l.allow("0", time.Minute, now)
	if ok, _ := l.allow("new1", time.Minute, now); !ok {
		t.Fatal("first overflow line held back")
	}
	if ok, _ := l.allow("new2", time.Minute, now); ok {
		t.Fatal("second overflow line allowed")
	}
	if ok, held := l.allow("later", time.Minute, now.Add(2*time.Minute)); !ok || held != 1 {
		t.Fatalf("after expiry: %v %d", ok, held)
	}
}

func TestPeerRefusalReachesQueryLog(t *testing.T) {
	s := serverWithGrants(t, nil, ipv4Backend([4]byte{192, 0, 2, 1}))
	s.PeerAPIACL = config.PeerAPIACLEnforce
	s.Metrics = metrics.New(metrics.Options{})
	var got []ui.Query
	s.OnQuery = func(q ui.Query) { got = append(got, q) }
	postPeerDNS(t, s, netip.MustParseAddrPort("100.64.0.2:1000"), packQuestion(t, 9, "a.example.com.", dnsmessage.TypeA))
	if len(got) != 1 || got[0].RCode != "REFUSED" || got[0].Source != "peerapi-acl" || got[0].PeerIP != "100.64.0.2" {
		t.Fatalf("log = %+v", got)
	}
	wantMetrics(t, s.Metrics, `tsdnsproxy_rule_hits_total{kind="refuse",rule="default"} 1`)
}

func TestDetachWhoisIsCounted(t *testing.T) {
	s, _ := optInServer(t, echoA)
	s.DetachWhois = true
	s.Metrics = metrics.New(metrics.Options{})
	for range 2 {
		optInAsk(t, s, optInQuery("app.fwd.example.com.", dnsmessage.TypeA))
	}
	wantMetrics(t, s.Metrics, `tsdnsproxy_whois_lookups_total{result="miss_ok"} 1`, `tsdnsproxy_whois_lookups_total{result="hit"} 1`)
}

func TestRuleNamedDefaultIsNotUnmatched(t *testing.T) {
	s := serverWithGrants(t, mustStaticRules(t, `{"default": {"dns": ["192.0.2.53"]}}`), ipv4Backend([4]byte{192, 0, 2, 1}))
	s.Unmatched = ui.NewUnmatchedTracker(8)
	askFrom(t, s, "100.64.0.2", "default.", dnsmessage.TypeA)
	if n := s.Unmatched.Report().Tracked; n != 0 {
		t.Fatalf("tracked %d", n)
	}
	askFrom(t, s, "100.64.0.2", "other.example.com.", dnsmessage.TypeA)
	if n := s.Unmatched.Report().Tracked; n != 1 {
		t.Fatalf("tracked %d", n)
	}
}
