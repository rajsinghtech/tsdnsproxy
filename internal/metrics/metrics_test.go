package metrics

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestMetricsHandler(t *testing.T) {
	m := New(Options{})
	m.Query("udp", "A", "NOERROR", 5*time.Millisecond)
	m.UpstreamError("10.0.0.53:53", "tailnet", "timeout")
	m.Translation()
	m.Inflight(1)
	m.Refused()
	m.Dropped(ProtoUDP, DropWorkerPoolFull)
	m.CacheHit(CacheHitPositive)
	m.CacheMiss()
	m.CacheEviction(1)
	m.RuleQuery("example.internal", "forward", "NXDOMAIN")
	m.RuleUpstream("example.internal", "forward", time.Millisecond, true)
	m.Caller(netip.MustParseAddr("100.64.0.1"))
	rr := httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body, _ := io.ReadAll(rr.Body)
	text := string(body)
	for _, want := range []string{
		"tsdnsproxy_queries_total",
		"tsdnsproxy_query_duration_seconds",
		`tsdnsproxy_upstream_errors_total{dial_mode="tailnet",reason="timeout",upstream="10.0.0.53:53"} 1`,
		"tsdnsproxy_translations_total",
		"tsdnsproxy_inflight",
		"tsdnsproxy_refused_total",
		`tsdnsproxy_dropped_total{proto="udp",reason="worker_pool_full"} 1`,
		`tsdnsproxy_cache_hits_by_kind_total{kind="positive"} 1`,
		`tsdnsproxy_rule_responses_total{kind="forward",rcode="NXDOMAIN",rule="example.internal"} 1`,
		"tsdnsproxy_cache_hits_total",
		"tsdnsproxy_cache_misses_total",
		"tsdnsproxy_cache_evictions_total",
		`tsdnsproxy_rule_hits_total{kind="forward",rule="example.internal"} 1`,
		`tsdnsproxy_rule_nxdomain_total{kind="forward",rule="example.internal"} 1`,
		`tsdnsproxy_rule_upstream_errors_total{kind="forward",rule="example.internal"} 1`,
		`tsdnsproxy_rule_upstream_duration_seconds_count{kind="forward",rule="example.internal"} 1`,
		"tsdnsproxy_callers 1",
		`qtype="A"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %s\n%s", want, text)
		}
	}
}

func TestGrantMetrics(t *testing.T) {
	m := New(Options{})
	view := GrantView{CapName: "example.com/cap/dns", FileRules: 2}
	m.WatchGrants(func() GrantView { return view })
	scrape := func() string {
		rr := httptest.NewRecorder()
		m.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		body, _ := io.ReadAll(rr.Body)
		return string(body)
	}
	text := scrape()
	for _, want := range []string{
		`tsdnsproxy_cap_info{cap_name="example.com/cap/dns"} 1`,
		"tsdnsproxy_cap_granted 0",
		`tsdnsproxy_rules{source="file"} 2`,
		`tsdnsproxy_rules{source="grant"} 0`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %s\n%s", want, text)
		}
	}
	view.Granted, view.GrantRules = true, 3
	text = scrape()
	for _, want := range []string{"tsdnsproxy_cap_granted 1", `tsdnsproxy_rules{source="grant"} 3`} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %s after update\n%s", want, text)
		}
	}
}

func TestNilMetrics(t *testing.T) {
	var m *Metrics
	m.Query("udp", "", "", time.Second)
	m.UpstreamError("x", "direct", "other")
	m.Translation()
	m.Inflight(1)
	m.Refused()
	m.Dropped(ProtoTCP, DropPanic)
	m.CacheHit(CacheHitNegative)
	m.UnmatchedQuery("foo.example.com.", "A", "NXDOMAIN")
	m.SetConfig(ConfigView{MaxInflight: 1})
	m.WhoisLookup(WhoisMissOK, time.Millisecond)
	m.GrantFallback(FallbackNoLocalClient)
	m.WatchAnswerCache(func() (int, int) { return 0, 0 })
	m.WatchUpstreams(func() map[string]bool { return nil })
	m.WatchTailnet(func(context.Context) (TailnetView, error) { return TailnetView{}, nil })
	m.CacheMiss()
	m.CacheEviction(1)
	m.WatchGrants(func() GrantView { return GrantView{} })
	m.RuleQuery("example.internal", "forward", "NOERROR")
	m.RuleUpstream("example.internal", "forward", time.Second, false)
	m.Caller(netip.MustParseAddr("100.64.0.1"))
	if m.Handler() == nil {
		t.Fatal("nil handler")
	}
}

func TestRuleParseErrorMetrics(t *testing.T) {
	m := New(Options{})
	m.WatchGrants(func() GrantView { return GrantView{FileError: true, GrantErrorPeers: 2} })
	m.RulesParseError("file")
	m.RulesParseError("grant")
	m.RulesParseError("grant")
	rr := httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body, _ := io.ReadAll(rr.Body)
	for _, want := range []string{
		`tsdnsproxy_rules_last_good{source="file"} 1`,
		`tsdnsproxy_rules_last_good{source="grant"} 2`,
		`tsdnsproxy_rules_parse_errors_total{source="file"} 1`,
		`tsdnsproxy_rules_parse_errors_total{source="grant"} 2`,
	} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("missing %s\n%s", want, body)
		}
	}
}
