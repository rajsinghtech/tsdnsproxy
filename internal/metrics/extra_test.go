package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func scrapeText(m *Metrics) string {
	rr := httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return rr.Body.String()
}

func wantSeries(t *testing.T, m *Metrics, want ...string) {
	t.Helper()
	text := scrapeText(m)
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("missing %s", w)
		}
	}
	if t.Failed() {
		t.Log(text)
	}
}

func TestInvalidRulesGauge(t *testing.T) {
	m := New(Options{})
	m.WatchGrants(func() GrantView { return GrantView{InvalidRules: 2, UnknownFieldRules: 1} })
	m.InitPeerAPIACL("log")
	wantSeries(t, m, `tsdnsproxy_rules_invalid{reason="invalid"} 2`, `tsdnsproxy_rules_invalid{reason="unknown_field"} 1`,
		`tsdnsproxy_peerapi_acl_checks_total{mode="log",result="denied"} 0`)
}

func TestQueryTypeLabelIsBounded(t *testing.T) {
	m := New(Options{})
	for _, qt := range []string{"TypeA", "TypeAAAA", "TypeALL", "", "40000", "40001", "40002", "257"} {
		m.Query("udp", qt, "NOERROR", 0)
	}
	wantSeries(t, m, `qtype="TypeA",`, `qtype="TypeAAAA",`, `qtype="TypeALL",`, `qtype="none",`, `qtype="TypeCAA",`,
		`tsdnsproxy_queries_total{proto="udp",qtype="other",rcode="NOERROR"} 3`)
	if strings.Contains(scrapeText(m), "40000") {
		t.Error("raw query type exported")
	}
}
