package dns

import (
	"testing"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/backend"
	"github.com/rajsinghtech/tsdnsproxy/internal/constants"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
)

func TestQueryBudgetFollowsMatchedRule(t *testing.T) {
	mgr, err := backend.NewManager([]string{"10.0.0.53"}, backend.Dialers{Tailnet: backend.HostDialer()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	mgr.SetPolicy(backend.Policy{Timeout: 2 * time.Second, Retries: 1})
	s := &Server{BackendMgr: mgr, GrantParser: grants.NewParser()}

	rules, err := grants.ParseRules([]byte(`{
	  "fwd.example.internal": {"dns": ["10.0.0.1:53", "10.0.0.2:53"], "timeout": "500ms", "retries": 2},
	  "slow.example.internal": {"dns": ["10.0.0.1:53", "10.0.0.2:53", "10.0.0.3:53"], "timeout": "10s", "retries": 5},
	  "fast.example.internal": {"dns": ["10.0.0.1:53"], "timeout": "100ms", "retries": 0},
	  "zone.example.com": {"dns": ["10.0.0.1:53"], "translateid": 7, "zone": {"timeout": "3s"}},
	  "app.example.internal": {"static": {"a": ["192.0.2.10"]}},
	  "site.example": {"ipnames": {"siteid": 1}}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	cfgs := []grants.GrantConfig{rules}
	for _, tc := range []struct {
		name string
		want time.Duration
	}{
		{"unmatched.example.org.", 4 * time.Second},
		{"a.fwd.example.internal.", 3 * time.Second},
		{"a.slow.example.internal.", constants.MaxQueryTimeout},
		{"a.fast.example.internal.", constants.MinQueryTimeout},
		{"nas.zone.example.com.", 6 * time.Second},
		{"app.example.internal.", constants.MinQueryTimeout},
		{"10-0-0-1.site.example.", constants.MinQueryTimeout},
	} {
		if got := s.queryBudget(tc.name, cfgs); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestQueryBudgetWithoutManager(t *testing.T) {
	s := &Server{BackendMgr: &mockBackendManager{}}
	if got := s.queryBudget("example.org.", nil); got != constants.QueryTimeout {
		t.Fatalf("budget %v", got)
	}
}

func TestQueryBudgetCap(t *testing.T) {
	mgr, err := backend.NewManager([]string{"192.0.2.53"}, backend.Dialers{Tailnet: backend.HostDialer()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	s := &Server{BackendMgr: mgr, GrantParser: grants.NewParser()}
	rules, err := grants.ParseRules([]byte(`{
	  "zone.example.com": {"dns": ["192.0.2.1:53"], "translateid": 1, "zone": {"timeout": "3s"}}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	cfgs := []grants.GrantConfig{rules}
	for _, limit := range []time.Duration{500 * time.Millisecond, 2 * time.Second} {
		mgr.SetOptions(backend.Options{Budget: limit})
		for _, name := range []string{"app.example.com.", "app.zone.example.com."} {
			if got := s.queryBudget(name, cfgs); got != limit {
				t.Errorf("%s: budget %v, want %v", name, got, limit)
			}
		}
	}
}
