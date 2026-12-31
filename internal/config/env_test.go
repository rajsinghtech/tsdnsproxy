package config

import (
	"strings"
	"testing"
	"time"
)

func TestParseRejectsBadEnvValues(t *testing.T) {
	for _, tc := range []struct {
		key, value, want string
	}{
		{"TSDNSPROXY_PEER_CACHE_TTL", "30", `TSDNSPROXY_PEER_CACHE_TTL="30" is not valid for -peer-cache-ttl`},
		{"TSDNSPROXY_UPSTREAM_TIMEOUT", "fast", "-upstream-timeout"},
		{"TSDNSPROXY_MAX_INFLIGHT", "10abc", "-max-inflight: want a whole number"},
		{"TSDNSPROXY_UI_HISTORY", "1e3", "-ui-history"},
		{"TSDNSPROXY_RATE_LIMIT", "ten", "-rate-limit: want a number"},
		{"TSDNSPROXY_LOG_QUERIES", "maybe", "-log-queries: want true or false"},
	} {
		env := map[string]string{tc.key: tc.value}
		_, err := parse(nil, func(k string) string { return env[k] })
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s=%s: err %v, want %q", tc.key, tc.value, err, tc.want)
		}
	}
}

func TestParseReportsEveryBadEnvValue(t *testing.T) {
	env := map[string]string{"TSDNSPROXY_PEER_CACHE_TTL": "30", "TSDNSPROXY_RATE_BURST": "x"}
	_, err := parse(nil, func(k string) string { return env[k] })
	if err == nil || !strings.Contains(err.Error(), "-peer-cache-ttl") || !strings.Contains(err.Error(), "-rate-burst") {
		t.Fatalf("err %v", err)
	}
}

func TestFlagOverridesBadEnvValue(t *testing.T) {
	env := map[string]string{"TSDNSPROXY_PEER_CACHE_TTL": "30"}
	cfg, err := parse([]string{"-peer-cache-ttl", "45s"}, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PeerCacheTTL != 45*time.Second {
		t.Fatalf("cache ttl %v", cfg.PeerCacheTTL)
	}
}

func TestOptInFlags(t *testing.T) {
	flags := []struct {
		flag, env string
		get       func(Config) bool
	}{
		{"failover-on-rcode", "TSDNSPROXY_FAILOVER_ON_RCODE", func(c Config) bool { return c.FailoverOnRCode }},
		{"translate-soa", "TSDNSPROXY_TRANSLATE_SOA", func(c Config) bool { return c.TranslateSOA }},
		{"validate-replies", "TSDNSPROXY_VALIDATE_REPLIES", func(c Config) bool { return c.ValidateReplies }},
		{"require-whois", "TSDNSPROXY_REQUIRE_WHOIS", func(c Config) bool { return c.RequireWhois }},
		{"detach-whois", "TSDNSPROXY_DETACH_WHOIS", func(c Config) bool { return c.DetachWhois }},
		{"normalize-queries", "TSDNSPROXY_NORMALIZE_QUERIES", func(c Config) bool { return c.NormalizeQueries }},
		{"detach-cache-load", "TSDNSPROXY_DETACH_CACHE_LOAD", func(c Config) bool { return c.DetachCacheLoad }},
	}
	base, err := parse(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, f := range flags {
		if f.get(base) {
			t.Errorf("-%s is on by default", f.flag)
		}
		byFlag, err := parse([]string{"-" + f.flag}, nil)
		if err != nil {
			t.Fatal(err)
		}
		byEnv, err := parse(nil, func(k string) string {
			if k == f.env {
				return "true"
			}
			return ""
		})
		if err != nil {
			t.Fatal(err)
		}
		for j, other := range flags {
			if byFlagOn, byEnvOn := other.get(byFlag), other.get(byEnv); byFlagOn != (i == j) || byEnvOn != (i == j) {
				t.Errorf("setting -%s: -%s is %v by flag and %v by env", f.flag, other.flag, byFlagOn, byEnvOn)
			}
		}
	}
}

func TestUpstreamBudgetFlag(t *testing.T) {
	cfg, err := parse(nil, nil)
	if err != nil || cfg.UpstreamBudget != 0 {
		t.Fatalf("default %s, %v", cfg.UpstreamBudget, err)
	}
	cfg, err = parse(nil, func(k string) string {
		if k == "TSDNSPROXY_UPSTREAM_BUDGET" {
			return "3s"
		}
		return ""
	})
	if err != nil || cfg.UpstreamBudget != 3*time.Second {
		t.Fatalf("from env %s, %v", cfg.UpstreamBudget, err)
	}
	for _, bad := range []string{"-1s", "10ms", "31s"} {
		if _, err := parse([]string{"-upstream-budget=" + bad}, nil); err == nil || !strings.Contains(err.Error(), "upstream-budget") {
			t.Errorf("-upstream-budget=%s: err %v", bad, err)
		}
	}
}
