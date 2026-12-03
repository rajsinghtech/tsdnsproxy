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
		{"TSDNSPROXY_CACHE_TTL", "30", `TSDNSPROXY_CACHE_TTL="30" is not valid for -cache-ttl`},
		{"TSDNSPROXY_QUERY_TIMEOUT", "fast", "-query-timeout"},
		{"TSDNSPROXY_MAX_INFLIGHT", "10abc", "-max-inflight: want a whole number"},
		{"TSDNSPROXY_UI_HISTORY", "1e3", "-ui-history"},
		{"TSDNSPROXY_RATE_LIMIT", "ten", "-rate-limit: want a number"},
		{"TSDNSPROXY_ACCEPT_ROUTES", "maybe", "-accept-routes: want true or false"},
		{"TSDNSPROXY_DNS_CACHE", "enabled", "-dns-cache"},
	} {
		env := map[string]string{tc.key: tc.value}
		_, err := Parse(nil, func(k string) string { return env[k] })
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s=%s: err %v, want %q", tc.key, tc.value, err, tc.want)
		}
	}
}

func TestParseReportsEveryBadEnvValue(t *testing.T) {
	env := map[string]string{"TSDNSPROXY_CACHE_TTL": "30", "TSDNSPROXY_RATE_BURST": "x"}
	_, err := Parse(nil, func(k string) string { return env[k] })
	if err == nil || !strings.Contains(err.Error(), "-cache-ttl") || !strings.Contains(err.Error(), "-rate-burst") {
		t.Fatalf("err %v", err)
	}
}

func TestFlagOverridesBadEnvValue(t *testing.T) {
	env := map[string]string{"TSDNSPROXY_CACHE_TTL": "30"}
	cfg, err := Parse([]string{"-cache-ttl", "45s"}, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CacheTTL != 45*time.Second {
		t.Fatalf("cache ttl %v", cfg.CacheTTL)
	}
}
