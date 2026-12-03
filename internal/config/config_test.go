package config

import (
	"strings"
	"testing"
	"time"
)

func TestParseDefaults(t *testing.T) {
	cfg, err := parse(nil, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Hostname != "tsdnsproxy" || cfg.LogLevel != "info" || cfg.LogQueries {
		t.Fatalf("%+v", cfg)
	}
	if cfg.PeerCacheTTL != 5*time.Minute || cfg.MaxInflight != 100 || cfg.MaxUDPBytes != 1232 {
		t.Fatalf("defaults %+v", cfg)
	}
	if cfg.HTTPAddr != ":8080" || cfg.RateLimit != 0 {
		t.Fatalf("%+v", cfg)
	}
	if cfg.AnswerCacheSize != 4096 || cfg.AnswerMinTTL != 5*time.Second || cfg.AnswerMaxTTL != time.Hour {
		t.Fatalf("answer cache defaults %+v", cfg)
	}
	if cfg.UIAddr != ":80" || cfg.UIHistory != 1000 || cfg.UICap != "" || cfg.UIAuditCap != "" {
		t.Fatalf("ui defaults %+v", cfg)
	}
	if cfg.UIUserHeader != "Tailscale-User-Login" || cfg.UINameHeader != "Tailscale-User-Name" || cfg.UIGroupsHeader != "X-Tailscale-Groups" {
		t.Fatalf("header defaults %+v", cfg)
	}
	if cfg.UITrustedProxyTags != nil || cfg.UIGroups != nil || cfg.UIAuditGroups != nil {
		t.Fatalf("proxy defaults %+v", cfg)
	}
	if cfg.UILocalAddr != "" || cfg.UITrustedProxyCIDRs != nil {
		t.Fatalf("local ui defaults %+v", cfg)
	}
	if cfg.MetricsRuleLimit != 100 || cfg.MetricsCallerWindow != 5*time.Minute {
		t.Fatalf("metrics defaults %+v", cfg)
	}
	if cfg.UpstreamTimeout != 2*time.Second || cfg.UpstreamRetries != 1 {
		t.Fatalf("upstream defaults %+v", cfg)
	}
	if cfg.ServeStale != time.Hour {
		t.Fatalf("stale defaults %+v", cfg)
	}
}

func TestParseUpstreamAndStale(t *testing.T) {
	env := map[string]string{
		"TSDNSPROXY_UPSTREAM_TIMEOUT": "500ms",
		"TSDNSPROXY_UPSTREAM_RETRIES": "3",
		"TSDNSPROXY_SERVE_STALE":      "24h",
	}
	cfg, err := parse([]string{"-upstream-retries", "0"}, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UpstreamTimeout != 500*time.Millisecond || cfg.UpstreamRetries != 0 {
		t.Fatalf("upstream %+v", cfg)
	}
	if cfg.ServeStale != 24*time.Hour {
		t.Fatalf("stale %+v", cfg)
	}
	if cfg, err := parse([]string{"-serve-stale", "0"}, nil); err != nil || cfg.ServeStale != 0 {
		t.Fatalf("serve-stale off: %v %v", cfg.ServeStale, err)
	}
}

func TestParseEnvAndFlags(t *testing.T) {
	env := map[string]string{
		"TS_AUTHKEY":                "tskey-auth-example",
		"TSDNSPROXY_LOG_LEVEL":      "debug",
		"TSDNSPROXY_PEER_CACHE_TTL": "1m",
		"TSDNSPROXY_RATE_LIMIT":     "10",
		"TSDNSPROXY_DIAL":           "direct",
		"TSDNSPROXY_LOG_QUERIES":    "true",

		"TSDNSPROXY_METRICS_CALLER_WINDOW": "1m",
	}
	cfg, err := parse([]string{"-hostname", "dns", "-max-inflight", "8", "-metrics-rule-limit", "20"}, func(k string) string {
		return env[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AuthKey != "tskey-auth-example" || cfg.Hostname != "dns" {
		t.Fatalf("%+v", cfg)
	}
	if cfg.LogLevel != "debug" || !cfg.LogQueries || cfg.PeerCacheTTL != time.Minute || cfg.RateLimit != 10 || cfg.MaxInflight != 8 {
		t.Fatalf("%+v", cfg)
	}
	if cfg.MetricsRuleLimit != 20 || cfg.MetricsCallerWindow != time.Minute {
		t.Fatalf("metrics %+v", cfg)
	}
}

func TestParseRejectsBadValues(t *testing.T) {
	cases := [][]string{
		{"-peer-cache-ttl", "0"},
		{"-query-timeout", "10s"},
		{"-max-inflight", "0"},
		{"-max-message-bytes", "11"},
		{"-max-udp-bytes", "100"},
		{"-rate-limit", "-1"},
		{"-rate-burst", "0"},
		{"-log-level", "loud"},
		{"-http-addr", "not an address"},
		{"-grants=false"},
		{"-unmatched", "drop"},
		{"-cache-size", "-1"},
		{"-cache-min-ttl", "-1s"},
		{"-cache-max-ttl", "0"},
		{"-cache-min-ttl", "2h", "-cache-max-ttl", "1h"},
		{"-ui-history", "-1"},
		{"-ui-addr", "not an address"},
		{"-ui-user-header", ""},
		{"-ui-user-header", "Bad Header"},
		{"-ui-groups", "dns admins"},
		{"-ui-trusted-proxy-tags", "tag proxy"},
		{"-ui-local-addr", "not an address"},
		{"-ui-local-addr", "127.0.0.1:8081"},
		{"-ui-trusted-proxy-cidrs", "not-a-cidr"},
		{"-ui-trusted-proxy-cidrs", "10.0.0.0/99"},
		{"-metrics-rule-limit", "0"},
		{"-metrics-caller-window", "0"},
		{"-upstream-timeout", "10ms"},
		{"-upstream-timeout", "1m"},
		{"-upstream-retries", "-1"},
		{"-upstream-retries", "6"},
		{"-serve-stale", "-1s"},
		{"-serve-stale", "200h"},
	}
	for _, args := range cases {
		if _, err := parse(args, nil); err == nil {
			t.Fatalf("args %s was accepted", strings.Join(args, " "))
		}
	}
}

func TestParseCacheOff(t *testing.T) {
	cfg, err := parse(nil, func(k string) string {
		if k == "TSDNSPROXY_CACHE_SIZE" {
			return "0"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AnswerCacheSize != 0 {
		t.Fatalf("%+v", cfg)
	}
	for _, args := range [][]string{{"-dns-cache=false"}, {"-cache-prefetch"}, {"-serve-stale-client-timeout", "1s"}} {
		if _, err := parse(args, nil); err == nil {
			t.Errorf("parse(%q) accepted a removed flag", args)
		}
	}
	uiOff, err := parse([]string{"-ui-addr", "-"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if uiOff.UIAddr != "" {
		t.Fatalf("ui addr %q", uiOff.UIAddr)
	}
}

func TestParseUIProxyFlags(t *testing.T) {
	cfg, err := parse(nil, func(k string) string {
		switch k {
		case "TSDNSPROXY_UI_TRUSTED_PROXY_TAGS":
			return "tag:proxy, tag:proxy"
		case "TSDNSPROXY_UI_GROUPS":
			return "dns-admins, dns-readers"
		case "TSDNSPROXY_UI_AUDIT_GROUPS":
			return "dns-auditors"
		case "TSDNSPROXY_UI_USER_HEADER":
			return "X-User"
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.UITrustedProxyTags, ",") != "tag:proxy" {
		t.Fatalf("tags %v", cfg.UITrustedProxyTags)
	}
	if strings.Join(cfg.UIGroups, ",") != "dns-admins,dns-readers" || strings.Join(cfg.UIAuditGroups, ",") != "dns-auditors" {
		t.Fatalf("groups %+v", cfg)
	}
	if cfg.UIUserHeader != "X-User" || cfg.UINameHeader != "Tailscale-User-Name" {
		t.Fatalf("headers %+v", cfg)
	}
	local, err := parse([]string{"-ui-local-addr", "0.0.0.0:8081", "-ui-trusted-proxy-cidrs", "192.0.2.0/24, 10.0.0.0/8, 10.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if local.UILocalAddr != "0.0.0.0:8081" || len(local.UITrustedProxyCIDRs) != 2 {
		t.Fatalf("local %+v", local)
	}
	flagged, err := parse([]string{"-ui-groups", "dns-admins", "-ui-trusted-proxy-tags", "tag:edge"}, func(k string) string {
		if k == "TSDNSPROXY_UI_GROUPS" {
			return "dns-readers"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(flagged.UIGroups, ",") != "dns-admins" || strings.Join(flagged.UITrustedProxyTags, ",") != "tag:edge" {
		t.Fatalf("flags did not override env: %+v", flagged)
	}
}

func TestParseLogLevel(t *testing.T) {
	if _, err := ParseLogLevel("warn"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseLogLevel("nope"); err == nil {
		t.Fatal("expected error")
	}
}

func TestParseWorkloadIdentity(t *testing.T) {
	env := map[string]string{
		"TS_CLIENT_ID":            "Tabc-kdef?preauthorized=true",
		"TSDNSPROXY_SPIFFE_AGENT": "spiffe-agent.example.svc:8443",
	}
	cfg, err := parse(nil, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientIDBase() != "Tabc-kdef" {
		t.Fatalf("ClientIDBase = %q", cfg.ClientIDBase())
	}
	if cfg.Audience() != "api.tailscale.com/Tabc-kdef" {
		t.Fatalf("Audience = %q", cfg.Audience())
	}
	if cfg.SPIFFEAgentCA != "/etc/agent-ca/ca.crt" || cfg.SPIFFEAgentToken != "/var/run/secrets/tokens/agent-token" {
		t.Fatalf("agent defaults = %q %q", cfg.SPIFFEAgentCA, cfg.SPIFFEAgentToken)
	}
}

func TestParseWorkloadIdentityRejects(t *testing.T) {
	for _, args := range [][]string{
		{"-client-id", "T1-k1"},
		{"-id-token-file", "/tmp/t"},
		{"-client-id", "T1-k1", "-id-token", "x", "-id-token-file", "/tmp/t"},
		{"-client-id", "T1-k1", "-id-token", "x", "-auth-key", "tskey-x"},
		{"-client-id", "T1-k1", "-id-token", "x", "-id-token-audience", "aud"},
	} {
		if _, err := parse(args, nil); err == nil {
			t.Errorf("Parse(%q) accepted", args)
		}
	}
}

func TestParseUnmatchedAndGrants(t *testing.T) {
	cfg, err := parse(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Unmatched != UnmatchedForward || cfg.RefuseUnmatched() || !cfg.Grants {
		t.Fatalf("defaults: unmatched %q grants %v", cfg.Unmatched, cfg.Grants)
	}
	cfg, err = parse(nil, func(k string) string {
		switch k {
		case "TSDNSPROXY_UNMATCHED":
			return " Refuse "
		case "TSDNSPROXY_GRANTS":
			return "false"
		case "TSDNSPROXY_RULES_FILE":
			return "/etc/tsdnsproxy/rules.json"
		}
		return ""
	})
	if err != nil || !cfg.RefuseUnmatched() || cfg.Grants {
		t.Fatalf("env: %v unmatched %q grants %v", err, cfg.Unmatched, cfg.Grants)
	}
	cfg, err = parse([]string{"-unmatched", "forward"}, func(k string) string {
		if k == "TSDNSPROXY_UNMATCHED" {
			return "refuse"
		}
		return ""
	})
	if err != nil || cfg.RefuseUnmatched() {
		t.Fatalf("flag over env: %v %q", err, cfg.Unmatched)
	}
	for _, args := range [][]string{{"-rules-only"}, {"-refuse-unmatched"}, {"-cache-ttl", "1m"}} {
		if _, err := parse(args, nil); err == nil {
			t.Errorf("parse(%q) accepted a removed flag", args)
		}
	}
}
func TestParseRejectsStartupErrors(t *testing.T) {
	if _, err := Parse(nil, nil); err == nil || !strings.Contains(err.Error(), "auth-key or client-id is required") {
		t.Fatalf("no credentials: %v", err)
	}
	for _, args := range [][]string{
		{"-cap-name", "not a cap"},
		{"-cap-name", " "},
		{"-grants=false"},
		{"-unmatched", "drop"},
	} {
		if _, err := parse(args, nil); err == nil {
			t.Errorf("parse(%q) accepted", args)
		}
	}
	cfg, err := parse([]string{"-cap-name", " example.com/cap/dns "}, nil)
	if err != nil || cfg.CapName != "example.com/cap/dns" {
		t.Fatalf("cap-name trim: %q %v", cfg.CapName, err)
	}
}

func TestParseServiceListener(t *testing.T) {
	for _, tt := range []struct {
		entry   string
		want    ServiceListener
		ok      bool
		wantErr string
	}{
		{entry: "tailscale"},
		{entry: "0.0.0.0:53"},
		{entry: "svc:dns", want: ServiceListener{Name: "svc:dns", Port: 53}, ok: true},
		{entry: " service:dns ", want: ServiceListener{Name: "svc:dns", Port: 53}, ok: true},
		{entry: "svc:dns@5353", want: ServiceListener{Name: "svc:dns", Port: 5353}, ok: true},
		{entry: "svc:", ok: true, wantErr: "svc:"},
		{entry: "svc:dns@0", ok: true, wantErr: "invalid port"},
		{entry: "svc:dns@99999", ok: true, wantErr: "invalid port"},
		{entry: "svc:-dns", ok: true, wantErr: "not a valid DNS label"},
	} {
		got, ok, err := ParseServiceListener(tt.entry)
		if ok != tt.ok {
			t.Errorf("%q: ok = %v", tt.entry, ok)
		}
		if tt.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("%q: err = %v, want %q", tt.entry, err, tt.wantErr)
			}
			continue
		}
		if err != nil || got != tt.want {
			t.Errorf("%q = %+v, %v", tt.entry, got, err)
		}
	}
}

func TestParseListenAddrsServices(t *testing.T) {
	if _, err := parse([]string{"-listen-addrs", "tailscale,svc:dns@99999"}, nil); err == nil || !strings.Contains(err.Error(), "listen-addrs") {
		t.Fatalf("bad service port accepted: %v", err)
	}
	if _, err := parse([]string{"-service", "svc:dns"}, nil); err == nil {
		t.Fatal("-service is still accepted")
	}
	got, err := ServiceListeners("tailscale, svc:dns, service:alt@5353")
	if err != nil || len(got) != 2 || got[1] != (ServiceListener{Name: "svc:alt", Port: 5353}) {
		t.Fatalf("ServiceListeners = %+v, %v", got, err)
	}
}

func TestParseRejectsRemovedDialFlags(t *testing.T) {
	for _, args := range [][]string{{"-dial", "direct"}, {"-accept-routes"}} {
		if _, err := parse(args, nil); err == nil {
			t.Errorf("parse(%q) accepted a removed flag", args)
		}
	}
}
