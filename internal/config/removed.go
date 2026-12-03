package config

import (
	"errors"
	"fmt"
	"strings"
)

// removedSetting is a flag and its environment variable that were removed
// in v1.2.1. FlagHint and EnvHint finish the error: the replacement, or
// the value that is now fixed.
type removedSetting struct {
	Flag, FlagHint string
	Env, EnvHint   string
}

// removedSettings lists every flag and environment variable removed in
// v1.2.1. Setting any of them stops startup with an error that names the
// replacement, so a value left over from an older deployment cannot be
// dropped without notice.
var removedSettings = []removedSetting{
	{"service", "use svc:<name> in -listen-addrs", "TSDNSPROXY_SERVICE", "use svc:<name> in TSDNSPROXY_LISTEN_ADDRS"},
	{"accept-routes", "use tailnet:// on the upstreams that need subnet routes", "TSDNSPROXY_ACCEPT_ROUTES", "use tailnet:// on the upstreams that need subnet routes"},
	{"dial", "use direct:// or tailnet:// on each upstream", "TSDNSPROXY_DIAL", "use direct:// or tailnet:// on each upstream"},
	{"dns-cache", "use -cache-size=0", "TSDNSPROXY_DNS_CACHE", "use TSDNSPROXY_CACHE_SIZE=0"},
	{"serve-stale-client-timeout", "it is fixed at 1.8s", "TSDNSPROXY_SERVE_STALE_CLIENT_TIMEOUT", "it is fixed at 1.8s"},
	{"cache-prefetch", "prefetch is always on", "TSDNSPROXY_CACHE_PREFETCH", "prefetch is always on"},
	{"query-timeout", "use -upstream-timeout and -upstream-retries, which the query deadline is derived from", "TSDNSPROXY_QUERY_TIMEOUT", "use TSDNSPROXY_UPSTREAM_TIMEOUT and TSDNSPROXY_UPSTREAM_RETRIES, which the query deadline is derived from"},
	{"max-message-bytes", "it is fixed at 65535", "TSDNSPROXY_MAX_MESSAGE_BYTES", "it is fixed at 65535"},
	{"metrics-caller-window", "it is fixed at 5m", "TSDNSPROXY_METRICS_CALLER_WINDOW", "it is fixed at 5m"},
	{"rules-only", "use -grants=false", "TSDNSPROXY_RULES_ONLY", "use TSDNSPROXY_GRANTS=false"},
	{"refuse-unmatched", "use -unmatched=refuse", "TSDNSPROXY_REFUSE_UNMATCHED", "use TSDNSPROXY_UNMATCHED=refuse"},
	{"cache-ttl", "use -peer-cache-ttl", "TSDNSPROXY_CACHE_TTL", "use TSDNSPROXY_PEER_CACHE_TTL"},
	{"ui-cap", "use -ui-viewers", "TSDNSPROXY_UI_CAP", "use TSDNSPROXY_UI_VIEWERS"},
	{"ui-groups", "use -ui-viewers", "TSDNSPROXY_UI_GROUPS", "use TSDNSPROXY_UI_VIEWERS"},
	{"ui-audit-cap", "use -ui-auditors", "TSDNSPROXY_UI_AUDIT_CAP", "use TSDNSPROXY_UI_AUDITORS"},
	{"ui-audit-groups", "use -ui-auditors", "TSDNSPROXY_UI_AUDIT_GROUPS", "use TSDNSPROXY_UI_AUDITORS"},
	{"ui-trusted-proxy-cidrs", "use -ui-trusted-proxies", "TSDNSPROXY_UI_TRUSTED_PROXY_CIDRS", "use TSDNSPROXY_UI_TRUSTED_PROXIES"},
	{"ui-trusted-proxy-tags", "use -ui-trusted-proxies", "TSDNSPROXY_UI_TRUSTED_PROXY_TAGS", "use TSDNSPROXY_UI_TRUSTED_PROXIES"},
	{"ui-user-header", "Tailscale-User-Login is always read", "TSDNSPROXY_UI_USER_HEADER", "Tailscale-User-Login is always read"},
	{"ui-name-header", "Tailscale-User-Name is always read", "TSDNSPROXY_UI_NAME_HEADER", "Tailscale-User-Name is always read"},
	{"ui-groups-header", "X-Tailscale-Groups is always read", "TSDNSPROXY_UI_GROUPS_HEADER", "X-Tailscale-Groups is always read"},
	{"ui-local-addr", "use a CIDR in -ui-trusted-proxies, which serves the UI on -http-addr", "TSDNSPROXY_UI_LOCAL_ADDR", "use a CIDR in TSDNSPROXY_UI_TRUSTED_PROXIES, which serves the UI on TSDNSPROXY_HTTP_ADDR"},
	{"", "", "TSDNSPROXY_IMAGE", "unset it"},
}

// removedFlagArg reports a removed flag in args, naming its replacement.
func removedFlagArg(args []string) error {
	for _, a := range args {
		if a == "--" {
			return nil
		}
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
		for _, r := range removedSettings {
			if r.Flag != "" && r.Flag == name {
				return fmt.Errorf("-%s was removed in v1.2.1; %s", r.Flag, r.FlagHint)
			}
		}
	}
	return nil
}

// removedEnv reports every removed environment variable that is set, even
// to an empty-looking value, naming each replacement.
func removedEnv(getenv func(string) string) error {
	var errs []error
	for _, r := range removedSettings {
		if getenv(r.Env) != "" {
			errs = append(errs, fmt.Errorf("%s was removed in v1.2.1; %s", r.Env, r.EnvHint))
		}
	}
	return errors.Join(errs...)
}
