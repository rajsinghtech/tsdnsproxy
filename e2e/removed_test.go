package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// removedEnv lists every TSDNSPROXY_* variable removed in v1.2.1 with a
// sample value and the words, any one of which, the startup error must use
// to name the replacement on the line that names the variable.
var removedEnv = []struct {
	name, value string
	repl        []string
}{
	{"TSDNSPROXY_SERVICE", "svc:dns", []string{"TSDNSPROXY_LISTEN_ADDRS", "-listen-addrs"}},
	{"TSDNSPROXY_ACCEPT_ROUTES", "true", []string{"tailnet://"}},
	{"TSDNSPROXY_DIAL", "direct", []string{"direct://", "tailnet://"}},
	{"TSDNSPROXY_DNS_CACHE", "false", []string{"TSDNSPROXY_CACHE_SIZE", "-cache-size"}},
	{"TSDNSPROXY_SERVE_STALE_CLIENT_TIMEOUT", "1.8s", []string{"1.8s", "fixed"}},
	{"TSDNSPROXY_CACHE_PREFETCH", "true", []string{"always"}},
	{"TSDNSPROXY_QUERY_TIMEOUT", "10s", []string{"derived", "-upstream-timeout", "TSDNSPROXY_UPSTREAM_TIMEOUT", "timeout"}},
	{"TSDNSPROXY_MAX_MESSAGE_BYTES", "65535", []string{"65535", "fixed"}},
	{"TSDNSPROXY_METRICS_CALLER_WINDOW", "5m", []string{"5m", "fixed"}},
	{"TSDNSPROXY_RULES_ONLY", "true", []string{"TSDNSPROXY_GRANTS", "-grants"}},
	{"TSDNSPROXY_REFUSE_UNMATCHED", "true", []string{"TSDNSPROXY_UNMATCHED", "-unmatched"}},
	{"TSDNSPROXY_CACHE_TTL", "5m", []string{"TSDNSPROXY_PEER_CACHE_TTL", "-peer-cache-ttl"}},
	{"TSDNSPROXY_UI_CAP", capUI, []string{"TSDNSPROXY_UI_VIEWERS", "-ui-viewers"}},
	{"TSDNSPROXY_UI_GROUPS", "dns-viewers", []string{"TSDNSPROXY_UI_VIEWERS", "-ui-viewers"}},
	{"TSDNSPROXY_UI_AUDIT_CAP", capAudit, []string{"TSDNSPROXY_UI_AUDITORS", "-ui-auditors"}},
	{"TSDNSPROXY_UI_AUDIT_GROUPS", "dns-admins", []string{"TSDNSPROXY_UI_AUDITORS", "-ui-auditors"}},
	{"TSDNSPROXY_UI_TRUSTED_PROXY_CIDRS", "10.0.0.0/8", []string{"TSDNSPROXY_UI_TRUSTED_PROXIES", "-ui-trusted-proxies"}},
	{"TSDNSPROXY_UI_TRUSTED_PROXY_TAGS", "tag:proxy", []string{"TSDNSPROXY_UI_TRUSTED_PROXIES", "-ui-trusted-proxies"}},
	{"TSDNSPROXY_UI_USER_HEADER", "Tailscale-User-Login", []string{"Tailscale-User-Login"}},
	{"TSDNSPROXY_UI_NAME_HEADER", "Tailscale-User-Name", []string{"Tailscale-User-Name"}},
	{"TSDNSPROXY_UI_GROUPS_HEADER", "X-Tailscale-Groups", []string{"X-Tailscale-Groups"}},
	{"TSDNSPROXY_UI_LOCAL_ADDR", "127.0.0.1:8081", []string{"TSDNSPROXY_HTTP_ADDR", "-http-addr"}},
	{"TSDNSPROXY_IMAGE", "ghcr.io/example/tsdnsproxy:1.2.0", []string{"removed", "no replacement", "unused"}},
}

// removedEnvChecks sets each removed variable alone on an otherwise valid
// configuration. The process must exit non-zero, and its output must name
// the variable and its replacement. A control run with none of them set
// must not exit with an env error.
func (r *run) removedEnvChecks() {
	base := map[string]string{"TS_AUTHKEY": "tskey-auth-e2e", "TS_CONTROLURL": "http://127.0.0.1:9", "TSDNSPROXY_OVERRIDE_DNS": "127.0.0.1:53"}
	code, out := RunOnce(r.image, nil, base, 8*time.Second)
	r.rec("removed-env", "E0", "control: valid env with no removed variable", "keeps running (no env error)",
		fmt.Sprintf("exit=%d: %s", code, lastLine(out)), code == -1)
	for i, v := range removedEnv {
		env := map[string]string{v.name: v.value}
		for k, val := range base {
			env[k] = val
		}
		code, out := RunOnce(r.image, nil, env, 8*time.Second)
		msg := lineWith(out, v.name)
		named := false
		for _, w := range v.repl {
			if msg != "" && strings.Contains(msg, w) {
				named = true
			}
		}
		if msg == "" {
			msg = lastLine(out)
		}
		got := fmt.Sprintf("exit=%d, names var=%v, names replacement=%v: %s", code, strings.Contains(out, v.name), named, msg)
		r.rec("removed-env", fmt.Sprintf("E%d", i+1), v.name+"="+v.value+" stops startup and names the replacement",
			"non-zero exit; message names "+strings.Join(v.repl, " or "), got,
			code > 0 && strings.Contains(out, v.name) && named)
	}
}

func lineWith(out, s string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, s) {
			l = strings.TrimSpace(l)
			if len(l) > 400 {
				l = l[:400]
			}
			return l
		}
	}
	return ""
}

// shippedFilesCheck scans the checkout in E2E_SRC: the k8s manifests and
// the Dockerfile must set none of the removed variables or flags.
func (r *run) shippedFilesCheck() {
	src := os.Getenv("E2E_SRC")
	if src == "" {
		r.na("removed-env", "K1", "shipped k8s manifests and Dockerfile", "E2E_SRC not set")
		return
	}
	files, _ := filepath.Glob(filepath.Join(src, "k8s", "*.yaml"))
	files = append(files, filepath.Join(src, "Dockerfile"))
	sort.Strings(files)
	var envHits, mentions, flagHits []string
	removedFlags := []string{"service", "accept-routes", "dial", "dns-cache", "serve-stale-client-timeout", "cache-prefetch",
		"query-timeout", "max-message-bytes", "metrics-caller-window", "rules-only", "refuse-unmatched", "cache-ttl",
		"ui-cap", "ui-groups", "ui-audit-cap", "ui-audit-groups", "ui-trusted-proxy-cidrs", "ui-trusted-proxy-tags",
		"ui-user-header", "ui-name-header", "ui-groups-header", "ui-local-addr"}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		rel, _ := filepath.Rel(src, f)
		for _, v := range removedEnv {
			set := regexp.MustCompile(`(?m)^[^#\n]*(name:\s*["']?` + v.name + `["']?\s*$|\b` + v.name + `=|^\s*ENV\s[^#\n]*\b` + v.name + `\b)`)
			switch {
			case set.Match(b):
				envHits = append(envHits, rel+": "+v.name)
			case regexp.MustCompile(`\b` + v.name + `\b`).Match(b):
				mentions = append(mentions, rel+": "+v.name)
			}
		}
		for _, fl := range removedFlags {
			if regexp.MustCompile(`(^|[\s"'\[,])--?` + regexp.QuoteMeta(fl) + `([=\s"',\]]|$)`).Match(b) {
				flagHits = append(flagHits, rel+": -"+fl)
			}
		}
	}
	got := fmt.Sprintf("scanned %d files; none found", len(files))
	if len(envHits) > 0 {
		got = fmt.Sprintf("scanned %d files; found %s", len(files), strings.Join(envHits, ", "))
	}
	r.rec("removed-env", "K1", "shipped k8s manifests and Dockerfile set no removed TSDNSPROXY_* variable", "none", got, len(envHits) == 0)
	if len(mentions) > 0 {
		r.add(Check{Area: "removed-env", ID: "K3", Name: "removed variables mentioned outside a setting (comments)", Expect: "none", Got: strings.Join(mentions, ", "), Status: "info"})
	}
	got = "none found"
	if len(flagHits) > 0 {
		got = strings.Join(flagHits, ", ")
	}
	r.rec("removed-env", "K2", "shipped k8s manifests and Dockerfile pass no removed flag", "none", got, len(flagHits) == 0)
}

var removedFlagNames = []string{"service", "accept-routes", "dial", "dns-cache", "serve-stale-client-timeout", "cache-prefetch",
	"query-timeout", "max-message-bytes", "metrics-caller-window", "rules-only", "refuse-unmatched", "cache-ttl",
	"ui-cap", "ui-groups", "ui-audit-cap", "ui-audit-groups", "ui-trusted-proxy-cidrs", "ui-trusted-proxy-tags",
	"ui-user-header", "ui-name-header", "ui-groups-header", "ui-local-addr"}

// removedFlagChecks passes each removed flag alone. The process must exit
// non-zero with a line that names the flag and says what to use instead.
func (r *run) removedFlagChecks() {
	var bad []string
	for _, f := range removedFlagNames {
		code, out := RunOnce(r.image, []string{"-" + f + "=x"}, nil, 15*time.Second)
		line := lineWith(out, "-"+f+" was removed")
		if code <= 0 || line == "" || !(strings.Contains(line, "use ") || strings.Contains(line, "unset") || strings.Contains(line, "fixed") || strings.Contains(line, "always")) {
			bad = append(bad, fmt.Sprintf("-%s (exit=%d: %s)", f, code, lastLine(out)))
		}
	}
	got := fmt.Sprintf("all %d exit non-zero naming a replacement", len(removedFlagNames))
	if len(bad) > 0 {
		got = strings.Join(bad, "; ")
	}
	r.rec("flags", "F4", fmt.Sprintf("each of the %d removed flags stops startup and names the replacement", len(removedFlagNames)), "non-zero exit, message names the replacement", got, len(bad) == 0)
}
