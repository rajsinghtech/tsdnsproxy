package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

// Profiles select the flag names for the build under test.
//   - v120: v1.2.0
//   - legacy: main before the simplification PRs (old flag names, plus
//     -ui-local-addr and -ui-trusted-proxy-cidrs)
//   - v121: final v1.2.1 flag names
const (
	profV120   = "v120"
	profLegacy = "legacy"
	profV121   = "v121"
)

const (
	capDNS   = "example.com/cap/dns"
	capUI    = "example.com/cap/dns-ui"
	capAudit = "example.com/cap/dns-audit"
)

type Check struct {
	Area   string `json:"area"`
	ID     string `json:"id"`
	Name   string `json:"name"`
	Expect string `json:"expect"`
	Got    string `json:"got"`
	Status string `json:"status"` // pass, fail, n/a, info
	Mode   string `json:"mode"`   // real or simulated
}

type Latency struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	N      int    `json:"n"`
	Errors int    `json:"errors"`
	P50us  int64  `json:"p50_us"`
	P99us  int64  `json:"p99_us"`
}

type Report struct {
	Label       string         `json:"label"`
	Image       string         `json:"image"`
	Profile     string         `json:"profile"`
	Version     string         `json:"version"`
	Started     time.Time      `json:"started"`
	Checks      []Check        `json:"checks"`
	Latency     []Latency      `json:"latency"`
	HealthBody  map[string]any `json:"health_body"`
	MetricNames []string       `json:"metric_names"`
	Notes       []string       `json:"notes"`
}

type run struct {
	t       *testing.T
	rep     *Report
	profile string
	image   string
	tn      *Tailnet
	dir     string
	ups     map[string]*Upstream
}

func (r *run) rec(area, id, name, expect, got string, pass bool) {
	st := "fail"
	if pass {
		st = "pass"
	}
	r.add(Check{Area: area, ID: id, Name: name, Expect: expect, Got: got, Status: st, Mode: "real"})
}

func (r *run) add(c Check) {
	if c.Mode == "" {
		c.Mode = "real"
	}
	r.rep.Checks = append(r.rep.Checks, c)
	r.t.Logf("[%s] %s %s: expect %q got %q", c.Status, c.ID, c.Name, c.Expect, c.Got)
}

func (r *run) na(area, id, name, why string) {
	r.add(Check{Area: area, ID: id, Name: name, Status: "n/a", Got: why})
}

func (r *run) note(f string, a ...any) { r.rep.Notes = append(r.rep.Notes, fmt.Sprintf(f, a...)) }

func TestUpgrade(t *testing.T) {
	image := os.Getenv("E2E_IMAGE")
	if image == "" {
		t.Skip("E2E_IMAGE not set")
	}
	prof := os.Getenv("E2E_PROFILE")
	label := os.Getenv("E2E_LABEL")
	outDir := os.Getenv("E2E_OUT")
	r := &run{t: t, profile: prof, image: image, rep: &Report{Label: label, Image: image, Profile: prof, Started: time.Now().UTC()}}
	defer func() {
		if outDir == "" {
			return
		}
		b, _ := json.MarshalIndent(r.rep, "", "  ")
		_ = os.WriteFile(filepath.Join(outDir, "results-"+label+".json"), b, 0o644)
	}()
	r.dir = t.TempDir()
	_ = os.Chmod(r.dir, 0o755)

	only := os.Getenv("E2E_ONLY")
	if only == "removed" {
		r.removedEnvChecks()
		r.shippedFilesCheck()
		return
	}
	if only == "" {
		r.startupChecks()
		r.removedEnvChecks()
		r.shippedFilesCheck()
	}

	r.tn = StartTailnet(t)
	r.startUpstreams()
	alice := StartClient(t, r.tn, "alice")
	bob := StartClient(t, r.tn, "bob")
	carol := StartClient(t, r.tn, "carol")
	proxyNode := StartClient(t, r.tn, "uiproxy", "tag:proxy")
	clients := map[string]*tsnet.Server{"alice": alice, "bob": bob, "carol": carol, "uiproxy": proxyNode}

	r.functional(clients)
	if only == "" {
		r.manifestFlagSets(alice)
		r.auditFallback(clients)
	}
}

// --- upstreams and rules ---

func (r *run) startUpstreams() {
	t := r.t
	r.ups = map[string]*Upstream{}
	r.ups["default"] = StartUpstream(t, "default", map[string]Answer{
		"nx.unmatched.example.":     {RCode: dnsmessage.RCodeNameError},
		"empty.zone.example.":       {A: []string{"192.0.2.99"}, TTL: 60},
		"cached.unmatched.example.": {A: []string{"192.0.2.1"}, TTL: 3600},
	}, &Answer{A: []string{"192.0.2.1"}, TTL: 60})
	r.ups["backend"] = StartUpstream(t, "backend", map[string]Answer{
		"app.example.internal.":    {A: []string{"10.0.0.1", "10.0.0.2"}, TTL: 120},
		"nx.example.internal.":     {RCode: dnsmessage.RCodeNameError},
		"nodata.example.internal.": {},
		"api.example.internal.":    {A: []string{"10.1.2.3"}, TTL: 120},
	}, nil)
	r.ups["zone"] = StartUpstream(t, "zone", map[string]Answer{
		"db.zone.example.":    {A: []string{"10.2.0.5"}, TTL: 120},
		"pub.zone.example.":   {A: []string{"192.0.2.50"}, TTL: 120},
		"empty.zone.example.": {},
	}, nil)
	r.ups["grant"] = StartUpstream(t, "grant", nil, &Answer{A: []string{"10.9.9.9"}, TTL: 60})
}

func (r *run) rulesJSON(staticA string, extra string) string {
	return fmt.Sprintf(`{
  "example.internal": {"dns": ["direct://%s"], "translateid": 1, "allowips": ["10.0.0.0/8"]},
  "zone.example": {"dns": ["direct://%s"], "translateid": 2, "zone": {"fallback": ["direct://%s"], "timeout": "500ms"}},
  "corp.example": {"dns": ["direct://%s"], "rewrite": "example.internal"},
  "static.example": {"static": {"a": [%q], "ttl": 60}%s}
}`, r.ups["backend"].Addr, r.ups["zone"].Addr, r.ups["default"].Addr, r.ups["backend"].Addr, staticA, extra)
}

func writeAtomic(t *testing.T, path, body string) {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func dnsGrant(rules string) []tailcfg.RawMessage {
	return []tailcfg.RawMessage{tailcfg.RawMessage(rules)}
}

func (r *run) grantRule() string {
	return fmt.Sprintf(`{"grant.example": {"dns": ["direct://%s"]}}`, r.ups["grant"].Addr)
}

func (r *run) setGrants(aliceDNS []tailcfg.RawMessage) {
	alice := tailcfg.PeerCapMap{capUI: {"{}"}, capAudit: {"{}"}}
	if aliceDNS != nil {
		alice[capDNS] = aliceDNS
	}
	r.tn.SetGrants(
		Grant{Srcs: []string{"alice"}, Caps: alice},
		Grant{Srcs: []string{"carol"}, Caps: tailcfg.PeerCapMap{capUI: {"{}"}}},
		Grant{Srcs: []string{"uiproxy"}, Caps: tailcfg.PeerCapMap{capUI: {"{}"}}},
	)
}

// --- flags per profile ---

type proxyOpts struct {
	host      string
	httpPort  int
	dnsPort   int
	uiLocal   int
	rulesFile bool
	ui        string // "full", "viewonly", "none"
}

func (r *run) args(o proxyOpts) []string {
	a := []string{
		"-auth-key", "tskey-auth-e2e",
		"-control-url", r.tn.URL,
		"-hostname", o.host,
		"-http-addr", fmt.Sprintf("127.0.0.1:%d", o.httpPort),
		"-listen-addrs", fmt.Sprintf("tailscale,127.0.0.1:%d", o.dnsPort),
		"-override-dns", r.ups["default"].Addr,
		"-cap-name", capDNS,
		"-ui-addr", ":80",
		"-log-level", "info",
	}
	if o.rulesFile {
		a = append(a, "-rules-file", "/rules/rules.json")
	}
	switch r.profile {
	case profV121:
		a = append(a, "-peer-cache-ttl", "2s")
	default:
		a = append(a, "-cache-ttl", "2s")
	}
	switch o.ui {
	case "full":
		switch r.profile {
		case profV121:
			a = append(a,
				"-ui-viewers", capUI+",dns-viewers",
				"-ui-auditors", capAudit+",dns-admins",
				"-ui-trusted-proxies", "tag:proxy,127.0.0.0/8")
		default:
			a = append(a,
				"-ui-cap", capUI, "-ui-audit-cap", capAudit,
				"-ui-trusted-proxy-tags", "tag:proxy",
				"-ui-groups", "dns-viewers", "-ui-audit-groups", "dns-admins")
			if r.profile == profLegacy {
				a = append(a, "-ui-local-addr", fmt.Sprintf("127.0.0.1:%d", o.uiLocal), "-ui-trusted-proxy-cidrs", "127.0.0.0/8")
			}
		}
	case "viewonly":
		switch r.profile {
		case profV121:
			a = append(a, "-ui-viewers", capUI, "-unmatched", "refuse")
		case profLegacy:
			a = append(a, "-ui-cap", capUI, "-refuse-unmatched")
		default:
			a = append(a, "-ui-cap", capUI)
		}
	}
	return a
}

// --- startup checks (no tailnet needed, or a stub control URL) ---

var v120Flags = map[string]string{
	"accept-routes": "false", "advertise-tags": "tag:tsdnsproxy", "auth-key": "", "cache-max-ttl": "1h",
	"cache-min-ttl": "5s", "cache-size": "4096", "cache-ttl": "5m", "cap-name": capDNS,
	"control-url": "http://127.0.0.1:9", "dial": "direct", "dns-cache": "true", "hostname": "tsdnsproxy",
	"http-addr": ":8080", "listen-addrs": "tailscale", "log-level": "info", "max-inflight": "100",
	"max-message-bytes": "65535", "max-udp-bytes": "1232", "override-dns": "10.0.0.53", "query-timeout": "10s",
	"rate-burst": "50", "rate-limit": "0", "rules-file": "", "rules-only": "false", "service": "",
	"state": "", "state-dir": "/tmp/x", "ui-addr": ":80", "ui-audit-cap": capAudit, "ui-audit-groups": "dns-admins",
	"ui-cap": capUI, "ui-groups": "dns-viewers", "ui-groups-header": "X-Tailscale-Groups", "ui-history": "1000",
	"ui-name-header": "Tailscale-User-Name", "ui-trusted-proxy-tags": "tag:proxy", "ui-user-header": "Tailscale-User-Login",
}

var mainOnlyFlags = map[string]string{
	"cache-prefetch": "false", "log-queries": "false", "metrics-caller-window": "5m", "metrics-rule-limit": "100",
	"refuse-unmatched": "false", "serve-stale": "1h", "serve-stale-client-timeout": "1.8s", "ui-local-addr": "",
	"ui-trusted-proxy-cidrs": "10.0.0.0/8", "upstream-retries": "1", "upstream-timeout": "2s",
}

var v121NewFlags = map[string]string{
	"ui-viewers": capUI + ",dns-viewers", "ui-auditors": capAudit + ",dns-admins", "ui-trusted-proxies": "tag:proxy,10.0.0.0/8",
	"grants": "true", "unmatched": "forward", "peer-cache-ttl": "5m",
}

func classify(out string) (accepted bool, why string) {
	if strings.Contains(out, "flag provided but not defined") {
		return false, "unknown flag"
	}
	if strings.Contains(out, "was removed in") {
		return false, "removed: " + lineWith(out, "was removed in")
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "invalid value") || strings.Contains(line, "invalid boolean") {
			return false, strings.TrimSpace(line)
		}
	}
	return true, lastLine(out)
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	l := strings.TrimSpace(lines[len(lines)-1])
	if len(l) > 160 {
		l = l[:160]
	}
	return l
}

func (r *run) flagParse(set map[string]string, area, prefix, expect string, wantAccepted bool) {
	names := make([]string, 0, len(set))
	for k := range set {
		names = append(names, k)
	}
	sort.Strings(names)
	var rejected []string
	for _, n := range names {
		code, out := RunOnce(r.image, []string{"-" + n + "=" + set[n]}, nil, 20*time.Second)
		ok, why := classify(out)
		if code == -1 {
			ok, why = true, "still running at timeout"
		}
		if !ok {
			rejected = append(rejected, n+" ("+why+")")
		}
	}
	got := "all accepted"
	if len(rejected) > 0 {
		got = fmt.Sprintf("%d of %d rejected: %s", len(rejected), len(names), strings.Join(rejected, ", "))
	}
	pass := (len(rejected) == 0) == wantAccepted
	if !wantAccepted {
		pass = len(rejected) == len(names)
	}
	c := Check{Area: area, ID: prefix, Name: fmt.Sprintf("%d flags parse", len(names)), Expect: expect, Got: got, Status: map[bool]string{true: "pass", false: "fail"}[pass]}
	if (prefix == "F1" || prefix == "F2") && r.profile == profV121 {
		c.Status = "info"
	}
	r.add(c)
}

func (r *run) startupChecks() {
	r.flagParse(v120Flags, "flags", "F1", "every v1.2.0 flag is accepted (expected to change once the simplification lands)", true)
	if r.profile != profV120 {
		r.flagParse(mainOnlyFlags, "flags", "F2", "flags added after v1.2.0 are accepted", true)
	} else {
		r.na("flags", "F2", "flags added after v1.2.0", "not in v1.2.0")
	}
	if r.profile == profV121 {
		r.removedFlagChecks()
	}
	r.flagParse(v121NewFlags, "flags", "F3", "v1.2.1 flags (-ui-viewers, -ui-auditors, -ui-trusted-proxies, -grants, -unmatched, -peer-cache-ttl) are accepted", true)

	// Bad environment value.
	ttlVar := "TSDNSPROXY_CACHE_TTL"
	if r.profile == profV121 {
		ttlVar = "TSDNSPROXY_PEER_CACHE_TTL"
	}
	code, out := RunOnce(r.image, nil, map[string]string{ttlVar: "30", "TS_AUTHKEY": "tskey-auth-e2e", "TS_CONTROLURL": "http://127.0.0.1:9", "TSDNSPROXY_OVERRIDE_DNS": "127.0.0.1:53"}, 8*time.Second)
	r.rec("startup", "S1", "bad env value "+ttlVar+"=30", "exit at startup with the variable named",
		fmt.Sprintf("exit=%d: %s", code, lastLine(out)), code > 0 && strings.Contains(out, ttlVar))
	// Rules file with an unknown field.
	rulesDir := filepath.Join(r.dir, "badrules")
	_ = os.MkdirAll(rulesDir, 0o755)
	_ = os.WriteFile(filepath.Join(rulesDir, "rules.json"), []byte(`{"example.internal": {"dns": ["10.0.0.53:53"], "dnss": ["10.0.0.54"]}}`), 0o644)
	code, out = runOnceMount(r.image, []string{"-auth-key", "tskey-auth-e2e", "-control-url", "http://127.0.0.1:9", "-override-dns", "127.0.0.1:53", "-rules-file", "/rules/rules.json"}, rulesDir, 8*time.Second)
	r.rec("grants", "S2", "-rules-file with unknown field dnss at startup", "exit at startup naming the field",
		fmt.Sprintf("exit=%d: %s", code, lastLine(out)), code > 0 && strings.Contains(out, "dnss"))
	// Empty resolv.conf without -override-dns.
	empty := filepath.Join(r.dir, "empty-resolv")
	_ = os.WriteFile(empty, nil, 0o644)
	code, out = runOnceArgs(r.image, []string{"-auth-key", "tskey-auth-e2e", "-control-url", "http://127.0.0.1:9"}, []string{"-v", empty + ":/etc/resolv.conf:ro"}, 8*time.Second)
	r.rec("startup", "S3", "empty /etc/resolv.conf and no -override-dns", "exit at startup",
		fmt.Sprintf("exit=%d: %s", code, lastLine(out)), code > 0)
}

func runOnceMount(image string, args []string, dir string, timeout time.Duration) (int, string) {
	return runOnceArgs(image, args, []string{"-v", dir + ":/rules:ro"}, timeout)
}

func runOnceArgs(image string, args, extra []string, timeout time.Duration) (int, string) {
	name := fmt.Sprintf("e2e-once-%d", time.Now().UnixNano())
	run := append([]string{"run", "-d", "--name", name, "--network", "none", "-e", "TS_NO_LOGS_NO_SUPPORT=true"}, extra...)
	run = append(run, image)
	run = append(run, args...)
	if out, err := docker(run...); err != nil {
		return -2, out
	}
	defer Remove(name)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if running, code := Running(name); !running {
			return code, Logs(name)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return -1, Logs(name) + "\n(still running at timeout)"
}

// --- functional scenario over the offline tailnet ---

func (r *run) startProxy(name string, o proxyOpts, rulesDir string) Outcome {
	mounts := map[string]string{}
	if rulesDir != "" {
		mounts[rulesDir] = "/rules:ro"
	}
	RunContainer(r.t, name, r.image, r.args(o), nil, mounts)
	return WaitOutcome(name, fmt.Sprintf("127.0.0.1:%d", o.httpPort), 90*time.Second)
}

func (r *run) proxyAddrs(host string) (v4, v6 string) {
	for i := 0; i < 50; i++ {
		ps := r.tn.NodeAddrs(host)
		if len(ps) >= 2 {
			return ps[0].Addr().String(), ps[1].Addr().String()
		}
		time.Sleep(200 * time.Millisecond)
	}
	return "", ""
}

func (r *run) functional(clients map[string]*tsnet.Server) {
	t := r.t
	alice, bob := clients["alice"], clients["bob"]
	rulesDir := filepath.Join(r.dir, "rules")
	_ = os.MkdirAll(rulesDir, 0o755)
	rulesPath := filepath.Join(rulesDir, "rules.json")
	writeAtomic(t, rulesPath, r.rulesJSON("192.0.2.10", ""))
	r.setGrants(dnsGrant(r.markedGrant()))

	o := proxyOpts{host: "dnsproxy-func", httpPort: FreePort(t), dnsPort: FreePort(t), uiLocal: FreePort(t), rulesFile: true, ui: "full"}
	name := "e2e-" + r.rep.Label + "-func"
	defer Remove(name)
	out := r.startProxy(name, o, rulesDir)
	r.rec("startup", "B0", "start with this build's flags, rules file and grants", "ready", fmt.Sprintf("ready=%v exited=%v after %s", out.Ready, out.Exited, out.Waited.Round(time.Second)), out.Ready)
	if !out.Ready {
		r.note("functional proxy did not become ready: %s", lastLine(out.Logs))
		_ = os.WriteFile(filepath.Join(os.Getenv("E2E_OUT"), "logs-"+r.rep.Label+"-func.txt"), []byte(out.Logs), 0o644)
		return
	}
	for _, line := range strings.Split(out.Logs, "\n") {
		if strings.Contains(line, `"msg":"starting"`) {
			r.rep.Version = line
		}
	}
	v4, v6 := r.proxyAddrs(o.host)
	dns4 := net.JoinHostPort(v4, "53")
	dns6 := net.JoinHostPort(v6, "53")
	aq := func(name string, qt dnsmessage.Type) Result {
		return Query(alice.Dial, "udp", dns4, name, qt, 8*time.Second)
	}
	time.Sleep(2 * time.Second)

	// 4via6 translateid
	res := aq("app.example.internal.", dnsmessage.TypeAAAA)
	want := "fd7a:115c:a1e0:b1a:0:1:a00:1,fd7a:115c:a1e0:b1a:0:1:a00:2"
	r.rec("4via6", "T1", "translateid AAAA app.example.internal (upstream A 10.0.0.1, 10.0.0.2)", "NOERROR AAAA="+want, res.String(), strings.Join(res.AAAA, ",") == want)
	r.rec("4via6", "T2", "translateid keeps upstream TTL (120)", "TTL<=120 and >60", fmt.Sprint(res.TTLs), len(res.TTLs) > 0 && res.TTLs[0] <= 120 && res.TTLs[0] > 60)
	res = aq("app.example.internal.", dnsmessage.TypeA)
	r.rec("4via6", "T3", "translateid A app.example.internal", "NOERROR no answers", res.String(), res.Err == nil && res.RCode == 0 && len(res.A) == 0)
	res = aq("nx.example.internal.", dnsmessage.TypeAAAA)
	r.rec("4via6", "T4", "translateid upstream NXDOMAIN", "NXDOMAIN SOA", res.String(), res.Err == nil && res.RCode == dnsmessage.RCodeNameError && res.HasSOA)
	res = aq("nodata.example.internal.", dnsmessage.TypeAAAA)
	r.rec("4via6", "T5", "translateid upstream NODATA", "NOERROR no answers SOA", res.String(), res.Err == nil && res.RCode == 0 && len(res.AAAA) == 0 && res.HasSOA)

	// zone
	res = aq("db.zone.example.", dnsmessage.TypeAAAA)
	r.rec("4via6", "Z1", "zone: private A 10.2.0.5 becomes 4via6 site 2", "AAAA=fd7a:115c:a1e0:b1a:0:2:a02:5", res.String(), strings.Join(res.AAAA, ",") == "fd7a:115c:a1e0:b1a:0:2:a02:5")
	res = aq("pub.zone.example.", dnsmessage.TypeA)
	r.rec("4via6", "Z2", "zone: public A passes through", "A=192.0.2.50", res.String(), strings.Join(res.A, ",") == "192.0.2.50")
	res = aq("empty.zone.example.", dnsmessage.TypeA)
	r.rec("4via6", "Z3", "zone: empty upstream answer goes to fallback", "A=192.0.2.99", res.String(), strings.Join(res.A, ",") == "192.0.2.99")

	// rewrite, static, unmatched
	res = aq("api.corp.example.", dnsmessage.TypeA)
	r.rec("rules", "R1", "rewrite api.corp.example to api.example.internal", "A=10.1.2.3", res.String(), strings.Join(res.A, ",") == "10.1.2.3")
	res = aq("static.example.", dnsmessage.TypeA)
	r.rec("rules", "R2", "static record", "A=192.0.2.10", res.String(), strings.Join(res.A, ",") == "192.0.2.10")
	res = aq("other.unmatched.example.", dnsmessage.TypeA)
	r.rec("rules", "R3", "unmatched name goes to -override-dns (bare address)", "A=192.0.2.1", res.String(), strings.Join(res.A, ",") == "192.0.2.1")

	// grants
	res = aq("g1.grant.example.", dnsmessage.TypeA)
	r.rec("grants", "G1", "alice's grant routes grant.example to her upstream", "A=10.9.9.9", res.String(), strings.Join(res.A, ",") == "10.9.9.9")
	res = Query(bob.Dial, "udp", dns4, "g1.grant.example.", dnsmessage.TypeA, 8*time.Second)
	r.rec("grants", "G2", "bob has no grant, so grant.example uses the default", "A=192.0.2.1", res.String(), strings.Join(res.A, ",") == "192.0.2.1")

	// dual stack
	for _, c := range []struct{ id, net, addr string }{{"D1", "udp", dns4}, {"D2", "tcp", dns4}, {"D3", "udp", dns6}, {"D4", "tcp", dns6}} {
		res = Query(alice.Dial, c.net, c.addr, "static.example.", dnsmessage.TypeA, 6*time.Second)
		r.rec("listener", c.id, fmt.Sprintf("tailscale listener %s %s", strings.ToUpper(c.net), c.addr), "A=192.0.2.10", res.String(), strings.Join(res.A, ",") == "192.0.2.10")
	}

	if os.Getenv("E2E_ONLY") == "latency" {
		r.latency(alice, dns4, fmt.Sprintf("127.0.0.1:%d", o.dnsPort))
		c := &http.Client{Timeout: 5 * time.Second}
		_, mb := HTTPGet(c, fmt.Sprintf("http://127.0.0.1:%d/metrics", o.httpPort), nil)
		for _, l := range strings.Split(mb, "\n") {
			if strings.HasPrefix(l, "tsdnsproxy_cache_hits_total") || strings.HasPrefix(l, "tsdnsproxy_cache_misses_total") {
				r.note("%s", l)
			}
		}
		return
	}
	r.healthChecks(o)
	r.uiChecks(clients, v4, o)
	r.uiViewChecks(clients, v4, dns4)
	r.proxyAccessChecks(clients, v4, dnsGrant(r.markedGrant()))
	if os.Getenv("E2E_ONLY") == "ui" {
		return
	}
	r.latency(alice, dns4, fmt.Sprintf("127.0.0.1:%d", o.dnsPort))
	r.grantParsing(alice, dns4, name)
	r.lastGood(alice, dns4, o, name)
	r.rulesReload(alice, dns4, rulesPath, name)
	_ = os.WriteFile(filepath.Join(os.Getenv("E2E_OUT"), "logs-"+r.rep.Label+"-func.txt"), []byte(Logs(name)), 0o644)
}

func (r *run) healthChecks(o proxyOpts) {
	c := &http.Client{Timeout: 5 * time.Second}
	base := fmt.Sprintf("http://127.0.0.1:%d", o.httpPort)
	code, body := HTTPGet(c, base+"/health", nil)
	var h map[string]any
	_ = json.Unmarshal([]byte(body), &h)
	r.rep.HealthBody = h
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	r.rec("health", "H1", "/health", "200 with JSON", fmt.Sprintf("%d keys=%v", code, keys), code == 200 && h != nil)
	code, _ = HTTPGet(c, base+"/ready", nil)
	r.rec("health", "H2", "/ready", "200", fmt.Sprint(code), code == 200)
	code, body = HTTPGet(c, base+"/metrics", nil)
	var names []string
	sc := bufio.NewScanner(strings.NewReader(body))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) >= 3 && f[0] == "#" && f[1] == "TYPE" && strings.HasPrefix(f[2], "tsdnsproxy_") {
			names = append(names, f[2])
		}
	}
	r.rep.MetricNames = names
	core := []string{"tsdnsproxy_queries_total", "tsdnsproxy_query_duration_seconds", "tsdnsproxy_cache_hits_total", "tsdnsproxy_cache_misses_total", "tsdnsproxy_translations_total"}
	var missing []string
	for _, m := range core {
		if !contains(names, m) {
			missing = append(missing, m)
		}
	}
	r.rec("health", "H3", "/metrics has the v1.2.0 core series", "200, none missing", fmt.Sprintf("%d, %d tsdnsproxy series, missing=%v", code, len(names), missing), code == 200 && len(missing) == 0)
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func (r *run) uiChecks(clients map[string]*tsnet.Server, v4 string, o proxyOpts) {
	ui := "http://" + v4
	type uc struct {
		id, who, path string
		hdr           map[string]string
		want          map[string]int // profile -> 200 or 403 (any non-200 counts as deny)
		desc          string
	}
	allow := map[string]int{profV120: 200, profLegacy: 200, profV121: 200}
	deny := map[string]int{profV120: 403, profLegacy: 403, profV121: 403}
	alice := map[string]string{"Tailscale-User-Login": "alice@example.com", "Tailscale-User-Name": "Alice"}
	with := func(g string) map[string]string {
		m := map[string]string{"X-Tailscale-Groups": g}
		for k, v := range alice {
			m[k] = v
		}
		return m
	}
	cases := []uc{
		{"U1", "alice", "/api/config", nil, allow, "direct viewer with the view cap"},
		{"U2", "alice", "/api/queries", nil, allow, "direct auditor with the audit cap"},
		{"U3", "carol", "/api/config", nil, allow, "direct viewer, view cap only"},
		{"U4", "carol", "/api/queries", nil, deny, "direct viewer without the audit cap reads queries"},
		{"U5", "bob", "/api/config", nil, deny, "direct peer with no cap"},
		{"U6", "bob", "/api/queries", with("dns-admins"), deny, "untrusted peer spoofs proxy headers"},
		{"U7", "uiproxy", "/api/config", with("dns-viewers"), allow, "trusted tag proxy, user in a viewer group"},
		{"U8", "uiproxy", "/api/queries", with("dns-viewers"), deny, "trusted tag proxy, viewer group reads queries"},
		{"U9", "uiproxy", "/api/queries", with("dns-admins"), map[string]int{profV120: 403, profLegacy: 403, profV121: 200}, "trusted tag proxy, user in an auditor group (proxy node lacks the audit cap; v1.2.1 is OR)"},
		{"U10", "uiproxy", "/api/config", with("other"), deny, "trusted tag proxy that holds the view cap (as v1.2.0 required), user in no listed group"},
		{"U11", "uiproxy", "/api/config", nil, deny, "trusted tag proxy with no user header"},
	}
	for _, c := range cases {
		code, _ := HTTPGet(clients[c.who].HTTPClient(), ui+c.path, c.hdr)
		want := c.want[r.profile]
		pass := code == want || (want != 200 && code >= 400)
		r.rec("ui", c.id, c.desc+" ("+c.who+" GET "+c.path+")", fmt.Sprint(want), fmt.Sprint(code), pass)
	}
	for _, p := range []struct{ id, path string }{{"U18", "/api/peers"}, {"U19", "/api/access"}} {
		code, _ := HTTPGet(clients["alice"].HTTPClient(), ui+p.path, nil)
		r.add(Check{Area: "ui", ID: p.id, Name: "auditor GET " + p.path + " (removed by the one-page UI)", Expect: "404 on v1.2.1", Got: fmt.Sprint(code), Status: "info"})
	}
	// Trusted CIDR proxies on the host network.
	var cidrBase string
	switch r.profile {
	case profV120:
		for _, id := range []string{"U12", "U13", "U14"} {
			r.na("ui", id, "trusted CIDR proxy", "no trusted CIDR proxies in v1.2.0")
		}
		return
	case profLegacy:
		cidrBase = fmt.Sprintf("http://127.0.0.1:%d", o.uiLocal)
	case profV121:
		cidrBase = fmt.Sprintf("http://127.0.0.1:%d", o.httpPort)
	}
	hc := &http.Client{Timeout: 5 * time.Second}
	code, _ := HTTPGet(hc, cidrBase+"/api/queries", with("dns-admins"))
	r.rec("ui", "U12", "trusted CIDR proxy (127.0.0.0/8), user in an auditor group reads queries", "200", fmt.Sprint(code), code == 200)
	code, _ = HTTPGet(hc, cidrBase+"/api/config", with("other"))
	r.rec("ui", "U13", "trusted CIDR proxy, user in no listed group", "403", fmt.Sprint(code), code >= 400)
	code, _ = HTTPGet(hc, cidrBase+"/api/config", nil)
	r.rec("ui", "U14", "trusted CIDR proxy with no user header", "403", fmt.Sprint(code), code >= 400)
	code, _ = HTTPGet(hc, cidrBase+"/healthz", nil)
	r.add(Check{Area: "ui", ID: "U15", Name: "UI /healthz on the CIDR listener", Expect: "200", Got: fmt.Sprint(code), Status: map[bool]string{true: "pass", false: "fail"}[code == 200]})
}

func (r *run) latency(alice *tsnet.Server, dns4, loop string) {
	n := 1000
	if v, err := strconv.Atoi(os.Getenv("E2E_LAT_N")); err == nil && v > 0 {
		n = v
	}
	series := func(path string, dial Dialer, addr, kind string) {
		c, err := dial(r.t.Context(), "udp", addr)
		if err != nil {
			r.note("latency %s %s: %v", path, kind, err)
			return
		}
		defer c.Close()
		var ds []time.Duration
		errs := 0
		tag := rand.Uint32()
		for i := -50; i < n; i++ {
			name := "cached.unmatched.example."
			if kind == "uncached" {
				name = fmt.Sprintf("u%d-%x.lat.example.", i+100, tag)
			}
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			start := time.Now()
			res, err := exchange(c, false, name, dnsmessage.TypeA)
			d := time.Since(start)
			if i < 0 {
				continue
			}
			if err != nil || len(res.A) == 0 {
				errs++
				continue
			}
			ds = append(ds, d)
		}
		p50, p99 := Percentiles(ds)
		r.rep.Latency = append(r.rep.Latency, Latency{Path: path, Kind: kind, N: len(ds), Errors: errs, P50us: p50.Microseconds(), P99us: p99.Microseconds()})
		r.t.Logf("latency %s %s: n=%d errs=%d p50=%s p99=%s", path, kind, len(ds), errs, fmtDur(p50), fmtDur(p99))
	}
	series("tailnet", alice.Dial, dns4, "cached")
	series("tailnet", alice.Dial, dns4, "uncached")
	series("loopback", HostDialer(), loop, "cached")
	series("loopback", HostDialer(), loop, "uncached")
}

const grantSettle = 4 * time.Second

func (r *run) grantParsing(alice *tsnet.Server, dns4, name string) {
	g := r.ups["grant"].Addr
	mixed := fmt.Sprintf(`{"grant.example": {"dns": ["direct://%s"]}, "bad.example": {"dns": ["direct://%s"], "translateid": 70000}, "unk.example": {"dns": ["direct://%s"], "dnss": ["x"]}, "10.0.0.0/8": {"dns": ["direct://%s"]}}`, g, g, g, g)
	r.setGrants(dnsGrant(mixed))
	time.Sleep(grantSettle)
	q := func(n string) Result { return Query(alice.Dial, "udp", dns4, n, dnsmessage.TypeA, 8*time.Second) }
	res := q("p1.grant.example.")
	r.rec("grants", "G3", "grant with one bad key (translateid 70000): the good key still applies", "A=10.9.9.9", res.String(), strings.Join(res.A, ",") == "10.9.9.9")
	res = q("p1.bad.example.")
	r.rec("grants", "G4", "the bad key itself is dropped", "A=192.0.2.1 (default)", res.String(), strings.Join(res.A, ",") == "192.0.2.1")
	res = q("p1.unk.example.")
	r.rec("grants", "G5", "unknown field dnss in a grant rule is ignored, rule applies", "A=10.9.9.9", res.String(), strings.Join(res.A, ",") == "10.9.9.9")
	logs := Logs(name)
	r.rec("grants", "G6", "unknown grant field is logged", `log "ignoring unknown field"`, fmt.Sprint(strings.Contains(logs, "unknown field")), strings.Contains(logs, "unknown field"))
	r.rec("grants", "G7", "dns on a CIDR key is logged as a warning", "warning naming 10.0.0.0/8", fmt.Sprint(strings.Contains(logs, "10.0.0.0/8") && strings.Contains(strings.ToLower(logs), "cidr")), strings.Contains(logs, "10.0.0.0/8") && strings.Contains(strings.ToLower(logs), "cidr"))
}

func (r *run) lastGood(alice *tsnet.Server, dns4 string, o proxyOpts, name string) {
	q := func(n string) Result { return Query(alice.Dial, "udp", dns4, n, dnsmessage.TypeA, 8*time.Second) }
	r.setGrants(dnsGrant(r.grantRule()))
	time.Sleep(grantSettle)
	res := q("lg0.grant.example.")
	r.rec("lastgood", "L0", "good grant before the bad update", "A=10.9.9.9", res.String(), strings.Join(res.A, ",") == "10.9.9.9")

	r.setGrants(dnsGrant(`"oops"`))
	time.Sleep(grantSettle)
	res = q("lg1.grant.example.")
	r.rec("lastgood", "L1", "grant value that is not an object: last good rules kept", "A=10.9.9.9", res.String(), strings.Join(res.A, ",") == "10.9.9.9")
	c := &http.Client{Timeout: 5 * time.Second}
	_, hb := HTTPGet(c, fmt.Sprintf("http://127.0.0.1:%d/health", o.httpPort), nil)
	_, mb := HTTPGet(c, fmt.Sprintf("http://127.0.0.1:%d/metrics", o.httpPort), nil)
	hint := strings.Contains(strings.ToLower(hb), "error") || strings.Contains(strings.ToLower(hb), "invalid")
	mhint := false
	for _, l := range strings.Split(mb, "\n") {
		if strings.HasPrefix(l, "tsdnsproxy_") && (strings.Contains(l, "error") || strings.Contains(l, "invalid") || strings.Contains(l, "parse")) && strings.Contains(l, "grant") {
			mhint = true
		}
	}
	r.rec("lastgood", "L2", "bad update shown on /health and as a metric", "both", fmt.Sprintf("health=%v metric=%v", hint, mhint), hint && mhint)

	r.setGrants(dnsGrant(`{"grant.example": {"dns": "not-a-list"}}`))
	time.Sleep(grantSettle)
	res = q("lg2.grant.example.")
	r.rec("lastgood", "L3", "grant whose only rule fails to decode: last good rules kept", "A=10.9.9.9", res.String(), strings.Join(res.A, ",") == "10.9.9.9")

	other := StartUpstreamOnce(r)
	r.setGrants(dnsGrant(fmt.Sprintf(`{"grant.example": {"dns": ["direct://%s"]}}`, other.Addr)))
	time.Sleep(grantSettle)
	res = q("lg3.grant.example.")
	r.rec("lastgood", "L4", "a later good update replaces the kept rules", "A=10.8.8.8", res.String(), strings.Join(res.A, ",") == "10.8.8.8")
	r.setGrants(dnsGrant(r.grantRule()))
}

func StartUpstreamOnce(r *run) *Upstream {
	if u, ok := r.ups["grant2"]; ok {
		return u
	}
	u := StartUpstream(r.t, "grant2", nil, &Answer{A: []string{"10.8.8.8"}, TTL: 60})
	r.ups["grant2"] = u
	return u
}

func (r *run) rulesReload(alice *tsnet.Server, dns4, rulesPath, name string) {
	q := func(n string) Result { return Query(alice.Dial, "udp", dns4, n, dnsmessage.TypeA, 8*time.Second) }
	writeAtomic(r.t, rulesPath, `{"static.example": {`)
	Signal(name, "HUP")
	time.Sleep(2 * time.Second)
	res := q("static.example.")
	r.rec("lastgood", "L5", "-rules-file reload with broken JSON keeps the previous rules", "A=192.0.2.10", res.String(), strings.Join(res.A, ",") == "192.0.2.10")

	writeAtomic(r.t, rulesPath, r.rulesJSON("192.0.2.11", `, "dnss": ["x"]`))
	Signal(name, "HUP")
	time.Sleep(2 * time.Second)
	res = q("static.example.")
	r.rec("lastgood", "L6", "-rules-file reload with an unknown field keeps the previous rules", "A=192.0.2.10", res.String(), strings.Join(res.A, ",") == "192.0.2.10")

	writeAtomic(r.t, rulesPath, r.rulesJSON("192.0.2.12", ""))
	Signal(name, "HUP")
	time.Sleep(2 * time.Second)
	res = q("static.example.")
	r.rec("lastgood", "L7", "-rules-file reload with a good file applies it", "A=192.0.2.12", res.String(), strings.Join(res.A, ",") == "192.0.2.12")
}

// --- v1.2.0 manifest and README flag sets ---

func (r *run) manifestFlagSets(alice *tsnet.Server) {
	rulesDir := filepath.Join(r.dir, "k8srules")
	_ = os.MkdirAll(rulesDir, 0o755)
	_ = os.WriteFile(filepath.Join(rulesDir, "rules.json"), []byte(`{
  "example.internal": {
    "dns": ["10.0.0.53:53"],
    "translateid": 1,
    "allowips": ["10.0.0.0/8"]
  }
}`), 0o644)
	type set struct {
		id, desc string
		env      map[string]string
		mount    bool
	}
	base := func(host string, port int) map[string]string {
		return map[string]string{
			"TS_AUTHKEY": "tskey-auth-e2e", "TS_CONTROLURL": r.tn.URL,
			"TSDNSPROXY_HTTP_ADDR": fmt.Sprintf("127.0.0.1:%d", port), "TSDNSPROXY_UI_ADDR": "-",
			"POD_NAME": host,
		}
	}
	sets := []set{
		{"M1", "k8s/deployment.yaml env (v1.2.0)", map[string]string{
			"TSDNSPROXY_HOSTNAME": "$(POD_NAME)", "TSDNSPROXY_LOG_LEVEL": "info", "TSDNSPROXY_STATE_DIR": "/tmp/tsdnsproxy",
			"TSDNSPROXY_LISTEN_ADDRS": "tailscale", "TSDNSPROXY_SERVICE": "svc:dns", "TSDNSPROXY_ADVERTISE_TAGS": "tag:tsdnsproxy",
			"TSDNSPROXY_CAP_NAME": capDNS, "TSDNSPROXY_RULES_FILE": "/rules/rules.json",
		}, true},
		{"M2", "k8s/service-ha.yaml env (v1.2.0)", map[string]string{
			"TSDNSPROXY_SERVICE": "svc:dns", "TSDNSPROXY_ADVERTISE_TAGS": "tag:tsdnsproxy", "TSDNSPROXY_LISTEN_ADDRS": "tailscale",
			"TSDNSPROXY_HOSTNAME": "$(POD_NAME)", "TSDNSPROXY_LOG_LEVEL": "info", "TSDNSPROXY_STATE_DIR": "/tmp/tsdnsproxy", "TSDNSPROXY_CAP_NAME": capDNS,
		}, false},
		{"M4", "pre-migrated env: svc:dns in TSDNSPROXY_LISTEN_ADDRS, no TSDNSPROXY_SERVICE", map[string]string{
			"TSDNSPROXY_HOSTNAME": "$(POD_NAME)", "TSDNSPROXY_LISTEN_ADDRS": "tailscale,svc:dns", "TSDNSPROXY_ADVERTISE_TAGS": "tag:tsdnsproxy",
			"TSDNSPROXY_CAP_NAME": capDNS,
		}, false},
		{"M3", "README docker run env (v1.2.0)", map[string]string{
			"TSDNSPROXY_HOSTNAME": "$(POD_NAME)", "TSDNSPROXY_LISTEN_ADDRS": "tailscale",
		}, false},
	}
	for i, s := range sets {
		host := fmt.Sprintf("tsdnsproxy-%d", i)
		port := FreePort(r.t)
		env := base(host, port)
		for k, v := range s.env {
			env[k] = v
		}
		mounts := map[string]string{}
		if s.mount {
			mounts[rulesDir] = "/rules:ro"
		}
		cname := fmt.Sprintf("e2e-%s-%s", r.rep.Label, strings.ToLower(s.id))
		RunContainer(r.t, cname, r.image, nil, env, mounts)
		out := WaitOutcome(cname, fmt.Sprintf("127.0.0.1:%d", port), 90*time.Second)
		got := fmt.Sprintf("ready=%v exited=%v", out.Ready, out.Exited)
		if out.Exited {
			got += ": " + lastLine(out.Logs)
		}
		if _, old := s.env["TSDNSPROXY_SERVICE"]; old && r.profile == profV121 {
			r.rec("upgrade", s.id, s.desc+" refuses to start and names the replacement for TSDNSPROXY_SERVICE",
				"non-zero exit naming TSDNSPROXY_LISTEN_ADDRS", got,
				out.Exited && out.ExitCode > 0 && strings.Contains(out.Logs, "TSDNSPROXY_SERVICE") && strings.Contains(out.Logs, "LISTEN_ADDRS"))
			Remove(cname)
			continue
		}
		r.rec("upgrade", s.id, s.desc+" starts and becomes ready", "ready", got, out.Ready)
		if out.Ready {
			v4, _ := r.proxyAddrs(host)
			res := Query(alice.Dial, "udp", net.JoinHostPort(v4, "53"), "probe.example.", dnsmessage.TypeA, 15*time.Second)
			r.rec("upgrade", s.id+"a", s.desc+": tailnet listener answers", "a DNS reply", res.String(), res.Err == nil)
			if strings.Contains(s.env["TSDNSPROXY_SERVICE"]+s.env["TSDNSPROXY_LISTEN_ADDRS"], "svc:dns") {
				logs := Logs(cname)
				svc := "no service listener log line"
				for _, l := range strings.Split(logs, "\n") {
					if strings.Contains(l, "listening on service svc:dns") {
						svc = "listening on service svc:dns"
					}
				}
				r.add(Check{Area: "upgrade", ID: s.id + "b", Name: s.desc + ": svc:dns is hosted", Expect: "log line: listening on service svc:dns", Got: svc, Status: map[bool]string{true: "pass", false: "fail"}[strings.HasPrefix(svc, "listening")], Mode: "real (control side simulated)"})
			}
		}
		_ = os.WriteFile(filepath.Join(os.Getenv("E2E_OUT"), fmt.Sprintf("logs-%s-%s.txt", r.rep.Label, strings.ToLower(s.id))), []byte(out.Logs), 0o644)
		Remove(cname)
	}
	r.add(Check{Area: "upgrade", ID: "M0", Name: "kube: state store and the auth Secret", Status: "n/a", Mode: "simulated",
		Got: "not run: no Kubernetes API here; state used -state-dir and TS_AUTHKEY was a test key"})
}

// --- audit fallback: only a view rule set ---

func (r *run) auditFallback(clients map[string]*tsnet.Server) {
	o := proxyOpts{host: "dnsproxy-audit", httpPort: FreePort(r.t), dnsPort: FreePort(r.t), ui: "viewonly"}
	name := "e2e-" + r.rep.Label + "-audit"
	defer Remove(name)
	r.setGrants(nil)
	out := r.startProxy(name, o, "")
	if !out.Ready {
		r.rec("ui", "U16", "view rule only: start", "ready", lastLine(out.Logs), false)
		return
	}
	v4, _ := r.proxyAddrs(o.host)
	time.Sleep(time.Second)
	code, _ := HTTPGet(clients["carol"].HTTPClient(), "http://"+v4+"/api/config", nil)
	r.rec("ui", "U16", "view rule only: viewer opens the UI", "200", fmt.Sprint(code), code == 200)
	code, _ = HTTPGet(clients["carol"].HTTPClient(), "http://"+v4+"/api/queries", nil)
	r.rec("ui", "U17", "view rule only, no audit rule: viewer reads queries (fails closed since #117)", "403", fmt.Sprint(code), code >= 400)
	if r.profile == profV120 {
		r.na("rules", "R4", "unmatched names refused", "no refuse mode in v1.2.0")
		return
	}
	res := Query(clients["alice"].Dial, "udp", net.JoinHostPort(v4, "53"), "other.unmatched.example.", dnsmessage.TypeA, 8*time.Second)
	r.rec("rules", "R4", "unmatched name refused (-refuse-unmatched, or -unmatched=refuse on v1.2.1)", "REFUSED", res.String(), res.Err == nil && res.RCode == dnsmessage.RCodeRefused)
}
