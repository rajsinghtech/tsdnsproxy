//go:build unix

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/net/netns"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

// runMainEnv makes the test binary run main instead of the tests.
const runMainEnv = "E2E_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) != "" {
		netns.SetEnabled(false)
		// Exit with the parent even when it dies without cleaning up.
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			os.Exit(3)
		}()
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// e2eTailnet is an in-process tailnet whose packet filter the test sets per
// node and can replace while nodes run.
type e2eTailnet struct {
	control *testcontrol.Server
	url     string

	mu      sync.Mutex
	filters map[string][]tailcfg.FilterRule // by hostname
	changed chan struct{}
}

func startE2ETailnet(t *testing.T) *e2eTailnet {
	t.Helper()
	// Without STUN every node waits out the probe timeout before it is up.
	stun, stopSTUN := stuntest.Serve(t)
	t.Cleanup(stopSTUN)
	derp := startDERP(t)
	derp.Regions[1].Nodes[0].STUNPort = stun.Port
	derp.Regions[1].Nodes[0].STUNTestIP = "127.0.0.1"

	tn := &e2eTailnet{filters: map[string][]tailcfg.FilterRule{}, changed: make(chan struct{})}
	tn.control = &testcontrol.Server{DERPMap: derp, DNSConfig: &tailcfg.DNSConfig{Proxied: true},
		MagicDNSDomain: "example.ts.net", AllOnline: true, Logf: logger.Discard, AltMapStream: tn.mapStream}
	tn.control.HTTPTestServer = httptest.NewServer(tn.control)
	t.Cleanup(tn.control.HTTPTestServer.Close)
	tn.url = tn.control.HTTPTestServer.URL
	return tn
}

func (tn *e2eTailnet) notifyLocked() {
	close(tn.changed)
	tn.changed = make(chan struct{})
}

// setFilter replaces the packet filter of the node named host.
func (tn *e2eTailnet) setFilter(host string, rules []tailcfg.FilterRule) {
	tn.mu.Lock()
	defer tn.mu.Unlock()
	tn.filters[host] = rules
	tn.notifyLocked()
}

func (tn *e2eTailnet) node(host string) *tailcfg.Node {
	for _, n := range tn.control.AllNodes() {
		if n.Hostinfo.Hostname() == host {
			return n
		}
	}
	return nil
}

// tag gives n an ACL tag. Call it before the nodes that must see the tag start.
func (tn *e2eTailnet) tag(n *testNode, tag string) {
	node := tn.control.Node(n.status.Self.PublicKey)
	node.Tags = []string{tag}
	tn.control.UpdateNode(node)
}

// mapStream replaces testcontrol's map stream, so that a node gets its own
// packet filter from the first netmap on and again after each change.
func (tn *e2eTailnet) mapStream(ctx context.Context, w testcontrol.MapStreamWriter, req *tailcfg.MapRequest) {
	if !req.Stream {
		tn.mu.Lock()
		if n := tn.control.Node(req.NodeKey); n != nil {
			n.Endpoints, n.DiscoKey, n.Cap = req.Endpoints, req.DiscoKey, req.Version
			if req.Hostinfo != nil {
				n.Hostinfo = req.Hostinfo.View()
				if ni := req.Hostinfo.NetInfo; ni != nil && ni.PreferredDERP != 0 {
					n.HomeDERP = ni.PreferredDERP
				}
			}
			tn.control.UpdateNode(n)
			tn.notifyLocked()
		}
		tn.mu.Unlock()
		_ = w.SendMapMessage(&tailcfg.MapResponse{})
		return
	}
	tn.mu.Lock()
	tn.notifyLocked()
	tn.mu.Unlock()
	for {
		tn.mu.Lock()
		changed := tn.changed
		res, err := tn.control.MapResponse(req)
		if err == nil && res != nil {
			if rules, ok := tn.filters[res.Node.Hostinfo.Hostname()]; ok {
				res.PacketFilter = rules
			}
		}
		tn.mu.Unlock()
		if err != nil || res == nil || w.SendMapMessage(res) != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
	}
}

func addrsOf(n *testNode) []string {
	var out []string
	for _, ip := range n.status.TailscaleIPs {
		out = append(out, ip.String())
	}
	return out
}

func nodeName(n *testNode) string { return strings.TrimSuffix(n.status.Self.DNSName, ".") }

func nodeLogin(n *testNode) string { return n.status.User[n.status.Self.UserID].LoginName }

// allowPorts lets traffic from n reach the given ports.
func allowPorts(n *testNode, ports ...uint16) tailcfg.FilterRule {
	r := tailcfg.FilterRule{SrcIPs: addrsOf(n)}
	for _, p := range ports {
		r.DstPorts = append(r.DstPorts, tailcfg.NetPortRange{IP: "*", Ports: tailcfg.PortRange{First: p, Last: p}})
	}
	return r
}

// grantTo gives n capabilities, each with one raw value.
func grantTo(n *testNode, caps map[string]string) tailcfg.FilterRule {
	m := tailcfg.PeerCapMap{}
	for name, value := range caps {
		m[peercap.Cap(name)] = []tailcfg.RawMessage{tailcfg.RawMessage(value)}
	}
	return tailcfg.FilterRule{SrcIPs: addrsOf(n), CapGrant: []tailcfg.CapGrant{{
		Dsts: []netip.Prefix{tsaddr.AllIPv4(), tsaddr.AllIPv6()}, CapMap: m}}}
}

// fakeUpstream answers DNS over UDP on loopback. An answer is an IPv4
// address, "NXDOMAIN" or "SERVFAIL". The prefix "stray:" puts the record
// under another name. records match a name or a parent of it.
type fakeUpstream struct {
	addr    string // as direct://
	records map[string]string
	other   string

	mu    sync.Mutex
	asked map[string]int
}

func startFakeUpstream(t *testing.T, other string, records map[string]string) *fakeUpstream {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	u := &fakeUpstream{addr: "direct://" + pc.LocalAddr().String(), records: records, other: other, asked: map[string]int{}}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := u.answer(buf[:n]); resp != nil {
				_, _ = pc.WriteTo(resp, from)
			}
		}
	}()
	return u
}

func (u *fakeUpstream) count(name string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.asked[name]
}

func (u *fakeUpstream) answer(raw []byte) []byte {
	var q dnsmessage.Message
	if q.Unpack(raw) != nil || len(q.Questions) != 1 {
		return nil
	}
	question := q.Questions[0]
	name := strings.TrimSuffix(strings.ToLower(question.Name.String()), ".")
	u.mu.Lock()
	u.asked[name]++
	u.mu.Unlock()
	answer := u.other
	for suffix := name; suffix != ""; {
		if a, ok := u.records[suffix]; ok {
			answer = a
			break
		}
		_, suffix, _ = strings.Cut(suffix, ".")
	}
	resp := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, OpCode: q.OpCode,
		RecursionDesired: q.RecursionDesired, RecursionAvailable: true}, Questions: q.Questions}
	switch answer {
	case "NXDOMAIN":
		resp.RCode = dnsmessage.RCodeNameError
	case "SERVFAIL":
		resp.RCode = dnsmessage.RCodeServerFailure
	default:
		owner := question.Name
		if ip, ok := strings.CutPrefix(answer, "stray:"); ok {
			owner, answer = dnsmessage.MustNewName("elsewhere.example.net."), ip
		}
		if question.Type == dnsmessage.TypeA {
			resp.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: owner, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.AResource{A: netip.MustParseAddr(answer).As4()}}}
		}
	}
	out, _ := resp.Pack()
	return out
}

// summarize renders a reply as its addresses, "NODATA", "NODATA+SOA" or the
// response code.
func summarize(m *dnsmessage.Message, err error) string {
	if err != nil {
		return "error: " + err.Error()
	}
	switch m.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	case dnsmessage.RCodeNotImplemented:
		return "NOTIMP"
	default:
		return m.RCode.String()
	}
	var out []string
	for _, a := range m.Answers {
		switch b := a.Body.(type) {
		case *dnsmessage.AResource:
			out = append(out, netip.AddrFrom4(b.A).String())
		case *dnsmessage.AAAAResource:
			out = append(out, netip.AddrFrom16(b.AAAA).String())
		}
	}
	if len(out) > 0 {
		return strings.Join(out, ",")
	}
	for _, a := range m.Authorities {
		if a.Header.Type == dnsmessage.TypeSOA {
			return "NODATA+SOA"
		}
	}
	return "NODATA"
}

func via6(t *testing.T, site uint32, ip string) string {
	t.Helper()
	p, err := tsaddr.MapVia(site, netip.PrefixFrom(netip.MustParseAddr(ip), 32))
	if err != nil {
		t.Fatal(err)
	}
	return p.Addr().String()
}

func tcpAsk(ctx context.Context, from *testNode, to netip.Addr, q []byte) (*dnsmessage.Message, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := from.Dial(ctx, "tcp", netip.AddrPortFrom(to, 53).String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		return nil, err
	}
	var size uint16
	if err := binary.Read(c, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(c, buf); err != nil {
		return nil, err
	}
	m := new(dnsmessage.Message)
	return m, m.Unpack(buf)
}

// e2eProxy is main running in a child process.
type e2eProxy struct {
	ctx     context.Context
	cmd     *exec.Cmd
	done    chan struct{}
	exitErr error
	logPath string
	httpURL string
	v4, v6  netip.Addr
}

var hostClient = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// spawnProxy starts main with only the settings needed to reach tn, plus
// flags and env.
func spawnProxy(t *testing.T, ctx context.Context, tn *e2eTailnet, host, upstream string, env []string, flags ...string) *e2eProxy {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	addr := freeAddr(t)
	p := &e2eProxy{ctx: ctx, done: make(chan struct{}), logPath: filepath.Join(dir, "log"), httpURL: "http://" + addr}
	logFile, err := os.Create(p.logPath)
	if err != nil {
		t.Fatal(err)
	}
	args := append([]string{"-control-url=" + tn.url, "-hostname=" + host, "-state-dir=" + filepath.Join(dir, "state"),
		"-http-addr=" + addr, "-override-dns=" + upstream}, flags...)
	p.cmd = exec.Command(exe, args...)
	p.cmd.Env = append([]string{runMainEnv + "=1", "TS_AUTHKEY=test", "TS_NO_LOGS_NO_SUPPORT=true",
		"HOME=" + dir, "TMPDIR=" + dir, "GORACE=atexit_sleep_ms=0"}, env...)
	p.cmd.Stdout, p.cmd.Stderr = logFile, logFile
	if _, err := p.cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		p.exitErr = p.cmd.Wait()
		_ = logFile.Close()
		close(p.done)
	}()
	t.Cleanup(func() {
		_ = p.cmd.Process.Kill()
		<-p.done
		logs := p.logs()
		if strings.Contains(logs, "WARNING: DATA RACE") {
			t.Errorf("data race in %s", host)
		}
		if t.Failed() {
			t.Logf("output of %s:\n%s", host, logs)
		}
	})
	return p
}

func (p *e2eProxy) logs() string {
	b, _ := os.ReadFile(p.logPath)
	return string(b)
}

// poll is eventually with a bound of its own, so one stuck check fails early.
func poll(t *testing.T, ctx context.Context, what string, f func() error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	eventually(t, ctx, what, f)
}

// waitReady waits until the listeners are bound, records the node's
// addresses and waits until each client knows the node.
func (p *e2eProxy) waitReady(t *testing.T, tn *e2eTailnet, host string, clients ...*testNode) {
	t.Helper()
	poll(t, p.ctx, host+" ready", func() error {
		select {
		case <-p.done:
			t.Fatalf("%s exited during startup: %v", host, p.exitErr)
		default:
		}
		code, _, err := httpGet(p.ctx, hostClient, p.httpURL+"/ready", nil)
		if err != nil {
			return err
		}
		if code != http.StatusOK {
			return fmt.Errorf("/ready status %d", code)
		}
		// UDP and TCP on each of the two tailnet addresses.
		h, err := p.health()
		if err != nil {
			return err
		}
		if h.Listeners < 4 {
			return fmt.Errorf("%d listeners", h.Listeners)
		}
		return nil
	})
	n := tn.node(host)
	if n == nil || len(n.Addresses) < 2 {
		t.Fatalf("%s has no tailnet addresses", host)
	}
	p.v4, p.v6 = n.Addresses[0].Addr(), n.Addresses[1].Addr()
	for _, c := range clients {
		poll(t, p.ctx, c.Hostname+" sees "+host, func() error {
			st, err := c.lc.Status(p.ctx)
			if err != nil {
				return err
			}
			if peer := st.Peer[n.Key]; peer == nil || len(peer.PeerAPIURL) == 0 {
				return errors.New("no peerapi address")
			}
			return nil
		})
	}
}

func (p *e2eProxy) signal(t *testing.T, sig syscall.Signal) {
	t.Helper()
	if err := p.cmd.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
}

// wait returns the exit code of the process.
func (p *e2eProxy) wait(t *testing.T) int {
	t.Helper()
	select {
	case <-p.done:
	case <-time.After(30 * time.Second):
		t.Fatal("process did not exit")
	}
	var exit *exec.ExitError
	if errors.As(p.exitErr, &exit) {
		return exit.ExitCode()
	}
	if p.exitErr != nil {
		t.Fatal(p.exitErr)
	}
	return 0
}

// stopAll sends SIGTERM to every process at once and expects clean exits.
// tsnet.Close sometimes takes five seconds, so the waits overlap.
func stopAll(t *testing.T, procs ...*e2eProxy) {
	t.Helper()
	for _, p := range procs {
		p.signal(t, syscall.SIGTERM)
	}
	for _, p := range procs {
		if code := p.wait(t); code != 0 {
			t.Errorf("exit code %d after SIGTERM, want 0", code)
		}
	}
}

func (p *e2eProxy) ask(t *testing.T, from *testNode, name string, qtype dnsmessage.Type) string {
	t.Helper()
	return summarize(udpAsk(p.ctx, from, p.v4, dnsQuery(t, name+".", qtype)))
}

// peerAPI asks over PeerAPI, retrying only transport errors.
func (p *e2eProxy) peerAPI(t *testing.T, from *testNode, name string) string {
	t.Helper()
	q := dnsQuery(t, name+".", dnsmessage.TypeA)
	var m *dnsmessage.Message
	poll(t, p.ctx, "peerapi from "+from.Hostname, func() (err error) {
		m, err = peerAPIAsk(p.ctx, from, p.v4, q)
		return err
	})
	return summarize(m, nil)
}

func expect(t *testing.T, what, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %q, want %q", what, got, want)
	}
}

func (p *e2eProxy) want(t *testing.T, from *testNode, name string, qtype dnsmessage.Type, want string) {
	t.Helper()
	expect(t, from.Hostname+" "+name+" "+qtype.String(), p.ask(t, from, name, qtype), want)
}

// connect waits until from gets any reply, since the first packet between
// two nodes can be lost.
func (p *e2eProxy) connect(t *testing.T, clients ...*testNode) {
	t.Helper()
	q := dnsQuery(t, "connect.example.com.", dnsmessage.TypeA)
	for _, c := range clients {
		poll(t, p.ctx, c.Hostname+" connects", func() error {
			_, err := udpAsk(p.ctx, c, p.v4, q)
			return err
		})
	}
}

func (p *e2eProxy) await(t *testing.T, from *testNode, name string, qtype dnsmessage.Type, want string) {
	t.Helper()
	poll(t, p.ctx, from.Hostname+" "+name, func() error {
		if got := p.ask(t, from, name, qtype); got != want {
			return fmt.Errorf("got %q, want %q", got, want)
		}
		return nil
	})
}

type e2eHealth struct {
	Status    string
	Ready     bool
	Listeners int
	Tailscale struct {
		Connected bool
		Hostname  string
	}
	Cap struct {
		Name             string
		Checked, Granted bool
	}
	Rules struct {
		Grant, File     int
		FileError       string `json:"file_error"`
		GrantError      string `json:"grant_error"`
		GrantErrorPeers int    `json:"grant_error_peers"`
	}
}

func (p *e2eProxy) health() (e2eHealth, error) {
	var h e2eHealth
	_, body, err := httpGet(p.ctx, hostClient, p.httpURL+"/health", nil)
	if err != nil {
		return h, err
	}
	return h, json.Unmarshal(body, &h)
}

func (p *e2eProxy) awaitHealth(t *testing.T, what string, ok func(e2eHealth) bool) e2eHealth {
	t.Helper()
	var h e2eHealth
	poll(t, p.ctx, what, func() error {
		var err error
		if h, err = p.health(); err != nil {
			return err
		}
		if !ok(h) {
			return fmt.Errorf("health %+v", h)
		}
		return nil
	})
	return h
}

// metric sums the samples of a series, or of every series that starts with
// prefix when it ends in "{".
func (p *e2eProxy) metric(t *testing.T, prefix string) (float64, bool) {
	t.Helper()
	code, body, err := httpGet(p.ctx, hostClient, p.httpURL+"/metrics", nil)
	if err != nil || code != http.StatusOK {
		t.Fatalf("/metrics: status %d, %v", code, err)
	}
	sum, found := 0.0, false
	for line := range strings.Lines(string(body)) {
		i := strings.LastIndexByte(line, ' ')
		if i < 0 || strings.HasPrefix(line, "#") {
			continue
		}
		series := line[:i]
		if series != prefix && (!strings.HasSuffix(prefix, "{") || !strings.HasPrefix(series, prefix)) {
			continue
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(line[i+1:]), 64)
		if err != nil {
			t.Fatalf("metric %q: %v", line, err)
		}
		sum, found = sum+v, true
	}
	return sum, found
}

func (p *e2eProxy) wantMetric(t *testing.T, series string, want float64) {
	t.Helper()
	if got, ok := p.metric(t, series); !ok {
		t.Errorf("metric %s missing", series)
	} else if got != want {
		t.Errorf("%s = %v, want %v", series, got, want)
	}
}

// awaitMetric waits for a counter above zero. Counters move after the reply is sent.
func (p *e2eProxy) awaitMetric(t *testing.T, prefix string) {
	t.Helper()
	poll(t, p.ctx, prefix, func() error {
		if v, _ := p.metric(t, prefix); v <= 0 {
			return errors.New("no samples above zero")
		}
		return nil
	})
}

func (p *e2eProxy) awaitLog(t *testing.T, text string) {
	t.Helper()
	poll(t, p.ctx, text, func() error {
		if !strings.Contains(p.logs(), text) {
			return errors.New("not logged")
		}
		return nil
	})
}

func httpGet(ctx context.Context, c *http.Client, url string, header map[string]string) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, body, err
}

// uiClient reads the status UI as one caller.
type uiClient struct {
	ctx    context.Context
	c      *http.Client
	base   string
	header map[string]string
}

func (p *e2eProxy) ui(from *testNode, header map[string]string) uiClient {
	return uiClient{p.ctx, from.HTTPClient(), "http://" + p.v4.String(), header}
}

func (u uiClient) get(t *testing.T, path string, want int) []byte {
	t.Helper()
	var body []byte
	var code int
	// The UI listener starts beside the DNS listeners, so retry transport errors.
	poll(t, u.ctx, "GET "+path, func() (err error) {
		code, body, err = httpGet(u.ctx, u.c, u.base+path, u.header)
		return err
	})
	if code != want {
		t.Fatalf("GET %s: status %d, want %d: %s", path, code, want, body)
	}
	return body
}

func getJSON[T any](t *testing.T, u uiClient, path string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(u.get(t, path, http.StatusOK), &v); err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	return v
}

func writeRules(t *testing.T, path, rules string) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}
