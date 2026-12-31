package dns

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/cache"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/tailcfg"
)

func TestPeerAPIPrefixInterceptsDNSQuery(t *testing.T) {
	handler, ok := peerAPIHandlerPrefixes[peerDNSPrefix]
	if !ok || handler == nil {
		t.Fatal("peerapi prefix /dns-query is not installed")
	}
	for _, path := range []string{"/dns-query", "/dns-query/"} {
		got := matchingPeerPrefixes(path)
		if len(got) != 1 || got[0] != peerDNSPrefix {
			t.Fatalf("path %s matched %v, want only %s", path, got, peerDNSPrefix)
		}
	}
	for _, path := range []string{"/", "/v0/drive", "/v0/ingress", "/v0/goroutines"} {
		for _, pfx := range matchingPeerPrefixes(path) {
			if pfx == peerDNSPrefix {
				t.Fatalf("path %s matched the dns prefix", path)
			}
		}
	}
}

func TestPeerAPIDOHAppliesRulesForSource(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	path := writeExampleRules(t, `{
	  "example.internal": {"dns": ["10.0.0.53:53"], "translateid": 4, "allowips": ["10.0.0.0/8"]}
	}`)
	rules, err := grants.OpenRulesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		LocalClient: &mockLocalClient{whoisFunc: func(_ context.Context, addr string) (*apitype.WhoIsResponse, error) {
			mu.Lock()
			seen = append(seen, addr)
			mu.Unlock()
			switch addr {
			case "100.64.0.2":
				return &apitype.WhoIsResponse{
					Node: &tailcfg.Node{Name: "a.example.ts.net."},
					CapMap: tailcfg.PeerCapMap{
						grants.DefaultCapName: {
							`{"example.internal":{"dns":["10.0.0.53:53"],"translateid":7,"allowips":["10.0.0.0/8"]}}`,
						},
					},
				}, nil
			case "100.64.0.3":
				return &apitype.WhoIsResponse{
					Node: &tailcfg.Node{Name: "b.example.ts.net."},
				}, nil
			default:
				return nil, fmt.Errorf("unexpected whois %s", addr)
			}
		}},
		WhoisCache:  cache.NewWhoisCache(time.Minute),
		GrantCache:  cache.NewGrantCache(time.Minute),
		GrantParser: grants.NewParser(),
		BackendMgr:  &captureBackend{inner: ipv4Backend([4]byte{10, 0, 0, 1})},
		Logf:        t.Logf,
		Rules:       rules,
	}
	t.Cleanup(func() {
		server.WhoisCache.Close()
		server.GrantCache.Close()
	})

	query := packQuestion(t, 7, "app.example.internal.", dnsmessage.TypeAAAA)
	granted := postPeerDNS(t, server, netip.MustParseAddrPort("100.64.0.2:5353"), query)
	if !bytes.Equal(granted, answerOn(t, server, "100.64.0.2:5353", query)) {
		t.Fatal("peerapi response differs from the port 53 handler for the same peer")
	}
	if got := mustAAAA(t, unpackMsg(t, granted)); got != netip.MustParseAddr("fd7a:115c:a1e0:b1a:0:7:a00:1") {
		t.Fatalf("grant AAAA = %s, want site 7", got)
	}

	filed := getPeerDNS(t, server, netip.MustParseAddrPort("100.64.0.3:5353"), query)
	if got := mustAAAA(t, unpackMsg(t, filed)); got != netip.MustParseAddr("fd7a:115c:a1e0:b1a:0:4:a00:1") {
		t.Fatalf("rules file AAAA = %s, want site 4", got)
	}

	mu.Lock()
	gotSeen := append([]string(nil), seen...)
	mu.Unlock()
	if !containsAll(gotSeen, "100.64.0.2", "100.64.0.3") {
		t.Fatalf("whois saw %v, want both peer addresses", gotSeen)
	}

	// The registered prefix, not a direct method call, is what ServeHTTP runs.
	prev := activePeerServer.Swap(server)
	t.Cleanup(func() { activePeerServer.Store(prev) })
	req := httptest.NewRequest(http.MethodPost, "http://100.64.0.1/dns-query", bytes.NewReader(query))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	peerAPIHandlerPrefixes[peerDNSPrefix](fakePeer{addr: netip.MustParseAddrPort("100.64.0.2:5353")}, rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("prefix handler status = %d body %s", rec.Code, rec.Body.Bytes())
	}
	if rec.Header().Get("Content-Type") != "application/dns-message" {
		t.Fatalf("content type = %q", rec.Header().Get("Content-Type"))
	}
	if !bytes.Equal(rec.Body.Bytes(), granted) {
		t.Fatal("prefix handler did not apply the peer grant")
	}
}

func TestPeerAPIDOHRejectsMalformedQuery(t *testing.T) {
	var calls int
	server := &Server{
		LocalClient: &mockLocalClient{whoisFunc: func(context.Context, string) (*apitype.WhoIsResponse, error) {
			calls++
			return nil, fmt.Errorf("whois should not run")
		}},
		WhoisCache:  cache.NewWhoisCache(time.Minute),
		GrantCache:  cache.NewGrantCache(time.Minute),
		GrantParser: grants.NewParser(),
		BackendMgr:  &captureBackend{inner: ipv4Backend([4]byte{10, 0, 0, 1})},
		Logf:        t.Logf,
	}
	t.Cleanup(func() {
		server.WhoisCache.Close()
		server.GrantCache.Close()
	})
	peer := fakePeer{addr: netip.MustParseAddrPort("100.64.0.2:5353")}
	req := httptest.NewRequest(http.MethodPost, "http://100.64.0.1/dns-query", strings.NewReader("not-dns"))
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	server.ServePeerDNS(peer, rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", rec.Code)
	}
	if calls != 0 {
		t.Fatalf("whois calls = %d", calls)
	}

	empty := httptest.NewRequest(http.MethodGet, "http://100.64.0.1/dns-query", nil)
	rec = httptest.NewRecorder()
	server.ServePeerDNS(peer, rec, empty)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("GET status = %d", rec.Code)
	}
}

func TestPeerAPINotReady(t *testing.T) {
	prev := activePeerServer.Swap(nil)
	t.Cleanup(func() { activePeerServer.Store(prev) })
	req := httptest.NewRequest(http.MethodPost, "http://100.64.0.1/dns-query", strings.NewReader("x"))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	dispatchPeerDNS(fakePeer{addr: netip.MustParseAddrPort("100.64.0.2:1")}, rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d", rec.Code)
	}
}

type fakePeer struct {
	addr netip.AddrPort
}

func (f fakePeer) Peer() tailcfg.NodeView               { return tailcfg.NodeView{} }
func (f fakePeer) PeerCaps() tailcfg.PeerCapMap         { return nil }
func (f fakePeer) CanDebug() bool                       { return false }
func (f fakePeer) Self() tailcfg.NodeView               { return tailcfg.NodeView{} }
func (f fakePeer) LocalBackend() *ipnlocal.LocalBackend { return nil }
func (f fakePeer) IsSelfUntagged() bool                 { return false }
func (f fakePeer) RemoteAddr() netip.AddrPort           { return f.addr }
func (f fakePeer) Logf(string, ...any)                  {}

func postPeerDNS(t *testing.T, server *Server, peer netip.AddrPort, query []byte) []byte {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "http://100.64.0.1/dns-query", bytes.NewReader(query))
	req.Header.Set("Content-Type", "application/dns-message")
	return doPeerDNS(t, server, peer, req)
}

func getPeerDNS(t *testing.T, server *Server, peer netip.AddrPort, query []byte) []byte {
	t.Helper()
	q := base64.RawURLEncoding.EncodeToString(query)
	req := httptest.NewRequest(http.MethodGet, "http://100.64.0.1/dns-query?dns="+q, nil)
	return doPeerDNS(t, server, peer, req)
}

func doPeerDNS(t *testing.T, server *Server, peer netip.AddrPort, req *http.Request) []byte {
	t.Helper()
	rec := httptest.NewRecorder()
	server.ServePeerDNS(fakePeer{addr: peer}, rec, req)
	res := rec.Result()
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body %s", res.StatusCode, body)
	}
	if res.Header.Get("Content-Type") != "application/dns-message" {
		t.Fatalf("content type = %q", res.Header.Get("Content-Type"))
	}
	return body
}

func answerOn(t *testing.T, server *Server, addr string, query []byte) []byte {
	t.Helper()
	pc := &replyConn{}
	udp, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	server.handleQuery(context.Background(), pc, udp, query, "tcp")
	if len(pc.reply) == 0 {
		t.Fatal("port 53 handler wrote no response")
	}
	return pc.reply
}

func unpackMsg(t *testing.T, raw []byte) *dnsmessage.Message {
	t.Helper()
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil {
		t.Fatal(err)
	}
	return &msg
}

func matchingPeerPrefixes(path string) []string {
	var got []string
	for pfx := range peerAPIHandlerPrefixes {
		if strings.HasPrefix(path, pfx) {
			got = append(got, pfx)
		}
	}
	return got
}

func containsAll(got []string, want ...string) bool {
	have := map[string]bool{}
	for _, v := range got {
		have[v] = true
	}
	for _, v := range want {
		if !have[v] {
			return false
		}
	}
	return true
}

const optInRules = `{
  "site.example.com": {"dns": ["192.0.2.53:53"], "translateid": 1, "allowips": ["192.0.2.0/24"]},
  "fwd.example.com": {"dns": ["192.0.2.53:53"]},
  "zone.example.com": {"dns": ["192.0.2.53:53"], "translateid": 1, "allowips": ["192.0.2.0/24"], "zone": {"fallback": ["192.0.2.54:53"]}}
}`

// scriptedUpstream records each query and answers with what reply fills in.
type scriptedUpstream struct {
	mu    sync.Mutex
	asked []dnsmessage.Message
	reply func(ctx context.Context, q dnsmessage.Message, resp *dnsmessage.Message) error
}

func (u *scriptedUpstream) queries() []dnsmessage.Message {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]dnsmessage.Message(nil), u.asked...)
}

func (u *scriptedUpstream) set(reply func(context.Context, dnsmessage.Message, *dnsmessage.Message) error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.reply = reply
}

func (u *scriptedUpstream) backend() *mockBackend {
	return &mockBackend{queryFunc: func(ctx context.Context, raw []byte) ([]byte, error) {
		var q dnsmessage.Message
		if err := q.Unpack(raw); err != nil {
			return nil, err
		}
		u.mu.Lock()
		u.asked = append(u.asked, q)
		reply := u.reply
		u.mu.Unlock()
		resp := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: q.ID, Response: true, RecursionDesired: q.RecursionDesired, RecursionAvailable: true},
			Questions: q.Questions,
		}
		if err := reply(ctx, q, &resp); err != nil {
			return nil, err
		}
		return resp.Pack()
	}}
}

func optInServer(t *testing.T, reply func(context.Context, dnsmessage.Message, *dnsmessage.Message) error) (*Server, *scriptedUpstream) {
	t.Helper()
	parser, err := grants.NewParserWithName("example.com/cap/dns")
	if err != nil {
		t.Fatal(err)
	}
	up := &scriptedUpstream{reply: reply}
	server := &Server{
		LocalClient: &mockLocalClient{whoisFunc: func(context.Context, string) (*apitype.WhoIsResponse, error) {
			return &apitype.WhoIsResponse{
				Node:   &tailcfg.Node{Name: "client.example.com."},
				CapMap: tailcfg.PeerCapMap{"example.com/cap/dns": {optInRules}},
			}, nil
		}},
		WhoisCache:  cache.NewWhoisCache(time.Minute),
		GrantCache:  cache.NewGrantCache(time.Minute),
		GrantParser: parser,
		BackendMgr:  &mockBackendManager{backend: up.backend()},
		Logf:        func(string, ...any) {},
	}
	t.Cleanup(func() {
		server.WhoisCache.Close()
		server.GrantCache.Close()
	})
	return server, up
}

func optInAsk(t *testing.T, server *Server, q *dnsmessage.Message) *dnsmessage.Message {
	t.Helper()
	return unpackMsg(t, answerOn(t, server, "198.51.100.7:5353", mustPack(t, q)))
}

func optInQuery(name string, qtype dnsmessage.Type) *dnsmessage.Message {
	q := qmsg(42, name)
	q.Questions[0].Type = qtype
	return q
}

func optInA(name, ip string, ttl uint32) dnsmessage.Resource {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET}
	return aRecord(q, netip.MustParseAddr(ip), ttl)
}

func optInCNAME(from, to string) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(from), Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60},
		Body:   &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(to)},
	}
}

func answerWith(records ...dnsmessage.Resource) func(context.Context, dnsmessage.Message, *dnsmessage.Message) error {
	return func(_ context.Context, _ dnsmessage.Message, resp *dnsmessage.Message) error {
		resp.Answers = records
		return nil
	}
}

func echoA(_ context.Context, q dnsmessage.Message, resp *dnsmessage.Message) error {
	resp.Answers = []dnsmessage.Resource{optInA(q.Questions[0].Name.String(), "192.0.2.10", 60)}
	return nil
}

func wantOptInAddrs(t *testing.T, msg *dnsmessage.Message, want ...string) {
	t.Helper()
	wantAddrs(t, mustPack(t, msg), want...)
}

func TestTranslateSOA(t *testing.T) {
	server, up := optInServer(t, answerWith(
		optInA("app.site.example.com.", "192.0.2.10", 120),
		optInA("app.site.example.com.", "192.0.2.11", 90),
	))
	q := optInQuery("app.site.example.com.", dnsmessage.TypeA)
	if msg := optInAsk(t, server, q); len(msg.Answers) != 0 || len(msg.Authorities) != 0 {
		t.Fatalf("flag off: %v %v", msg.Answers, msg.Authorities)
	}

	server.TranslateSOA = true
	check := func(msg *dnsmessage.Message, ttl uint32) {
		t.Helper()
		if msg.RCode != dnsmessage.RCodeSuccess || len(msg.Answers) != 0 || msg.ID != q.ID || !msg.Authoritative {
			t.Fatalf("reply %+v", msg)
		}
		rr, ok := findSOA(msg)
		if !ok {
			t.Fatal("no SOA")
		}
		soa := rr.Body.(*dnsmessage.SOAResource)
		if rr.Header.Name.String() != "site.example.com." || rr.Header.TTL != ttl || soa.MinTTL != ttl {
			t.Fatalf("SOA %s ttl %d min %d", rr.Header.Name, rr.Header.TTL, soa.MinTTL)
		}
	}
	check(optInAsk(t, server, q), 90)
	wantOptInAddrs(t, optInAsk(t, server, optInQuery("app.site.example.com.", dnsmessage.TypeAAAA)),
		mustVia6(t, 1, "192.0.2.10"), mustVia6(t, 1, "192.0.2.11"))

	up.set(answerWith(optInA("app.site.example.com.", "203.0.113.10", 45)))
	wantOptInAddrs(t, optInAsk(t, server, q), "203.0.113.10")
	check(optInAsk(t, server, optInQuery("app.site.example.com.", dnsmessage.TypeAAAA)), 45)

	up.set(answerWith())
	if msg := optInAsk(t, server, q); len(msg.Authorities) != 0 {
		t.Fatalf("an empty upstream answer got %v", msg.Authorities)
	}
}

func TestTranslateSOAIsCachedAndServedStale(t *testing.T) {
	server, up := optInServer(t, echoA)
	server.TranslateSOA = true
	clk := newTestClock(time.Unix(1_000_000, 0))
	server.answers = staleCache(clk)
	q := optInQuery("app.site.example.com.", dnsmessage.TypeA)

	optInAsk(t, server, q)
	if _, ok := findSOA(optInAsk(t, server, q)); !ok {
		t.Fatal("cached reply has no SOA")
	}
	if n := len(up.queries()); n != 1 || server.answers.stats().Hits != 1 {
		t.Fatalf("upstream asked %d times, stats %+v", n, server.answers.stats())
	}

	up.set(func(context.Context, dnsmessage.Message, *dnsmessage.Message) error {
		return fmt.Errorf("down")
	})
	clk.add(2 * time.Minute)
	msg := optInAsk(t, server, q)
	rr, ok := findSOA(msg)
	if msg.RCode != dnsmessage.RCodeSuccess || !ok || rr.Header.TTL != staleAnswerTTL {
		t.Fatalf("stale reply %+v", msg)
	}
	waitIdle(t, server.answers)
}

func TestValidateRepliesFollowsChain(t *testing.T) {
	server, up := optInServer(t, answerWith(
		optInA("other.example.com.", "192.0.2.99", 60),
		optInCNAME("other.example.com.", "target.example.com."),
		optInA("target.example.com.", "192.0.2.10", 60),
		optInCNAME("mid.example.com.", "target.example.com."),
		optInCNAME("APP.site.example.com.", "mid.example.com."),
	))
	q := optInQuery("app.site.example.com.", dnsmessage.TypeAAAA)
	if msg := optInAsk(t, server, q); len(msg.Answers) != 2 {
		t.Fatalf("flag off: %d answers", len(msg.Answers))
	}

	server.ValidateReplies = true
	wantOptInAddrs(t, optInAsk(t, server, q), mustVia6(t, 1, "192.0.2.10"))

	up.set(answerWith(optInA("other.example.com.", "192.0.2.99", 60)))
	wantOptInAddrs(t, optInAsk(t, server, q))

	up.set(answerWith(
		optInCNAME("app.site.example.com.", "mid.example.com."),
		optInCNAME("mid.example.com.", "app.site.example.com."),
	))
	if msg := optInAsk(t, server, q); msg.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("loop: %v", msg.RCode)
	}

	var long []dnsmessage.Resource
	from := "app.site.example.com."
	for i := range maxCNAMEChain + 1 {
		to := fmt.Sprintf("hop%d.example.com.", i)
		long = append(long, optInCNAME(from, to))
		from = to
	}
	up.set(answerWith(long...))
	if msg := optInAsk(t, server, q); msg.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("long chain: %v", msg.RCode)
	}

	up.set(answerWith(
		optInA("other.example.com.", "192.0.2.99", 60),
		optInCNAME("app.zone.example.com.", "target.example.com."),
		optInA("target.example.com.", "192.0.2.10", 60),
	))
	wantOptInAddrs(t, optInAsk(t, server, optInQuery("app.zone.example.com.", dnsmessage.TypeAAAA)), mustVia6(t, 1, "192.0.2.10"))
}

func TestRequireWhois(t *testing.T) {
	server, up := optInServer(t, echoA)
	server.LocalClient = &mockLocalClient{whoisFunc: func(context.Context, string) (*apitype.WhoIsResponse, error) {
		return nil, fmt.Errorf("no whois")
	}}
	server.serverGrants = []grants.GrantConfig{mustGrant(t, optInRules)}
	q := optInQuery("app.fwd.example.com.", dnsmessage.TypeA)

	// The default check leaves addresses outside the tailnet ranges alone.
	server.RequireWhois = true
	wantOptInAddrs(t, optInAsk(t, server, q), "192.0.2.10")
	if !server.tailnetSource(mustVia6(t, 1, "192.0.2.10")) || server.tailnetSource("2001:db8::1") {
		t.Fatal("default tailnet check is wrong")
	}

	inside := netip.MustParsePrefix("198.51.100.0/24")
	server.isTailnet = inside.Contains
	server.RequireWhois = false
	wantOptInAddrs(t, optInAsk(t, server, q), "192.0.2.10")

	server.RequireWhois = true
	before := len(up.queries())
	if msg := optInAsk(t, server, q); msg.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("rcode %v, want SERVFAIL", msg.RCode)
	}
	wantOptInAddrs(t, unpackMsg(t, answerOn(t, server, "203.0.113.7:5353", mustPack(t, q))), "192.0.2.10")
	if n := len(up.queries()) - before; n != 1 {
		t.Fatalf("upstream asked %d times, want 1", n)
	}

	withRules(t, server, optInRules)
	wantOptInAddrs(t, optInAsk(t, server, q), "192.0.2.10")
	server.RulesOnly = false
	if msg := optInAsk(t, server, q); msg.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("merged rules: rcode %v, want SERVFAIL", msg.RCode)
	}
}

func TestDetachWhois(t *testing.T) {
	server, _ := optInServer(t, echoA)
	server.DetachWhois = true
	started, release := make(chan struct{}), make(chan struct{})
	server.LocalClient = &mockLocalClient{whoisFunc: func(ctx context.Context, _ string) (*apitype.WhoIsResponse, error) {
		close(started)
		<-release
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return &apitype.WhoIsResponse{
			Node:   &tailcfg.Node{Name: "client.example.com."},
			CapMap: tailcfg.PeerCapMap{"example.com/cap/dns": {optInRules}},
		}, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = server.getGrantsForSource(ctx, "198.51.100.7:5353")
	}()
	<-started
	cancel()
	<-done
	close(release)
	cfgs, err := server.getGrantsForSource(context.Background(), "198.51.100.7:5354")
	if err != nil || len(cfgs) != 1 {
		t.Fatalf("second caller: %d configs, %v", len(cfgs), err)
	}
}

func TestNormalizeQueries(t *testing.T) {
	server, up := optInServer(t, echoA)
	q := optInQuery("app.fwd.example.com.", dnsmessage.TypeA)
	q.RecursionDesired = false
	q.CheckingDisabled = true
	opt := optResource(4096)
	if err := opt.Header.SetEDNS0(4096, dnsmessage.RCodeSuccess, true); err != nil {
		t.Fatal(err)
	}
	opt.Body = &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 65001, Data: []byte{1}}}}
	q.Additionals = []dnsmessage.Resource{opt}

	optInAsk(t, server, q)
	if got := up.queries()[0]; got.RecursionDesired {
		t.Fatal("flag off changed RD")
	}

	server.NormalizeQueries = true
	for i, name := range []string{"app.fwd.example.com.", "app.example.com.", "app.zone.example.com."} {
		q.Questions[0].Name = dnsmessage.MustNewName(name)
		msg := optInAsk(t, server, q)
		if msg.RecursionDesired || msg.ID != q.ID {
			t.Errorf("%s: reply header %+v", name, msg.Header)
		}
		got := up.queries()[i+1]
		if !got.RecursionDesired || got.OpCode != 0 || !got.CheckingDisabled {
			t.Errorf("%s: upstream header %+v", name, got.Header)
		}
		if len(got.Additionals) != 1 {
			t.Fatalf("%s: %d additional records", name, len(got.Additionals))
		}
		sent := got.Additionals[0]
		if int(sent.Header.Class) != defaultMaxUDP || !sent.Header.DNSSECAllowed() || len(sent.Body.(*dnsmessage.OPTResource).Options) != 0 {
			t.Errorf("%s: upstream OPT %+v", name, sent)
		}
	}

	asked := len(up.queries())
	q.OpCode = 5
	if msg := optInAsk(t, server, q); msg.RCode != dnsmessage.RCodeNotImplemented || msg.OpCode != 5 {
		t.Fatalf("other opcode: %+v", msg.Header)
	}
	if len(up.queries()) != asked {
		t.Fatal("another opcode reached upstream")
	}
}

func TestNormalizeQueriesKeepsCacheIndependentOfRD(t *testing.T) {
	server, up := optInServer(t, func(ctx context.Context, q dnsmessage.Message, resp *dnsmessage.Message) error {
		if !q.RecursionDesired {
			resp.RCode = dnsmessage.RCodeServerFailure
			return nil
		}
		return echoA(ctx, q, resp)
	})
	server.NormalizeQueries = true
	server.AnswerCacheSize = 8
	server.ensureRuntime()

	first := optInQuery("app.fwd.example.com.", dnsmessage.TypeA)
	first.RecursionDesired = false
	msg := optInAsk(t, server, first)
	wantOptInAddrs(t, msg, "192.0.2.10")
	if msg.RecursionDesired {
		t.Error("first reply has RD set")
	}
	// The same ID takes the path that returns the stored bytes unchanged.
	msg = optInAsk(t, server, optInQuery("app.fwd.example.com.", dnsmessage.TypeA))
	wantOptInAddrs(t, msg, "192.0.2.10")
	if !msg.RecursionDesired || len(up.queries()) != 1 {
		t.Errorf("second reply RD %v after %d upstream queries", msg.RecursionDesired, len(up.queries()))
	}
}

func TestDetachCacheLoad(t *testing.T) {
	for _, detach := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		server, up := optInServer(t, func(loadCtx context.Context, q dnsmessage.Message, resp *dnsmessage.Message) error {
			cancel()
			if err := loadCtx.Err(); err != nil {
				return err
			}
			return echoA(loadCtx, q, resp)
		})
		server.DetachCacheLoad = detach
		server.AnswerCacheSize = 8
		server.ensureRuntime()

		q := optInQuery("app.fwd.example.com.", dnsmessage.TypeA)
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/dns-query", bytes.NewReader(mustPack(t, q)))
		req.Header.Set("Content-Type", "application/dns-message")
		server.ServePeerDNS(fakePeer{addr: netip.MustParseAddrPort("198.51.100.7:5353")}, httptest.NewRecorder(), req)

		msg := optInAsk(t, server, q)
		if len(up.queries()) != 1 {
			t.Fatalf("detach %v: upstream asked %d times", detach, len(up.queries()))
		}
		if detach {
			wantOptInAddrs(t, msg, "192.0.2.10")
		} else if msg.RCode != dnsmessage.RCodeServerFailure {
			t.Fatalf("flag off: rcode %v", msg.RCode)
		}
	}
}
