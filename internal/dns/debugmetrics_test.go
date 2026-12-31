package dns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/cache"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"github.com/rajsinghtech/tsdnsproxy/internal/metrics"
	"github.com/rajsinghtech/tsdnsproxy/internal/ui"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

// nxForSuffix answers NXDOMAIN for names under any of suffixes and echoes
// the question as an answer otherwise.
func nxForSuffix(suffixes ...string) *mockBackend {
	return &mockBackend{queryFunc: func(_ context.Context, query []byte) ([]byte, error) {
		var q dnsmessage.Message
		if err := q.Unpack(query); err != nil {
			return nil, err
		}
		name := q.Questions[0].Name.String()
		for _, suffix := range suffixes {
			if strings.HasSuffix(strings.ToLower(name), suffix) {
				return packedNXDOMAIN(q.ID, name, 60, 60), nil
			}
		}
		return answerLikeQuestion(q)
	}}
}

func TestUnmatchedQueriesAreCountedAndTracked(t *testing.T) {
	server := serverWithGrants(t, []grants.GrantConfig{{
		"example.com": {DNS: []string{"198.51.100.5:53"}},
	}}, nxForSuffix("example.net.", "in-addr.arpa."))
	server.LocalClient = &mockLocalClient{whoisFunc: func(_ context.Context, addr string) (*apitype.WhoIsResponse, error) {
		if addr == "100.64.0.1" {
			return &apitype.WhoIsResponse{Node: &tailcfg.Node{Name: "alice-laptop.example.ts.net."}}, nil
		}
		return nil, errors.New("no match for IP")
	}}
	m := metrics.New(metrics.Options{})
	server.Metrics = m
	server.Unmatched = ui.NewUnmatchedTracker(16)

	// 203.0.113.5 is not a tailnet peer, so it gets the proxy's own rules.
	askFrom(t, server, "203.0.113.5", "app.example.com.", dnsmessage.TypeA)
	askFrom(t, server, "100.64.0.1", "Foo.Bar.Example.Net.", dnsmessage.TypeA)
	askFrom(t, server, "203.0.113.5", "foo.bar.example.net.", dnsmessage.TypeAAAA)
	askFrom(t, server, "203.0.113.5", "wpad.", dnsmessage.TypeA)
	askFrom(t, server, "100.64.0.1", "host.in-addr.arpa.", dnsmessage.TypePTR)
	askFrom(t, server, "100.64.0.1", "kubernetes.default.svc.cluster.local.", dnsmessage.TypeA)

	body := wantMetrics(t, m,
		`tsdnsproxy_unmatched_suffix_queries_total{qtype="A",rcode="NXDOMAIN",suffix="example.net"} 1`,
		`tsdnsproxy_unmatched_suffix_queries_total{qtype="AAAA",rcode="NXDOMAIN",suffix="example.net"} 1`,
		`tsdnsproxy_unmatched_suffix_queries_total{qtype="A",rcode="NOERROR",suffix="single_label"} 1`,
		`tsdnsproxy_unmatched_suffix_queries_total{qtype="PTR",rcode="NXDOMAIN",suffix="in-addr.arpa"} 1`,
		`tsdnsproxy_unmatched_suffix_queries_total{qtype="A",rcode="NOERROR",suffix="cluster.local"} 1`,
		`tsdnsproxy_rule_responses_total{kind="default",rcode="NXDOMAIN",rule="default"} 3`,
		`tsdnsproxy_rule_responses_total{kind="default",rcode="NOERROR",rule="default"} 2`,
		`tsdnsproxy_rule_responses_total{kind="forward",rcode="NOERROR",rule="example.com"} 1`,
	)
	if strings.Contains(body, `suffix="example.com"`) {
		t.Fatalf("matched name counted as unmatched\n%s", body)
	}

	r := server.Unmatched.Report()
	if r.Tracked != 4 {
		t.Fatalf("tracked %d names: %+v", r.Tracked, r.Names)
	}
	top := r.Names[0]
	if top.Name != "foo.bar.example.net" || top.Total != 2 || top.NXDomain != 2 || top.QTypes["A"] != 1 || top.QTypes["AAAA"] != 1 {
		t.Fatalf("top %+v", top)
	}
	want := []ui.UnmatchedCaller{{IP: "203.0.113.5"}, {IP: "100.64.0.1", Identity: "alice-laptop.example.ts.net"}}
	if fmt.Sprint(top.Callers) != fmt.Sprint(want) {
		t.Fatalf("callers %v, want %v", top.Callers, want)
	}
	if r.Suffixes[0].Suffix != "example.net" || r.Suffixes[0].Total != 2 {
		t.Fatalf("suffixes %+v", r.Suffixes)
	}
}

func TestRefusedUnmatchedIsTracked(t *testing.T) {
	server := serverWithGrants(t, []grants.GrantConfig{{
		"example.com": {DNS: []string{"198.51.100.5:53"}},
	}}, nxForSuffix("never."))
	server.RefuseUnmatched = true
	m := metrics.New(metrics.Options{})
	server.Metrics = m
	server.Unmatched = ui.NewUnmatchedTracker(4)
	askFrom(t, server, "203.0.113.5", "db.example.org.", dnsmessage.TypeA)
	wantMetrics(t, m,
		`tsdnsproxy_unmatched_suffix_queries_total{qtype="A",rcode="REFUSED",suffix="example.org"} 1`,
		`tsdnsproxy_rule_responses_total{kind="refuse",rcode="REFUSED",rule="default"} 1`,
	)
	if r := server.Unmatched.Report(); r.Tracked != 1 || r.Names[0].Name != "db.example.org" {
		t.Fatalf("report %+v", r)
	}
}

func TestUnmatchedWithoutTracker(t *testing.T) {
	server := serverWithGrants(t, nil, nxForSuffix("never."))
	m := metrics.New(metrics.Options{})
	server.Metrics = m
	askFrom(t, server, "203.0.113.5", "a.example.com.", dnsmessage.TypeA)
	wantMetrics(t, m, `tsdnsproxy_unmatched_suffix_queries_total{qtype="A",rcode="NOERROR",suffix="example.com"} 1`)
}

func TestWhoisMetricsAndGrantFallback(t *testing.T) {
	var calls atomic.Int32
	server := serverWithGrants(t, []grants.GrantConfig{{
		"example.com": {DNS: []string{"198.51.100.5:53"}},
	}}, nxForSuffix("never."))
	server.WhoisCache.Close()
	server.WhoisCache = cache.NewWhoisCacheWithNegative(time.Minute, time.Minute)
	server.LocalClient = &mockLocalClient{whoisFunc: func(_ context.Context, addr string) (*apitype.WhoIsResponse, error) {
		calls.Add(1)
		switch addr {
		case "100.64.0.1":
			return &apitype.WhoIsResponse{Node: &tailcfg.Node{Name: "alice.example.ts.net."}}, nil
		case "100.64.0.3":
			return nil, fmt.Errorf("whois: %w", context.DeadlineExceeded)
		default:
			return nil, errors.New("no match for IP")
		}
	}}
	m := metrics.New(metrics.Options{})
	server.Metrics = m

	ctx := context.Background()
	for _, addr := range []string{"100.64.0.1:1", "100.64.0.1:2", "100.64.0.2:1", "100.64.0.2:2", "100.64.0.3:1", "203.0.113.5:1", "203.0.113.5:2", "203.0.113.5:3"} {
		if _, err := server.getGrantsForSource(ctx, addr); err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
	}
	// 100.64.0.2 is a tailnet address, so its failure is asked again; the
	// address outside the tailnet is asked once and then remembered.
	if n := calls.Load(); n != 5 {
		t.Fatalf("whois calls = %d, want 5", n)
	}
	wantMetrics(t, m,
		`tsdnsproxy_whois_lookups_total{result="hit"} 3`,
		`tsdnsproxy_whois_lookups_total{result="miss_ok"} 1`,
		`tsdnsproxy_whois_lookups_total{result="miss_err"} 3`,
		`tsdnsproxy_whois_lookups_total{result="timeout"} 1`,
		"tsdnsproxy_whois_duration_seconds_count 5",
		`tsdnsproxy_grant_fallback_total{reason="whois_err_server_grants"} 6`,
		`tsdnsproxy_grant_fallback_total{reason="whois_err_rules"} 0`,
		`tsdnsproxy_grant_fallback_total{reason="no_local_client"} 0`,
	)
}

func TestGrantFallbackRulesAndNoClient(t *testing.T) {
	path := writeExampleRules(t, `{"example.com": {"dns": ["198.51.100.5:53"]}}`)
	rules, err := grants.OpenRulesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	server := serverWithGrants(t, nil, nxForSuffix("never."))
	server.Rules = rules
	m := metrics.New(metrics.Options{})
	server.Metrics = m
	if _, err := server.getGrantsForSource(context.Background(), "203.0.113.5:1"); err != nil {
		t.Fatal(err)
	}
	noClient := &Server{WhoisCache: server.WhoisCache, Metrics: m}
	if _, err := noClient.getGrantsForSource(context.Background(), "203.0.113.5:1"); err == nil {
		t.Fatal("no local client succeeded")
	}
	wantMetrics(t, m,
		`tsdnsproxy_grant_fallback_total{reason="whois_err_rules"} 1`,
		`tsdnsproxy_grant_fallback_total{reason="no_local_client"} 1`,
		`tsdnsproxy_grant_fallback_total{reason="whois_err_server_grants"} 0`,
	)
}

func TestWhoisResult(t *testing.T) {
	for _, tc := range []struct {
		loaded bool
		err    error
		want   string
	}{
		{false, nil, metrics.WhoisHit},
		{false, errors.New("remembered"), metrics.WhoisHit},
		{true, nil, metrics.WhoisMissOK},
		{true, errors.New("no match"), metrics.WhoisMissErr},
		{true, fmt.Errorf("whois: %w", context.DeadlineExceeded), metrics.WhoisTimeout},
		{true, context.Canceled, metrics.WhoisMissErr},
	} {
		if got := whoisResult(tc.loaded, tc.err); got != tc.want {
			t.Errorf("whoisResult(%v, %v) = %q, want %q", tc.loaded, tc.err, got, tc.want)
		}
	}
}

func TestDropProto(t *testing.T) {
	for via, want := range map[string]string{"udp": "udp", "tcp": "tcp", "service": "tcp", "peerapi": "peerapi"} {
		if got := dropProto(via); got != want {
			t.Errorf("dropProto(%q) = %q, want %q", via, got, want)
		}
	}
}

func TestDroppedWriteErrorAndPanic(t *testing.T) {
	var explode atomic.Bool
	backend := &mockBackend{queryFunc: func(_ context.Context, query []byte) ([]byte, error) {
		if explode.Load() {
			panic("backend exploded")
		}
		var q dnsmessage.Message
		if err := q.Unpack(query); err != nil {
			return nil, err
		}
		return answerLikeQuestion(q)
	}}
	server := serverWithGrants(t, nil, backend)
	m := metrics.New(metrics.Options{})
	server.Metrics = m
	failing := &mockPacketConn{writeToFunc: func([]byte, net.Addr) (int, error) { return 0, errors.New("broken pipe") }}
	addr := &net.UDPAddr{IP: net.ParseIP("203.0.113.5"), Port: 5353}
	q := packQuestion(t, 9, "a.example.com.", dnsmessage.TypeA)
	server.handleQuery(context.Background(), failing, addr, q, "udp")
	server.handleQuery(context.Background(), failing, addr, q, "tcp")
	server.handleQuery(context.Background(), failing, addr, q, "service")

	explode.Store(true)
	var servfail []byte
	pc := &mockPacketConn{writeToFunc: func(b []byte, _ net.Addr) (int, error) {
		servfail = append([]byte(nil), b...)
		return len(b), nil
	}}
	server.handleQuery(context.Background(), pc, addr, q, "peerapi")
	if rcodeOf(servfail) != "SERVFAIL" {
		t.Fatalf("panic answered %s", rcodeOf(servfail))
	}
	wantMetrics(t, m,
		`tsdnsproxy_dropped_total{proto="udp",reason="write_error"} 1`,
		`tsdnsproxy_dropped_total{proto="tcp",reason="write_error"} 2`,
		`tsdnsproxy_dropped_total{proto="peerapi",reason="panic"} 1`,
		`tsdnsproxy_dropped_total{proto="udp",reason="panic"} 0`,
	)
}

func TestDroppedWorkerPoolFull(t *testing.T) {
	server := serverWithGrants(t, nil, nxForSuffix("never."))
	server.MaxInflight = 1
	m := metrics.New(metrics.Options{})
	server.Metrics = m
	server.ensureRuntime()
	if !server.acquire(metrics.ProtoUDP) {
		t.Fatal("first acquire failed")
	}
	defer server.release()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	udpDone := make(chan error, 1)
	go func() { udpDone <- server.serveUDP(ctx, pc) }()
	client, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write(packQuestion(t, 1, "a.example.com.", dnsmessage.TypeA)); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpDone := make(chan error, 1)
	go func() { tcpDone <- server.serveTCP(ctx, ln) }()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("tcp connection served with a full pool")
	}
	conn.Close()

	req := httptest.NewRequest(http.MethodPost, "http://100.64.0.1/dns-query", bytes.NewReader(packQuestion(t, 2, "a.example.com.", dnsmessage.TypeA)))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	server.ServePeerDNS(fakePeer{addr: netip.MustParseAddrPort("100.64.0.9:41641")}, rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("peerapi status %d", rec.Code)
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		body := metricText(t, m)
		if strings.Contains(body, `tsdnsproxy_dropped_total{proto="udp",reason="worker_pool_full"} 1`) &&
			strings.Contains(body, `tsdnsproxy_dropped_total{proto="tcp",reason="worker_pool_full"} 1`) &&
			strings.Contains(body, `tsdnsproxy_dropped_total{proto="peerapi",reason="worker_pool_full"} 1`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("drops not recorded\n%s", body)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-udpDone
	<-tcpDone
}

func TestCacheHitKindsThroughServer(t *testing.T) {
	backend := &mockBackend{queryFunc: func(_ context.Context, query []byte) ([]byte, error) {
		var q dnsmessage.Message
		if err := q.Unpack(query); err != nil {
			return nil, err
		}
		name := q.Questions[0].Name.String()
		switch {
		case strings.HasPrefix(name, "missing."):
			return packedNXDOMAIN(q.ID, name, 60, 60), nil
		case strings.HasPrefix(name, "down."):
			return nil, errors.New("upstream down")
		default:
			return packedA(q.ID, name, 60, [4]byte{192, 0, 2, 1}), nil
		}
	}}
	server := serverWithGrants(t, nil, backend)
	server.AnswerCacheSize = 10
	m := metrics.New(metrics.Options{})
	server.Metrics = m
	m.WatchAnswerCache(server.AnswerCacheUsage)
	wantMetrics(t, m, "tsdnsproxy_cache_entries 0", "tsdnsproxy_cache_capacity 10")
	for range 2 {
		askFrom(t, server, "203.0.113.5", "ok.example.com.", dnsmessage.TypeA)
		askFrom(t, server, "203.0.113.5", "missing.example.com.", dnsmessage.TypeA)
		askFrom(t, server, "203.0.113.5", "down.example.com.", dnsmessage.TypeA)
	}
	wantMetrics(t, m,
		"tsdnsproxy_cache_hits_total 3",
		`tsdnsproxy_cache_hits_by_kind_total{kind="positive"} 1`,
		`tsdnsproxy_cache_hits_by_kind_total{kind="negative"} 1`,
		`tsdnsproxy_cache_hits_by_kind_total{kind="servfail"} 1`,
		"tsdnsproxy_cache_entries 3",
		"tsdnsproxy_cache_capacity 10",
	)
}

func TestHitKind(t *testing.T) {
	nodata := packedA(1, "a.example.com.", 60, [4]byte{192, 0, 2, 1})
	nodata[6], nodata[7] = 0, 0
	for _, tc := range []struct {
		e    *answerEntry
		want string
	}{
		{&answerEntry{raw: packedA(1, "a.example.com.", 60, [4]byte{192, 0, 2, 1})}, metrics.CacheHitPositive},
		{&answerEntry{raw: packedNXDOMAIN(1, "a.example.com.", 60, 60)}, metrics.CacheHitNegative},
		{&answerEntry{raw: nodata}, metrics.CacheHitNegative},
		{&answerEntry{raw: servfailTemplate(), failed: true}, metrics.CacheHitServfail},
		{&answerEntry{raw: []byte{1, 2}}, metrics.CacheHitPositive},
	} {
		if got := hitKind(tc.e); got != tc.want {
			t.Errorf("hitKind = %q, want %q", got, tc.want)
		}
	}
}

func TestAnswerCacheUsageOff(t *testing.T) {
	server := serverWithGrants(t, nil, nxForSuffix("never."))
	if e, c := server.AnswerCacheUsage(); e != 0 || c != 0 {
		t.Fatalf("usage with cache off = %d, %d", e, c)
	}
	var nilServer *Server
	if e, c := nilServer.AnswerCacheUsage(); e != 0 || c != 0 {
		t.Fatalf("nil server usage = %d, %d", e, c)
	}
}
