package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/backend"
	"github.com/rajsinghtech/tsdnsproxy/internal/cache"
	"github.com/rajsinghtech/tsdnsproxy/internal/capcheck"
	"github.com/rajsinghtech/tsdnsproxy/internal/config"
	"github.com/rajsinghtech/tsdnsproxy/internal/dns"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"github.com/rajsinghtech/tsdnsproxy/internal/health"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/client/local"
	"tailscale.com/derp/derpserver"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/netns"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

type testNode struct {
	*tsnet.Server
	lc     *local.Client
	status *ipnstate.Status
	ip     netip.Addr
}

func startNode(t *testing.T, ctx context.Context, controlURL, name string, routes bool) *testNode {
	t.Helper()
	s := &tsnet.Server{Dir: t.TempDir(), ControlURL: controlURL, Hostname: name, Store: new(mem.Store), Ephemeral: true, UserLogf: logger.Discard}
	t.Cleanup(func() { _ = s.Close() })
	lc, err := s.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	if routes {
		if err := acceptRoutes(ctx, lc); err != nil {
			t.Fatal(err)
		}
	}
	st, err := s.Up(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return &testNode{Server: s, lc: lc, status: st, ip: st.TailscaleIPs[0]}
}

func eventually(t *testing.T, ctx context.Context, what string, f func() error) {
	t.Helper()
	for {
		err := f()
		if err == nil {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%s: %v", what, err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// serveUpstream answers DNS over TCP with one A record.
func serveUpstream(c net.Conn, ip [4]byte) {
	defer c.Close()
	for {
		var size uint16
		if binary.Read(c, binary.BigEndian, &size) != nil {
			return
		}
		buf := make([]byte, size)
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		var m dnsmessage.Message
		if m.Unpack(buf) != nil || len(m.Questions) != 1 {
			return
		}
		m.Response = true
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: ip},
		}}
		raw, _ := m.Pack()
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(raw))), raw...)); err != nil {
			return
		}
	}
}

func dnsQuery(t *testing.T, name string, qtype dnsmessage.Type) []byte {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 42, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: qtype, Class: dnsmessage.ClassINET}}}
	raw, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func udpAsk(ctx context.Context, from *testNode, to netip.Addr, q []byte) (*dnsmessage.Message, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	c, err := from.Dial(ctx, "udp", netip.AddrPortFrom(to, 53).String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	m := new(dnsmessage.Message)
	return m, m.Unpack(buf[:n])
}

func peerAPIAsk(ctx context.Context, from *testNode, to netip.Addr, q []byte) (*dnsmessage.Message, error) {
	st, err := from.lc.Status(ctx)
	if err != nil {
		return nil, err
	}
	base := ""
	for _, p := range st.Peer {
		if len(p.TailscaleIPs) > 0 && p.TailscaleIPs[0] == to && len(p.PeerAPIURL) > 0 {
			base = p.PeerAPIURL[0]
		}
	}
	if base == "" {
		return nil, fmt.Errorf("no peerapi url")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/dns-query", bytes.NewReader(q))
	req.Header.Set("Content-Type", "application/dns-message")
	resp, err := from.HTTPClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, raw)
	}
	m := new(dnsmessage.Message)
	return m, m.Unpack(raw)
}

func wantVia6(m *dnsmessage.Message, err error) error {
	if err != nil {
		return err
	}
	want, _ := tsaddr.MapVia(1, netip.MustParsePrefix("198.51.100.19/32"))
	if len(m.Answers) != 1 {
		return fmt.Errorf("rcode %v, %d answers", m.RCode, len(m.Answers))
	}
	aaaa, ok := m.Answers[0].Body.(*dnsmessage.AAAAResource)
	if !ok || netip.AddrFrom16(aaaa.AAAA) != want.Addr() {
		return fmt.Errorf("answer %v, want %v", m.Answers[0].Body, want.Addr())
	}
	return nil
}

// startDERP runs an in-process DERP server without STUN.
func startDERP(t *testing.T) *tailcfg.DERPMap {
	d := derpserver.New(key.NewNode(), logger.Discard)
	srv := httptest.NewUnstartedServer(derpserver.Handler(d))
	srv.Config.ErrorLog = logger.StdLogger(logger.Discard)
	srv.Config.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	srv.StartTLS()
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
		_ = d.Close()
	})
	return &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: {
		RegionID: 1, RegionCode: "test",
		Nodes: []*tailcfg.DERPNode{{Name: "t1", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
			STUNPort: -1, DERPPort: srv.Listener.Addr().(*net.TCPAddr).Port, InsecureForTests: true}},
	}}}
}

// TestTailnetIntegration runs the proxy on an in-process tailnet: a granted
// client resolves through an upstream behind a subnet router, and a client
// without port 53 access is refused over PeerAPI.
func TestTailnetIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	control := &testcontrol.Server{DERPMap: startDERP(t),
		DNSConfig: &tailcfg.DNSConfig{Proxied: true}, MagicDNSDomain: "example.ts.net", Logf: logger.Discard}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	url := control.HTTPTestServer.URL

	router := startNode(t, ctx, url, "router", false)
	route := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	if _, err := router.lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{AdvertiseRoutes: route}, AdvertiseRoutesSet: true}); err != nil {
		t.Fatal(err)
	}
	control.SetSubnetRoutes(router.status.Self.PublicKey, route)
	upstream := netip.MustParseAddrPort("192.0.2.53:53")
	defer router.RegisterFallbackTCPHandler(func(_, dst netip.AddrPort) (func(net.Conn), bool) {
		if dst != upstream {
			return nil, false
		}
		return func(c net.Conn) { serveUpstream(c, [4]byte{198, 51, 100, 19}) }, true
	})()

	proxy := startNode(t, ctx, url, "proxy", true)
	allowed := startNode(t, ctx, url, "allowed", false)
	denied := startNode(t, ctx, url, "denied", false)

	eventually(t, ctx, "netmap", func() error {
		st, err := proxy.lc.Status(ctx)
		if err != nil {
			return err
		}
		if len(st.Peer) < 3 {
			return fmt.Errorf("%d peers", len(st.Peer))
		}
		for _, p := range st.Peer {
			if len(p.PeerAPIURL) == 0 {
				return fmt.Errorf("peer %s not ready", p.HostName)
			}
		}
		return nil
	})
	key := proxy.status.Self.PublicKey
	mr, err := control.MapResponse(&tailcfg.MapRequest{NodeKey: key})
	if err != nil {
		t.Fatal(err)
	}
	grant := `{"site.example.com": {"dns": ["tailnet://192.0.2.53:53"], "translateid": 1, "timeout": "1s", "retries": 0, "allowips": ["198.51.100.0/24"]}}`
	mr.PacketFilter = []tailcfg.FilterRule{
		{SrcIPs: []string{allowed.ip.String()}, DstPorts: []tailcfg.NetPortRange{{IP: "*", Ports: tailcfg.PortRange{First: 53, Last: 53}}}},
		{SrcIPs: []string{denied.ip.String()}, DstPorts: []tailcfg.NetPortRange{{IP: "*", Ports: tailcfg.PortRange{First: 80, Last: 80}}}},
		{SrcIPs: []string{allowed.ip.String()}, CapGrant: []tailcfg.CapGrant{{Dsts: []netip.Prefix{tsaddr.AllIPv4(), tsaddr.AllIPv6()},
			CapMap: tailcfg.PeerCapMap{grants.DefaultCapName: {tailcfg.RawMessage(grant)}}}}},
	}
	if !control.AddRawMapResponse(key, mr) {
		t.Fatal("proxy not connected to control")
	}

	parser := grants.NewParser()
	check := &capcheck.Checker{Parser: parser, Fetch: proxy.lc.DebugPacketFilterRules, Logger: slog.New(slog.DiscardHandler)}
	eventually(t, ctx, "grant in packet filter", func() error {
		check.Check(ctx)
		if st := check.Status(); !st.Granted || st.GrantRules != 1 {
			return fmt.Errorf("status %+v", st)
		}
		return nil
	})

	mgr, err := backend.NewManager(nil, backend.Dialers{Direct: backend.HostDialer(), Tailnet: proxy.Server}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	whois, gc := cache.NewWhoisCache(time.Minute), cache.NewGrantCache(time.Minute)
	defer whois.Close()
	defer gc.Close()
	srv := &dns.Server{TSServer: proxy.Server, LocalClient: proxy.lc, WhoisCache: whois, GrantCache: gc, GrantParser: parser,
		BackendMgr: mgr, Logf: logger.Discard, Ready: &health.State{}, RefuseUnmatched: true, PeerAPIACL: config.PeerAPIACLEnforce}
	srv.UsePeerAPI()
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- srv.RunWithAddrs(runCtx, "tailscale", proxy.status) }()
	defer func() {
		stop()
		<-done
	}()

	q := dnsQuery(t, "host.site.example.com.", dnsmessage.TypeAAAA)
	eventually(t, ctx, "udp query", func() error { return wantVia6(udpAsk(ctx, allowed, proxy.ip, q)) })
	eventually(t, ctx, "peerapi query", func() error { return wantVia6(peerAPIAsk(ctx, allowed, proxy.ip, q)) })
	eventually(t, ctx, "denied peerapi query", func() error {
		m, err := peerAPIAsk(ctx, denied, proxy.ip, q)
		if err != nil {
			return err
		}
		if m.RCode != dnsmessage.RCodeRefused {
			return fmt.Errorf("rcode %v, want REFUSED", m.RCode)
		}
		return nil
	})
}
