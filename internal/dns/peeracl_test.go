package dns

import (
	"bytes"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/config"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"github.com/rajsinghtech/tsdnsproxy/internal/metrics"
	"go4.org/netipx"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/wgengine/filter"
)

type aclPeer struct {
	fakePeer
	self, peer *tailcfg.Node
	caps       tailcfg.PeerCapMap
}

func (p aclPeer) PeerCaps() tailcfg.PeerCapMap { return p.caps }
func (p aclPeer) Self() tailcfg.NodeView       { return p.self.View() }
func (p aclPeer) Peer() tailcfg.NodeView       { return p.peer.View() }

func aclFilter(t *testing.T, rules ...tailcfg.FilterRule) *filter.Filter {
	t.Helper()
	matches, err := filter.MatchesFromFilterRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	var b netipx.IPSetBuilder
	b.AddPrefix(netip.MustParsePrefix("100.64.0.1/32"))
	b.AddPrefix(netip.MustParsePrefix("fd7a:115c:a1e0::1/128"))
	local, _ := b.IPSet()
	return filter.New(matches, nil, local, local, nil, t.Logf)
}

func portRule(src string, port uint16, proto ...int) tailcfg.FilterRule {
	return tailcfg.FilterRule{SrcIPs: []string{src}, IPProto: proto,
		DstPorts: []tailcfg.NetPortRange{{IP: "*", Ports: tailcfg.PortRange{First: port, Last: port}}}}
}

func TestPeerMayQuery(t *testing.T) {
	self := &tailcfg.Node{Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32"), netip.MustParsePrefix("fd7a:115c:a1e0::1/128")}}
	capOnly := tailcfg.FilterRule{SrcIPs: []string{"100.64.0.2"}, CapGrant: []tailcfg.CapGrant{{
		Dsts: self.Addresses, CapMap: tailcfg.PeerCapMap{"example.com/cap/dns": {`{}`}}}}}
	for _, tc := range []struct {
		name  string
		src   string
		rules []tailcfg.FilterRule
		peer  *tailcfg.Node
		want  bool
	}{
		{name: "udp 53", src: "100.64.0.2:1000", rules: []tailcfg.FilterRule{portRule("100.64.0.2", 53, 17)}, want: true},
		{name: "tcp 53", src: "100.64.0.2:1000", rules: []tailcfg.FilterRule{portRule("100.64.0.2", 53, 6)}, want: true},
		{name: "ipv6", src: "[fd7a:115c:a1e0::2]:1000", rules: []tailcfg.FilterRule{portRule("*", 53)}, want: true},
		{name: "cap plus separate grant", src: "100.64.0.2:1000", rules: []tailcfg.FilterRule{capOnly, portRule("*", 53)}, want: true},
		{name: "cap only", src: "100.64.0.2:1000", rules: []tailcfg.FilterRule{capOnly}},
		{name: "other port", src: "100.64.0.2:1000", rules: []tailcfg.FilterRule{portRule("100.64.0.2", 80)}},
		{name: "other peer", src: "100.64.0.3:1000", rules: []tailcfg.FilterRule{portRule("100.64.0.2", 53)}},
		{name: "jailed", src: "100.64.0.2:1000", rules: []tailcfg.FilterRule{portRule("*", 53)}, peer: &tailcfg.Node{IsJailed: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := aclFilter(t, tc.rules...)
			s := &Server{peerFilter: func() *filter.Filter { return f }}
			addr := netip.MustParseAddrPort(tc.src)
			h := aclPeer{fakePeer: fakePeer{addr: addr}, self: self, peer: tc.peer}
			if got := s.peerMayQuery(h, addr.Addr()); got != tc.want {
				t.Fatalf("peerMayQuery = %v, want %v", got, tc.want)
			}
		})
	}
	h := aclPeer{fakePeer: fakePeer{addr: netip.MustParseAddrPort("100.64.0.2:1000")}, self: self}
	if (&Server{}).peerMayQuery(h, h.addr.Addr()) {
		t.Fatal("allowed without a packet filter")
	}
}

func TestPeerAPIACLModes(t *testing.T) {
	for _, tc := range []struct {
		mode, metric string
		want         dnsmessage.RCode
		logged       int
	}{
		{config.PeerAPIACLOff, "", dnsmessage.RCodeSuccess, 0},
		{config.PeerAPIACLLog, `tsdnsproxy_peerapi_acl_checks_total{mode="log",result="denied"} 2`, dnsmessage.RCodeSuccess, 1},
		{config.PeerAPIACLEnforce, `tsdnsproxy_peerapi_acl_checks_total{mode="enforce",result="denied"} 2`, dnsmessage.RCodeRefused, 1},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			var logs bytes.Buffer
			s := serverWithGrants(t, nil, ipv4Backend([4]byte{192, 0, 2, 1}))
			s.PeerAPIACL = tc.mode
			s.Metrics = metrics.New(metrics.Options{})
			s.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
			query := packQuestion(t, 9, "a.example.com.", dnsmessage.TypeA)
			for range 2 {
				resp := unpackMsg(t, postPeerDNS(t, s, netip.MustParseAddrPort("100.64.0.2:1000"), query))
				if resp.RCode != tc.want || resp.ID != 9 {
					t.Fatalf("rcode %v id %d, want %v", resp.RCode, resp.ID, tc.want)
				}
			}
			if n := strings.Count(logs.String(), "peerapi acl denied"); n != tc.logged {
				t.Fatalf("%d log lines, want %d: %s", n, tc.logged, logs.String())
			}
			if tc.metric != "" {
				wantMetrics(t, s.Metrics, tc.metric)
			}
		})
	}
}

func TestLogSampler(t *testing.T) {
	var l logSampler
	now := time.Now()
	if ok, _ := l.allow("a", time.Minute, now); !ok {
		t.Fatal("first line held back")
	}
	for range 3 {
		if ok, _ := l.allow("a", time.Minute, now.Add(time.Second)); ok {
			t.Fatal("repeat line allowed")
		}
	}
	if ok, _ := l.allow("b", time.Minute, now); !ok {
		t.Fatal("other key held back")
	}
	if ok, held := l.allow("a", time.Minute, now.Add(time.Minute)); !ok || held != 3 {
		t.Fatalf("after interval: %v %d", ok, held)
	}
}

func TestPeerMayQueryServicesAndCustomPorts(t *testing.T) {
	self := &tailcfg.Node{
		Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")},
		CapMap:    tailcfg.NodeCapMap{nodecap.ServiceHost: {`{"svc:dns":["100.64.0.50"],"svc:other":["100.64.0.60"]}`}},
	}
	src := netip.MustParseAddr("100.64.0.2")
	h := aclPeer{fakePeer: fakePeer{addr: netip.AddrPortFrom(src, 1000)}, self: self}
	for _, tc := range []struct {
		listen, dst string
		port        uint16
		want        bool
	}{
		{"tailscale,svc:dns", "100.64.0.50", 53, true},
		{"svc:dns@5353", "100.64.0.50", 5353, true},
		{"tailscale,svc:dns", "100.64.0.60", 53, false},
		{"tailscale", "100.64.0.50", 53, false},
		{"100.64.0.1:5353", "100.64.0.1", 5353, true},
		{"127.0.0.1:5353", "100.64.0.1", 5353, false},
	} {
		matches, err := filter.MatchesFromFilterRules([]tailcfg.FilterRule{{SrcIPs: []string{"*"},
			DstPorts: []tailcfg.NetPortRange{{IP: tc.dst, Ports: tailcfg.PortRange{First: tc.port, Last: tc.port}}}}})
		if err != nil {
			t.Fatal(err)
		}
		var b netipx.IPSetBuilder
		b.AddPrefix(netip.MustParsePrefix("100.64.0.0/10"))
		local, _ := b.IPSet()
		f := filter.New(matches, nil, local, local, nil, t.Logf)
		s := &Server{peerFilter: func() *filter.Filter { return f }}
		s.SetPeerACLListeners(tc.listen)
		if got := s.peerMayQuery(h, src); got != tc.want {
			t.Errorf("%s to %s:%d = %v, want %v", tc.listen, tc.dst, tc.port, got, tc.want)
		}
	}
}

func TestPeerMayQueryWithCapability(t *testing.T) {
	f := aclFilter(t)
	src := netip.MustParseAddr("100.64.0.2")
	h := aclPeer{fakePeer: fakePeer{addr: netip.AddrPortFrom(src, 1000)},
		self: &tailcfg.Node{Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}},
		caps: tailcfg.PeerCapMap{grants.DefaultCapName: {`{}`}}}
	s := &Server{peerFilter: func() *filter.Filter { return f }, GrantParser: grants.NewParser()}
	if !s.peerMayQuery(h, src) {
		t.Fatal("capability holder refused")
	}
	s.RulesOnly = true
	if s.peerMayQuery(h, src) {
		t.Fatal("capability counted with grants off")
	}
	s.RulesOnly = false
	h.caps = tailcfg.PeerCapMap{"example.com/cap/other": {`{}`}}
	if s.peerMayQuery(h, src) {
		t.Fatal("unrelated capability counted")
	}
}
