package e2e

import (
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
)

// Tailnet is an offline tailnet: testcontrol, a local DERP and STUN server,
// and per-source capability grants that the harness can change at runtime.
type Tailnet struct {
	Control *testcontrol.Server
	URL     string

	mu     sync.Mutex
	grants []Grant
	rev    int
}

// Grant gives the capabilities in Caps to traffic from the nodes named in
// Srcs (hostnames), or from every node when Srcs is empty.
type Grant struct {
	Srcs []string
	Caps tailcfg.PeerCapMap
}

func StartTailnet(t *testing.T) *Tailnet {
	t.Helper()
	derpMap := integration.RunDERPAndSTUN(t, t.Logf, "127.0.0.1")
	tn := &Tailnet{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctl := &testcontrol.Server{
		DERPMap:        derpMap,
		AllOnline:      true,
		MagicDNSDomain: "example.ts.net",
		TagOwners:      map[string][]string{"tag:proxy": nil, "tag:tsdnsproxy": nil},
		Logf:           func(string, ...any) {},
	}
	ctl.AltMapStream = tn.mapStream
	hs := httptest.NewUnstartedServer(ctl)
	hs.Listener.Close()
	hs.Listener = ln
	hs.Start()
	ctl.HTTPTestServer = hs
	t.Cleanup(hs.Close)
	tn.Control = ctl
	tn.URL = hs.URL
	return tn
}

// SetGrants replaces the capability grants. Streaming clients see the change
// within one poll interval.
func (tn *Tailnet) SetGrants(g ...Grant) {
	tn.mu.Lock()
	defer tn.mu.Unlock()
	tn.grants = g
	tn.rev++
}

// NodeAddrs returns the tailnet addresses of the node with that hostname.
func (tn *Tailnet) NodeAddrs(host string) []netip.Prefix {
	for _, n := range tn.Control.AllNodes() {
		if n.Hostinfo.Hostname() == host {
			return n.Addresses
		}
	}
	return nil
}

func (tn *Tailnet) filterRules() []tailcfg.FilterRule {
	tn.mu.Lock()
	grants := append([]Grant(nil), tn.grants...)
	tn.mu.Unlock()
	all := []netip.Prefix{tsaddr.AllIPv4(), tsaddr.AllIPv6()}
	var out []tailcfg.FilterRule
	for _, g := range grants {
		var srcs []string
		if len(g.Srcs) == 0 {
			srcs = []string{"*"}
		}
		for _, h := range g.Srcs {
			for _, p := range tn.NodeAddrs(h) {
				srcs = append(srcs, p.String())
			}
		}
		if len(srcs) == 0 {
			continue
		}
		out = append(out, tailcfg.FilterRule{SrcIPs: srcs, CapGrant: []tailcfg.CapGrant{{Dsts: all, CapMap: g.Caps}}})
	}
	return out
}

// mapStream replaces testcontrol's map poll so the packet filter can carry
// per-source CapGrants. It applies endpoint updates the way serveMap does,
// then streams a full netmap whenever it changes.
func (tn *Tailnet) mapStream(ctx context.Context, w testcontrol.MapStreamWriter, req *tailcfg.MapRequest) {
	ctl := tn.Control
	if !req.ReadOnly && !(req.Stream && req.Version >= 68) {
		if n := ctl.Node(req.NodeKey); n != nil {
			n.Endpoints = req.Endpoints
			n.DiscoKey = req.DiscoKey
			n.Cap = req.Version
			if req.Hostinfo != nil {
				n.Hostinfo = req.Hostinfo.View()
				if ni := req.Hostinfo.NetInfo; ni != nil && ni.PreferredDERP != 0 {
					n.HomeDERP = ni.PreferredDERP
				}
			}
			ctl.UpdateNode(n)
		}
	}
	if !req.Stream {
		_ = w.SendMapMessage(&tailcfg.MapResponse{})
		return
	}
	var last string
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	keepAlive := time.Now()
	for {
		res, err := ctl.MapResponse(req)
		if err != nil || res == nil {
			return
		}
		res.PacketFilter = append(res.PacketFilter, tn.filterRules()...)
		b, _ := json.Marshal(res)
		if string(b) != last {
			if err := w.SendMapMessage(res); err != nil {
				return
			}
			last = string(b)
			keepAlive = time.Now()
		} else if time.Since(keepAlive) > 20*time.Second {
			if err := w.SendMapMessage(&tailcfg.MapResponse{KeepAlive: true}); err != nil {
				return
			}
			keepAlive = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
