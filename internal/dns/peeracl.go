package dns

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/config"
	"github.com/rajsinghtech/tsdnsproxy/internal/constants"
	"github.com/rajsinghtech/tsdnsproxy/internal/metrics"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/netmap"
	"tailscale.com/wgengine/filter"
)

const peerACLLogInterval = time.Minute

// packetFilter returns this node's current packet filter, or nil.
func (s *Server) packetFilter() *filter.Filter {
	if s.peerFilter != nil {
		return s.peerFilter()
	}
	if s.TSServer == nil {
		return nil
	}
	sys := s.TSServer.Sys()
	if sys == nil {
		return nil
	}
	engine, ok := sys.Engine.GetOK()
	if !ok || engine == nil {
		return nil
	}
	return engine.GetFilter()
}

// peerACLTargets are the DNS endpoints from -listen-addrs that the PeerAPI
// access check accepts besides port 53 on this node.
type peerACLTargets struct {
	ports    []uint16
	services []serviceConfig
}

// SetPeerACLListeners records the custom tailnet ports and hosted Services
// in listenAddrs. Call it before UsePeerAPI.
func (s *Server) SetPeerACLListeners(listenAddrs string) {
	t := &peerACLTargets{}
	for _, entry := range strings.Split(listenAddrs, ",") {
		entry = strings.TrimSpace(entry)
		if svc, ok, err := config.ParseServiceListener(entry); ok {
			if err == nil {
				t.services = append(t.services, serviceConfig{name: svc.Name, port: svc.Port})
			}
			continue
		}
		_, portStr, err := net.SplitHostPort(entry)
		if err != nil || !s.shouldUseTSNet(entry) {
			continue
		}
		if port, err := strconv.ParseUint(portStr, 10, 16); err == nil && port != 0 && port != constants.DNSDefaultPort {
			t.ports = append(t.ports, uint16(port))
		}
	}
	s.peerTargets = t
}

func mayReach(f *filter.Filter, src, dst netip.Addr, port uint16) bool {
	if dst.BitLen() != src.BitLen() {
		return false
	}
	return f.Check(src, dst, port, ipproto.UDP) == filter.Accept ||
		f.Check(src, dst, port, ipproto.TCP) == filter.Accept
}

// peerMayQuery reports whether the packet filter lets the PeerAPI caller
// reach a DNS endpoint of this node over UDP or TCP: port 53 or a custom
// listen port on the node's address, or the port of a hosted Service on its
// VIP, or whether the peer holds a grant under the capability. Tailscale lets PeerAPI traffic past that filter, so it is checked here.
func (s *Server) peerMayQuery(h ipnlocal.PeerAPIHandler, src netip.Addr) bool {
	f := s.packetFilter()
	self := h.Self()
	if lb := h.LocalBackend(); lb != nil {
		// h.Self() dates from when the connection opened.
		if nm := lb.NetMapNoPeers(); nm != nil && nm.SelfNode.Valid() {
			self = nm.SelfNode
		}
	}
	if f == nil || !self.Valid() {
		return false
	}
	if peer := h.Peer(); peer.Valid() && (peer.IsJailed() || peer.UnsignedPeerAPIOnly()) {
		return false
	}
	// A grant of DNS rules to this peer is explicit permission to ask, even
	// when the grant lists no ports.
	if !s.RulesOnly && len(h.PeerCaps()[peercap.Cap(s.capName())]) > 0 {
		return true
	}
	t := s.peerTargets
	if t == nil {
		t = &peerACLTargets{}
	}
	for _, prefix := range self.Addresses().All() {
		if !prefix.IsSingleIP() {
			continue
		}
		if mayReach(f, src, prefix.Addr(), constants.DNSDefaultPort) {
			return true
		}
		for _, port := range t.ports {
			if mayReach(f, src, prefix.Addr(), port) {
				return true
			}
		}
	}
	if len(t.services) == 0 {
		return false
	}
	hosted := (&netmap.NetworkMap{SelfNode: self}).GetVIPServiceIPMap()
	for _, svc := range t.services {
		for _, vip := range hosted[tailcfg.ServiceName(svc.name)] {
			if mayReach(f, src, vip, svc.port) {
				return true
			}
		}
	}
	return false
}

// peerACLRefuses applies -peerapi-acl to one query. It reports whether the
// query must be refused.
func (s *Server) peerACLRefuses(h ipnlocal.PeerAPIHandler) bool {
	mode := s.PeerAPIACL
	if mode != config.PeerAPIACLLog && mode != config.PeerAPIACLEnforce {
		return false
	}
	src := h.RemoteAddr().Addr().Unmap()
	allowed := s.peerMayQuery(h, src)
	s.Metrics.PeerAPIACL(mode, allowed)
	if allowed {
		return false
	}
	if ok, held := s.peerACLLog.allow(src.String(), peerACLLogInterval, time.Now()); ok {
		node := ""
		if peer := h.Peer(); peer.Valid() {
			node = strings.TrimSuffix(peer.Name(), ".")
		}
		s.logger().Warn("peerapi acl denied", "peer", src.String(), "node", node, "mode", mode, "suppressed", held)
	}
	return mode == config.PeerAPIACLEnforce
}

// refusePeerQuery answers REFUSED to a query the PeerAPI ACL denied.
func (s *Server) refusePeerQuery(pc *replyConn, addr net.Addr, query []byte) {
	start := time.Now()
	var msg dnsmessage.Message
	if err := msg.Unpack(query); err != nil || msg.Response {
		return
	}
	qname, qtype := "", ""
	if len(msg.Questions) > 0 {
		qtype = msg.Questions[0].Type.String()
		if validateQueryName(msg.Questions[0].Name) == nil {
			qname = msg.Questions[0].Name.String()
		}
	}
	raw, err := refusedResponse(&msg)
	if err != nil {
		return
	}
	pc.reply = raw
	s.Metrics.RuleQuery(metrics.RuleDefault, "refuse", "REFUSED")
	explain := func() queryFacts { return queryFacts{action: "refuse", source: "peerapi-acl", cache: "off"} }
	s.recordQuery(metrics.ProtoPeerAPI, addr.String(), qname, qtype, "REFUSED", time.Since(start), nil, explain)
	s.emitQuery(start, metrics.ProtoPeerAPI, qname, qtype, "REFUSED", sourceAddr(addr).String(), explain)
}
