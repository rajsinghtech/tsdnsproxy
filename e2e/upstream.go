package e2e

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// Answer is what a fake upstream returns for one name.
type Answer struct {
	RCode dnsmessage.RCode
	A     []string
	AAAA  []string
	TTL   uint32
}

// Upstream is a fake DNS server on 127.0.0.1, UDP and TCP on one port.
type Upstream struct {
	Name    string
	Addr    string
	Records map[string]Answer // lower-case FQDN with trailing dot
	Default *Answer           // used when no record matches; nil means NXDOMAIN
	Queries atomic.Int64
}

func StartUpstream(t *testing.T, name string, records map[string]Answer, def *Answer) *Upstream {
	t.Helper()
	u := &Upstream{Name: name, Records: records, Default: def}
	for {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := pc.LocalAddr().(*net.UDPAddr).Port
		ln, err := net.Listen("tcp4", pc.LocalAddr().String())
		if err != nil {
			pc.Close()
			continue
		}
		u.Addr = pc.LocalAddr().String()
		_ = port
		t.Cleanup(func() { pc.Close(); ln.Close() })
		go u.serveUDP(pc)
		go u.serveTCP(ln)
		return u
	}
}

func (u *Upstream) serveUDP(pc net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if resp := u.handle(buf[:n]); resp != nil {
			_, _ = pc.WriteTo(resp, addr)
		}
	}
}

func (u *Upstream) serveTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			for {
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				msg := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, msg); err != nil {
					return
				}
				resp := u.handle(msg)
				if resp == nil {
					return
				}
				out := binary.BigEndian.AppendUint16(nil, uint16(len(resp)))
				if _, err := c.Write(append(out, resp...)); err != nil {
					return
				}
			}
		}()
	}
}

func soa(zone string) dnsmessage.Resource {
	n := dnsmessage.MustNewName(zone)
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: n, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 30},
		Body: &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns." + zone), MBox: dnsmessage.MustNewName("hostmaster." + zone),
			Serial: 1, Refresh: 60, Retry: 60, Expire: 600, MinTTL: 30},
	}
}

func (u *Upstream) handle(raw []byte) []byte {
	var q dnsmessage.Message
	if err := q.Unpack(raw); err != nil || len(q.Questions) != 1 {
		return nil
	}
	u.Queries.Add(1)
	qq := q.Questions[0]
	name := strings.ToLower(qq.Name.String())
	ans, ok := u.Records[name]
	if !ok {
		if u.Default != nil {
			ans = *u.Default
		} else {
			ans = Answer{RCode: dnsmessage.RCodeNameError}
		}
	}
	resp := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true, RecursionDesired: q.RecursionDesired, RCode: ans.RCode},
		Questions: q.Questions,
	}
	ttl := ans.TTL
	if ttl == 0 {
		ttl = 60
	}
	hdr := dnsmessage.ResourceHeader{Name: qq.Name, Class: dnsmessage.ClassINET, TTL: ttl}
	if ans.RCode == dnsmessage.RCodeSuccess {
		switch qq.Type {
		case dnsmessage.TypeA:
			for _, a := range ans.A {
				h := hdr
				h.Type = dnsmessage.TypeA
				resp.Answers = append(resp.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: netip.MustParseAddr(a).As4()}})
			}
		case dnsmessage.TypeAAAA:
			for _, a := range ans.AAAA {
				h := hdr
				h.Type = dnsmessage.TypeAAAA
				resp.Answers = append(resp.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr(a).As16()}})
			}
		}
	}
	if len(resp.Answers) == 0 && (ans.RCode == dnsmessage.RCodeSuccess || ans.RCode == dnsmessage.RCodeNameError) {
		zone := name
		if i := strings.Index(name, "."); i >= 0 && i+1 < len(name) {
			zone = name[i+1:]
		}
		resp.Authorities = []dnsmessage.Resource{soa(zone)}
	}
	b, err := resp.Pack()
	if err != nil {
		return nil
	}
	return b
}
