package e2e

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/tsnet"
)

// StartClient joins a tsnet node to the offline tailnet.
func StartClient(t *testing.T, tn *Tailnet, host string, tags ...string) *tsnet.Server {
	t.Helper()
	s := &tsnet.Server{
		Dir:           t.TempDir(),
		Hostname:      host,
		ControlURL:    tn.URL,
		AuthKey:       "tskey-auth-e2e-" + host,
		Ephemeral:     true,
		AdvertiseTags: tags,
		Logf:          func(string, ...any) {},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := s.Up(ctx); err != nil {
		t.Fatalf("client %s: %v", host, err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

func HostDialer() Dialer {
	var d net.Dialer
	return d.DialContext
}

var qid atomic.Uint32

// Result is a parsed DNS reply.
type Result struct {
	RCode   dnsmessage.RCode
	A       []string
	AAAA    []string
	TTLs    []uint32
	HasSOA  bool
	Latency time.Duration
	Err     error
}

func (r Result) String() string {
	if r.Err != nil {
		return "error: " + r.Err.Error()
	}
	var parts []string
	parts = append(parts, rcodeName(r.RCode))
	if len(r.A) > 0 {
		parts = append(parts, "A="+strings.Join(r.A, ","))
	}
	if len(r.AAAA) > 0 {
		parts = append(parts, "AAAA="+strings.Join(r.AAAA, ","))
	}
	if r.RCode == dnsmessage.RCodeSuccess && len(r.A)+len(r.AAAA) == 0 {
		parts = append(parts, "no answers")
	}
	if r.HasSOA {
		parts = append(parts, "SOA")
	}
	return strings.Join(parts, " ")
}

func rcodeName(r dnsmessage.RCode) string {
	switch r {
	case dnsmessage.RCodeSuccess:
		return "NOERROR"
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	}
	return r.String()
}

// Query sends one DNS question over network ("udp" or "tcp") to addr.
func Query(dial Dialer, network, addr, name string, qtype dnsmessage.Type, timeout time.Duration) Result {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	c, err := dial(ctx, network, addr)
	if err != nil {
		return Result{Err: err}
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	res, err := exchange(c, network == "tcp", name, qtype)
	res.Latency = time.Since(start)
	res.Err = err
	return res
}

func exchange(c net.Conn, tcp bool, name string, qtype dnsmessage.Type) (Result, error) {
	id := uint16(qid.Add(1))
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: qtype, Class: dnsmessage.ClassINET}},
	}
	b, err := q.Pack()
	if err != nil {
		return Result{}, err
	}
	if tcp {
		b = append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
	}
	if _, err := c.Write(b); err != nil {
		return Result{}, err
	}
	var resp []byte
	if tcp {
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return Result{}, err
		}
		resp = make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(c, resp); err != nil {
			return Result{}, err
		}
	} else {
		buf := make([]byte, 65535)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return Result{}, err
			}
			if n >= 2 && binary.BigEndian.Uint16(buf) == id {
				resp = buf[:n]
				break
			}
		}
	}
	var m dnsmessage.Message
	if err := m.Unpack(resp); err != nil {
		return Result{}, err
	}
	r := Result{RCode: m.RCode}
	for _, a := range m.Answers {
		r.TTLs = append(r.TTLs, a.Header.TTL)
		switch body := a.Body.(type) {
		case *dnsmessage.AResource:
			r.A = append(r.A, net.IP(body.A[:]).String())
		case *dnsmessage.AAAAResource:
			r.AAAA = append(r.AAAA, net.IP(body.AAAA[:]).String())
		}
	}
	for _, a := range m.Authorities {
		if a.Header.Type == dnsmessage.TypeSOA {
			r.HasSOA = true
		}
	}
	sort.Strings(r.A)
	sort.Strings(r.AAAA)
	return r, nil
}

// Percentiles returns p50 and p99 of ds.
func Percentiles(ds []time.Duration) (p50, p99 time.Duration) {
	if len(ds) == 0 {
		return 0, 0
	}
	s := append([]time.Duration(nil), ds...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	idx := func(p float64) int {
		i := int(p*float64(len(s))+0.5) - 1
		if i < 0 {
			i = 0
		}
		if i >= len(s) {
			i = len(s) - 1
		}
		return i
	}
	return s[idx(0.50)], s[idx(0.99)]
}

// HTTPGet fetches url with the given client and headers and returns the
// status code and up to 64 KiB of body.
func HTTPGet(c *http.Client, url string, hdr map[string]string) (int, string) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return 0, err.Error()
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.Do(req.WithContext(ctx))
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, string(b)
}

func fmtDur(d time.Duration) string {
	return fmt.Sprintf("%.2fms", float64(d.Microseconds())/1000)
}
