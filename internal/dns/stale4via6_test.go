package dns

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

// grantedServer is zoneTestServer whose callers hold grant.
func grantedServer(t *testing.T, grant string) *Server {
	t.Helper()
	s := zoneTestServer(t, nil)
	s.Logf = func(string, ...any) {}
	s.RefuseUnmatched = true
	s.LocalClient = &mockLocalClient{whoisFunc: func(context.Context, string) (*apitype.WhoIsResponse, error) {
		return &apitype.WhoIsResponse{Node: &tailcfg.Node{Name: "client.example.ts.net."},
			CapMap: tailcfg.PeerCapMap{grants.DefaultCapName: {tailcfg.RawMessage(grant)}}}, nil
	}}
	return s
}

func TestServeStale4via6EndToEnd(t *testing.T) {
	for _, mode := range []string{"timeout", "servfail"} {
		t.Run(mode, func(t *testing.T) {
			var down atomic.Bool
			up := serveZoneDNS(t, func(q dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource, bool) {
				if down.Load() {
					return dnsmessage.RCodeServerFailure, nil, mode == "timeout"
				}
				return dnsmessage.RCodeSuccess, []dnsmessage.Resource{zoneA(q, "198.51.100.19")}, false
			})
			s := grantedServer(t, `{"example.com": {"dns": ["direct://`+up.addr+`"], "translateid": 1, "allowips": ["198.51.100.0/24"], "timeout": "100ms", "retries": 0}}`)
			clk := newTestClock(time.Unix(1_700_000_000, 0))
			s.answers = staleCache(clk)
			client := net.IPv4(100, 64, 0, 2)
			want := netip.MustParseAddr(mustVia6(t, 1, "198.51.100.19"))

			if got := mustAAAA(t, askServer(t, s, client, 1, "app.example.com.", dnsmessage.TypeAAAA)); got != want {
				t.Fatalf("got %v", got)
			}
			down.Store(true)
			clk.add(2 * time.Minute)
			stale := askServer(t, s, client, 2, "app.example.com.", dnsmessage.TypeAAAA)
			if got := mustAAAA(t, stale); got != want || stale.Answers[0].Header.TTL != staleAnswerTTL {
				t.Fatalf("stale %v ttl %d", got, stale.Answers[0].Header.TTL)
			}
			waitIdle(t, s.answers)
			if cold := askServer(t, s, client, 3, "cold.example.com.", dnsmessage.TypeAAAA); cold.RCode != dnsmessage.RCodeServerFailure {
				t.Fatalf("uncached name rcode %v", cold.RCode)
			}
			down.Store(false)
			clk.add(10 * time.Minute)
			if got := askServer(t, s, client, 4, "app.example.com.", dnsmessage.TypeAAAA); mustAAAA(t, got) != want || got.Answers[0].Header.TTL != 60 {
				t.Fatalf("after recovery: %v", got.Answers)
			}
			waitIdle(t, s.answers)
		})
	}
}

func TestGranted4via6FailsOverOnTimeout(t *testing.T) {
	dead := serveBlackhole(t)
	live := serveZoneDNS(t, answerFor("198.51.100.19", ""))
	s := grantedServer(t, `{"example.com": {"dns": ["direct://`+dead+`", "direct://`+live.addr+`"], "translateid": 1, "timeout": "100ms", "retries": 0}}`)
	wantAddrs(t, askFrom(t, s, "100.64.0.2", "app.example.com.", dnsmessage.TypeAAAA), mustVia6(t, 1, "198.51.100.19"))
	if got := rcodeOf(askFrom(t, s, "100.64.0.2", "app.example.net.", dnsmessage.TypeA)); got != "REFUSED" {
		t.Fatalf("unmatched rcode %s", got)
	}
}
