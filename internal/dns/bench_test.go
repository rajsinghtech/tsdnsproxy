package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/cache"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"github.com/rajsinghtech/tsdnsproxy/internal/ui"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

// BenchmarkCachedQuery measures a cached 4via6 answer for a caller holding
// 70 rules, with 512 known peers.
func BenchmarkCachedQuery(b *testing.B) {
	var rules []string
	for i := range 70 {
		rules = append(rules, fmt.Sprintf(`"site%d.example.com":{"dns":["192.0.2.53","192.0.2.54"],"translateid":1,"allowips":["198.51.100.0/24"]}`, i))
	}
	grant := tailcfg.RawMessage("{" + strings.Join(rules, ",") + "}")
	for _, history := range []bool{false, true} {
		b.Run(fmt.Sprintf("history=%v", history), func(b *testing.B) {
			s := &Server{
				LocalClient: &mockLocalClient{whoisFunc: func(_ context.Context, addr string) (*apitype.WhoIsResponse, error) {
					return &apitype.WhoIsResponse{Node: &tailcfg.Node{Name: addr + ".example.ts.net."},
						CapMap: tailcfg.PeerCapMap{grants.DefaultCapName: {grant}}}, nil
				}},
				WhoisCache:      cache.NewWhoisCache(time.Hour),
				GrantCache:      cache.NewGrantCache(time.Hour),
				GrantParser:     grants.NewParser(),
				BackendMgr:      &mockBackendManager{backend: ipv4Backend([4]byte{198, 51, 100, 1})},
				Logf:            func(string, ...any) {},
				AnswerCacheSize: 1024,
				AnswerMinTTL:    time.Minute,
				AnswerMaxTTL:    time.Hour,
			}
			defer s.WhoisCache.Close()
			defer s.GrantCache.Close()
			if history {
				s.OnQuery = ui.NewRing(1000).Add
			}
			s.ensureRuntime()
			query := packQuestion(b, 1, "host.site35.example.com.", dnsmessage.TypeAAAA)
			pc := &replyConn{}
			ctx := context.Background()
			for i := range learnedPeerLimit {
				s.handleQuery(ctx, pc, &net.UDPAddr{IP: net.IPv4(100, 64, byte(i/256), byte(i%256)), Port: 5353}, query, "udp")
			}
			addr := &net.UDPAddr{IP: net.IPv4(100, 64, 0, 0), Port: 5353}
			b.ReportAllocs()
			for b.Loop() {
				s.handleQuery(ctx, pc, addr, query, "udp")
			}
		})
	}
}
