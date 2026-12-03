package dns

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/backend"
	"github.com/rajsinghtech/tsdnsproxy/internal/cache"
	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"github.com/rajsinghtech/tsdnsproxy/internal/metrics"
	"github.com/rajsinghtech/tsdnsproxy/internal/ui"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/client/tailscale/apitype"
)

// countingUpstream answers every UDP query with ip and counts the queries.
func countingUpstream(t *testing.T, ip [4]byte) (string, *atomic.Int64) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var n atomic.Int64
	go func() {
		buf := make([]byte, 65535)
		for {
			m, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			n.Add(1)
			_, _ = pc.WriteTo(fakeAnswer(buf[:m], ip), addr)
		}
	}()
	return pc.LocalAddr().String(), &n
}

// refuseServer has a rules file sending example.internal to ruleUpstream,
// and defaultUpstream as the default upstream for everything else.
func refuseServer(t *testing.T, ruleUpstream, defaultUpstream string, refuse bool) *Server {
	t.Helper()
	mgr, err := backend.NewManager([]string{defaultUpstream}, backend.Dialers{
		Direct:  backend.HostDialer(),
		Tailnet: backend.HostDialer(),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)
	path := t.TempDir() + "/rules.json"
	rules := `{
		"example.internal": {"dns": ["` + ruleUpstream + `"]},
		"app.example.com": {"static": {"a": ["192.0.2.10"], "ttl": 60}}
	}`
	if err := os.WriteFile(path, []byte(rules), 0o644); err != nil {
		t.Fatal(err)
	}
	rf, err := grants.OpenRulesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		LocalClient: &mockLocalClient{whoisFunc: func(context.Context, string) (*apitype.WhoIsResponse, error) {
			return nil, fmt.Errorf("no whois")
		}},
		WhoisCache:      cache.NewWhoisCache(time.Minute),
		GrantCache:      cache.NewGrantCache(time.Minute),
		GrantParser:     grants.NewParser(),
		BackendMgr:      mgr,
		Logf:            t.Logf,
		Rules:           rf,
		RulesOnly:       true,
		RefuseUnmatched: refuse,
		MaxInflight:     8,
		QueryTimeout:    2 * time.Second,
		DNSCache:        true,
		AnswerCacheSize: 64,
	}
	t.Cleanup(func() {
		server.WhoisCache.Close()
		server.GrantCache.Close()
	})
	return server
}

func TestRefuseUnmatched(t *testing.T) {
	ruleAddr, ruleHits := countingUpstream(t, [4]byte{10, 1, 2, 3})
	defAddr, defHits := countingUpstream(t, [4]byte{192, 0, 2, 99})
	server := refuseServer(t, ruleAddr, defAddr, true)
	m := metrics.New(metrics.Options{})
	server.Metrics = m

	if ip := mustA(t, askUDP(t, server, "nas.example.internal.", dnsmessage.TypeA)); ip != [4]byte{10, 1, 2, 3} {
		t.Fatalf("matched forward A = %v", ip)
	}
	if ruleHits.Load() == 0 {
		t.Fatal("matched rule did not reach its upstream")
	}
	if ip := mustA(t, askUDP(t, server, "app.example.com.", dnsmessage.TypeA)); ip != [4]byte{192, 0, 2, 10} {
		t.Fatalf("static A = %v", ip)
	}

	for _, name := range []string{"www.example.com.", "example.net.", "other.example.ts.net."} {
		for _, qtype := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeTXT} {
			raw := askUDP(t, server, name, qtype)
			var msg dnsmessage.Message
			if err := msg.Unpack(raw); err != nil {
				t.Fatal(err)
			}
			if msg.RCode != dnsmessage.RCodeRefused {
				t.Fatalf("%s %v rcode = %v, want REFUSED", name, qtype, msg.RCode)
			}
			if msg.Authoritative || len(msg.Answers) != 0 || len(msg.Authorities) != 0 {
				t.Fatalf("%s %v: aa=%v answers=%d authorities=%d", name, qtype, msg.Authoritative, len(msg.Answers), len(msg.Authorities))
			}
			if msg.ID != 7 || len(msg.Questions) != 1 || msg.Questions[0].Name.String() != name {
				t.Fatalf("%s %v: id=%d questions=%v", name, qtype, msg.ID, msg.Questions)
			}
		}
	}
	if n := defHits.Load(); n != 0 {
		t.Fatalf("default upstream got %d queries in refuse mode", n)
	}
	body := metricText(t, m)
	if want := `tsdnsproxy_rule_hits_total{kind="refuse",rule="default"} 9`; !strings.Contains(body, want) {
		t.Errorf("missing %s\n%s", want, body)
	}
	if strings.Contains(body, `kind="default"`) {
		t.Errorf("refused queries counted as default upstream answers\n%s", body)
	}
}

func TestRefuseUnmatchedOffForwards(t *testing.T) {
	ruleAddr, _ := countingUpstream(t, [4]byte{10, 1, 2, 3})
	defAddr, defHits := countingUpstream(t, [4]byte{192, 0, 2, 99})
	server := refuseServer(t, ruleAddr, defAddr, false)
	if ip := mustA(t, askUDP(t, server, "www.example.com.", dnsmessage.TypeA)); ip != [4]byte{192, 0, 2, 99} {
		t.Fatalf("A = %v", ip)
	}
	if defHits.Load() == 0 {
		t.Fatal("unmatched name did not reach the default upstream")
	}
}

func TestRefuseUnmatchedLookupAndLog(t *testing.T) {
	ruleAddr, _ := countingUpstream(t, [4]byte{10, 1, 2, 3})
	defAddr, defHits := countingUpstream(t, [4]byte{192, 0, 2, 99})
	server := refuseServer(t, ruleAddr, defAddr, true)
	var got []ui.Query
	server.OnQuery = func(q ui.Query) { got = append(got, q) }

	out, err := server.Explain(context.Background(), ui.LookupRequest{Name: "www.example.com", Type: "A", Forward: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.Matched || out.RCode != "REFUSED" || len(out.Answers) != 0 {
		t.Fatalf("lookup %+v", out)
	}
	if defHits.Load() != 0 {
		t.Fatal("lookup reached the default upstream")
	}

	file, ok := server.Rules.Current()
	if !ok {
		t.Fatal("no rules")
	}
	facts := func(name string) func() queryFacts {
		return func() queryFacts {
			f := server.describeQuery("192.0.2.10", name, []grants.GrantConfig{file})
			f.cache = "miss"
			return f
		}
	}
	server.emitQuery(time.Now(), "udp", "www.example.com.", "A", "REFUSED", "192.0.2.10", facts("www.example.com."))
	server.emitQuery(time.Now(), "udp", "nas.example.internal.", "A", "NOERROR", "192.0.2.10", facts("nas.example.internal."))
	if len(got) != 2 {
		t.Fatalf("queries = %d", len(got))
	}
	if got[0].Action != "refuse" || got[0].Backend != "" {
		t.Fatalf("unmatched log %+v", got[0])
	}
	if got[1].Action != "forward" || got[1].Zone != "example.internal" {
		t.Fatalf("matched log %+v", got[1])
	}
	if snap := server.UISnapshot(); !snap.RefuseUnmatched {
		t.Fatal("snapshot does not show refuse_unmatched")
	}
}
