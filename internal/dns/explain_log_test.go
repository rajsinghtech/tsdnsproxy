package dns

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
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

func queryLine(t *testing.T, logQueries bool, level slog.Level) (map[string]any, ui.Query, string) {
	t.Helper()
	addr := serveFakeUpstream(t, [4]byte{10, 1, 2, 3}, false)
	server := forwardServer(t, addr)
	var buf bytes.Buffer
	server.Logger = slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: level}))
	server.LogQueries = logQueries
	got := make(chan ui.Query, 1)
	server.OnQuery = func(q ui.Query) { got <- q }
	askUDP(t, server, "app.example.internal.", dnsmessage.TypeA)
	var q ui.Query
	select {
	case q = <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("no query record")
	}
	if buf.Len() == 0 {
		return nil, q, addr
	}
	var line map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &line); err != nil {
		t.Fatalf("%v: %s", err, buf.String())
	}
	return line, q, addr
}

func TestLogQueriesExplainsEachAnswer(t *testing.T) {
	line, q, upstream := queryLine(t, true, slog.LevelInfo)
	if line == nil {
		t.Fatal("no log line with -log-queries")
	}
	want := map[string]string{
		"level":    "INFO",
		"msg":      "query",
		"name":     "app.example.internal.",
		"rcode":    "NOERROR",
		"origin":   "rules",
		"zone":     "example.internal",
		"source":   "rules",
		"action":   "forward",
		"cache":    "off",
		"upstream": upstream,
		"remote":   "192.0.2.10:5353",
	}
	for k, v := range want {
		if line[k] != v {
			t.Errorf("%s = %v, want %s (line %v)", k, line[k], v, line)
		}
	}
	if q.Upstream != upstream || q.Action != "forward" {
		t.Fatalf("query record upstream %q", q.Upstream)
	}
}

func TestQueryLineStaysDebugWithoutFlag(t *testing.T) {
	line, _, _ := queryLine(t, false, slog.LevelInfo)
	if line != nil {
		t.Fatalf("info logger got a query line without -log-queries: %v", line)
	}
	line, _, upstream := queryLine(t, false, slog.LevelDebug)
	if line == nil || line["level"] != "DEBUG" || line["upstream"] != upstream || line["action"] != "forward" {
		t.Fatalf("debug line %v", line)
	}
}

func TestExplainReportsIdentityRewriteAndCache(t *testing.T) {
	server := &Server{
		LocalClient: &mockLocalClient{whoisFunc: func(context.Context, string) (*apitype.WhoIsResponse, error) {
			return &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "laptop.example.ts.net.", Tags: []string{"tag:homelab"}},
				UserProfile: &tailcfg.UserProfile{LoginName: "alice@example.com"},
				CapMap: tailcfg.PeerCapMap{
					grants.DefaultCapName: {tailcfg.RawMessage(`{"example.internal":{"dns":["10.0.0.53:53"],"rewrite":"svc.example.com"}}`)},
				},
			}, nil
		}},
		WhoisCache:  cache.NewWhoisCache(time.Minute),
		GrantCache:  cache.NewGrantCache(time.Minute),
		GrantParser: grants.NewParser(),
		BackendMgr: &mockBackendManager{backend: &mockBackend{queryFunc: func(_ context.Context, q []byte) ([]byte, error) {
			return packedA(idFromQuery(q), "app.svc.example.com.", 300, [4]byte{10, 1, 2, 3}), nil
		}}},
		Logf: t.Logf,
	}
	server.answers = newAnswerCache(16, 0, time.Hour, nil)
	t.Cleanup(func() {
		server.WhoisCache.Close()
		server.GrantCache.Close()
	})
	req := ui.LookupRequest{Name: "app.example.internal", Type: "A", Peer: "100.64.0.2"}
	got, err := server.Explain(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Node != "laptop.example.ts.net" || got.User != "alice@example.com" || len(got.Tags) != 1 || got.Tags[0] != "tag:homelab" {
		t.Fatalf("identity %+v", got)
	}
	if got.Origin != "grant" || got.Action != "rewrite" || got.RewriteTo != "app.svc.example.com" || got.Cache != "miss" || got.Forwarded {
		t.Fatalf("explain %+v", got)
	}
	cfgs, err := server.getGrantsForSource(context.Background(), "100.64.0.2:53")
	if err != nil {
		t.Fatal(err)
	}
	q := qmsg(9, "app.example.internal.")
	if _, _, err := server.resolveCached(context.Background(), q, cfgs, parsePeerIP("100.64.0.2")); err != nil {
		t.Fatal(err)
	}
	before := server.answers.stats()
	got, err = server.Explain(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Cache != "hit" {
		t.Fatalf("cache %q", got.Cache)
	}
	if after := server.answers.stats(); after != before {
		t.Fatalf("dry run changed cache stats %+v -> %+v", before, after)
	}
}

func TestExplainForwardNamesUpstream(t *testing.T) {
	addr := serveFakeUpstream(t, [4]byte{10, 1, 2, 3}, false)
	server := forwardServer(t, addr)
	got, err := server.Explain(context.Background(), ui.LookupRequest{
		Name: "app.example.internal", Type: "A", Peer: "192.0.2.10", Forward: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Forwarded || len(got.Upstreams) != 1 || got.Upstreams[0] != addr || got.Origin != "rules" || got.Cache != "off" {
		t.Fatalf("%+v", got)
	}
	if !strings.Contains(strings.Join(got.Answers, ","), "10.1.2.3") {
		t.Fatalf("answers %v", got.Answers)
	}
}

func idFromQuery(q []byte) uint16 {
	if len(q) < 2 {
		return 0
	}
	return uint16(q[0])<<8 | uint16(q[1])
}
