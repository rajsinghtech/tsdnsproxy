package dns

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/rajsinghtech/tsdnsproxy/internal/backend"
	"golang.org/x/net/dns/dnsmessage"
)

func logLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	buf.Reset()
	return out
}

func TestRefusalLogsAreSampled(t *testing.T) {
	var buf bytes.Buffer
	s := zoneTestServer(t, nil)
	s.RefuseUnmatched = true
	s.RefusalLogInterval = time.Hour
	s.Logger = slog.New(slog.NewJSONHandler(&buf, nil))
	for range 3 {
		askFrom(t, s, "100.64.0.2", "a.example.com.", dnsmessage.TypeA)
	}
	askFrom(t, s, "100.64.0.2", "b.example.com.", dnsmessage.TypeA)
	lines := logLines(t, &buf)
	if len(lines) != 2 || lines[0]["level"] != "INFO" || lines[0]["suppressed"] != 0.0 {
		t.Fatalf("lines = %v", lines)
	}
	s.refusalLog.keys["a.example.com."].last = time.Now().Add(-2 * time.Hour)
	askFrom(t, s, "100.64.0.2", "a.example.com.", dnsmessage.TypeA)
	if lines = logLines(t, &buf); len(lines) != 1 || lines[0]["suppressed"] != 2.0 {
		t.Fatalf("lines = %v", lines)
	}
	s.RefusalLogInterval = 0
	for range 2 {
		askFrom(t, s, "100.64.0.2", "a.example.com.", dnsmessage.TypeA)
	}
	if lines = logLines(t, &buf); len(lines) != 2 || lines[0]["level"] != "WARN" {
		t.Fatalf("unsampled lines = %v", lines)
	}
}

func TestServfailLogNamesRuleAndUpstream(t *testing.T) {
	dead := serveZoneDNS(t, func(dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource, bool) { return 0, nil, true })
	failing := serveZoneDNS(t, func(dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource, bool) {
		return dnsmessage.RCodeServerFailure, nil, false
	})
	var buf bytes.Buffer
	s := zoneTestServer(t, nil)
	s.BackendMgr.(*backend.Manager).SetPolicy(backend.Policy{Timeout: backend.MinTimeout, Retries: 0})
	s.Logger = slog.New(slog.NewJSONHandler(&buf, nil))
	withRules(t, s, `{"example.com": {"dns": ["direct://`+dead.addr+`"], "translateid": 1}, "example.net": {"dns": ["direct://`+failing.addr+`"], "translateid": 1}}`)

	askFrom(t, s, "100.64.0.2", "a.example.com.", dnsmessage.TypeA)
	lines := logLines(t, &buf)
	if len(lines) != 1 {
		t.Fatalf("lines = %v", lines)
	}
	l := lines[0]
	if l["level"] != "WARN" || l["zone"] != "example.com" || l["action"] != "4via6" || l["failed_upstreams"] != "direct://"+dead.addr || l["err"] == nil {
		t.Fatalf("line = %v", l)
	}
	if _, ok := l["user"]; ok {
		t.Fatal("identity logged without -log-queries")
	}
	askFrom(t, s, "100.64.0.2", "a.example.net.", dnsmessage.TypeA)
	if l = logLines(t, &buf)[0]; l["upstream"] != "direct://"+failing.addr || l["err"] != "upstream answered ServerFailure" {
		t.Fatalf("line = %v", l)
	}
}
