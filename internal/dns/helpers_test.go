package dns

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/rajsinghtech/tsdnsproxy/internal/metrics"
	"golang.org/x/net/dns/dnsmessage"
)

func wantMetrics(t *testing.T, m *metrics.Metrics, want ...string) string {
	t.Helper()
	body := metricText(t, m)
	for _, w := range want {
		if !strings.Contains(body, w) {
			t.Errorf("missing %s", w)
		}
	}
	if t.Failed() {
		t.Log(body)
		t.FailNow()
	}
	return body
}

func askFrom(t *testing.T, s *Server, ip string, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	var reply []byte
	pc := &mockPacketConn{writeToFunc: func(b []byte, _ net.Addr) (int, error) {
		reply = append([]byte(nil), b...)
		return len(b), nil
	}}
	s.handleQuery(context.Background(), pc, &net.UDPAddr{IP: net.ParseIP(ip), Port: 5353}, packQuestion(t, 7, name, qtype), "udp")
	return reply
}
