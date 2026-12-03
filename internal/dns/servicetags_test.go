package dns

import (
	"strings"
	"testing"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/views"
)

func statusWithTags(tags ...string) *ipnstate.Status {
	self := &ipnstate.PeerStatus{}
	if tags != nil {
		v := views.SliceOf(tags)
		self.Tags = &v
	}
	return &ipnstate.Status{Self: self}
}

func TestRequireServiceTags(t *testing.T) {
	svc := HostedService{Name: "svc:dns", Port: 53}
	for _, tc := range []struct {
		name    string
		listen  string
		hosted  HostedService
		status  *ipnstate.Status
		wantErr string
	}{
		{"no service", "tailscale", HostedService{}, statusWithTags(), ""},
		{"flag, tagged node", "tailscale", svc, statusWithTags("tag:dns"), ""},
		{"flag, untagged node", "tailscale", svc, statusWithTags(), "hosting svc:dns needs a tagged node"},
		{"flag, empty tag list", "tailscale", svc, statusWithTags([]string{}...), "svc:dns"},
		{"listen-addrs service, untagged", "tailscale,service:resolver@5353", HostedService{}, statusWithTags(), "hosting svc:resolver needs"},
		{"listen-addrs service, tagged", "svc:resolver", HostedService{}, statusWithTags("tag:dns"), ""},
		{"no status", "", svc, nil, "no ACL tags"},
	} {
		err := RequireServiceTags(tc.listen, tc.hosted, tc.status)
		switch {
		case tc.wantErr == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Errorf("%s: err %v, want %q", tc.name, err, tc.wantErr)
		}
	}
}
