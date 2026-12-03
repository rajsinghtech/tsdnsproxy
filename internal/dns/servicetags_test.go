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
	for _, tc := range []struct {
		name    string
		listen  string
		status  *ipnstate.Status
		wantErr string
	}{
		{"no service", "tailscale", statusWithTags(), ""},
		{"tagged node", "tailscale,svc:dns", statusWithTags("tag:dns"), ""},
		{"untagged node", "tailscale,svc:dns", statusWithTags(), "hosting svc:dns needs a tagged node"},
		{"empty tag list", "svc:dns", statusWithTags([]string{}...), "svc:dns"},
		{"service prefix and port, untagged", "tailscale,service:resolver@5353", statusWithTags(), "hosting svc:resolver needs"},
		{"no status", "svc:dns", nil, "no ACL tags"},
	} {
		err := RequireServiceTags(tc.listen, tc.status)
		switch {
		case tc.wantErr == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Errorf("%s: err %v, want %q", tc.name, err, tc.wantErr)
		}
	}
}
