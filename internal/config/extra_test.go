package config

import (
	"strings"
	"testing"
)

func TestPeerAPIACLFlag(t *testing.T) {
	cfg, err := parse(nil, nil)
	if err != nil || cfg.PeerAPIACL != PeerAPIACLLog {
		t.Fatalf("default = %q, %v", cfg.PeerAPIACL, err)
	}
	cfg, err = parse(nil, func(k string) string {
		if k == "TSDNSPROXY_PEERAPI_ACL" {
			return "Enforce"
		}
		return ""
	})
	if err != nil || cfg.PeerAPIACL != PeerAPIACLEnforce {
		t.Fatalf("env = %q, %v", cfg.PeerAPIACL, err)
	}
	if _, err := parse([]string{"-peerapi-acl=on"}, nil); err == nil || !strings.Contains(err.Error(), "peerapi-acl") {
		t.Fatalf("bad value: %v", err)
	}
}
