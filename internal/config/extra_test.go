package config

import (
	"strings"
	"testing"
)

func TestPeerAPIACLFlag(t *testing.T) {
	cfg, err := parse(nil, nil)
	if err != nil || cfg.PeerAPIACL != PeerAPIACLEnforce {
		t.Fatalf("default = %q, %v", cfg.PeerAPIACL, err)
	}
	if cfg.UnknownEnv != UnknownEnvReject || !cfg.LastGoodPerRule || cfg.RefuseDefaultUpstream {
		t.Fatalf("defaults = %q %v %v", cfg.UnknownEnv, cfg.LastGoodPerRule, cfg.RefuseDefaultUpstream)
	}
	cfg, err = parse(nil, func(k string) string {
		if k == "TSDNSPROXY_PEERAPI_ACL" {
			return "Log"
		}
		return ""
	})
	if err != nil || cfg.PeerAPIACL != PeerAPIACLLog {
		t.Fatalf("env = %q, %v", cfg.PeerAPIACL, err)
	}
	if _, err := parse([]string{"-peerapi-acl=on"}, nil); err == nil || !strings.Contains(err.Error(), "peerapi-acl") {
		t.Fatalf("bad value: %v", err)
	}
}

func TestDefaultBurstFollowsRate(t *testing.T) {
	for args, want := range map[string]int{"-rate-limit=500": 1000, "-rate-limit=10": 50, "-rate-limit=100": 200, "-rate-burst=7": 7} {
		cfg, err := parse([]string{args}, nil)
		if err != nil || cfg.RateBurst != want {
			t.Errorf("%s: burst %d, %v; want %d", args, cfg.RateBurst, err, want)
		}
	}
}
