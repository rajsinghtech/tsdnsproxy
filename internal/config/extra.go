package config

import (
	"flag"
	"fmt"
	"strings"
	"time"
)

// Values of -peerapi-acl.
const (
	PeerAPIACLOff     = "off"
	PeerAPIACLLog     = "log"
	PeerAPIACLEnforce = "enforce"
)

func registerExtraFlags(fs *flag.FlagSet, cfg *Config, getenv func(string) string, env *envParser) {
	fs.StringVar(&cfg.PeerAPIACL, "peerapi-acl", envOr(getenv, "TSDNSPROXY_PEERAPI_ACL", PeerAPIACLEnforce), "check that a PeerAPI caller may reach port 53 on this node: off, log, or enforce")
	fs.BoolVar(&cfg.LastGoodPerRule, "last-good-per-rule", env.boolDefault("last-good-per-rule", "TSDNSPROXY_LAST_GOOD_PER_RULE", true), "after a bad grant update, keep only the last good version of each rule that failed")
	fs.BoolVar(&cfg.RefuseDefaultUpstream, "refuse-default-upstream", env.bool("refuse-default-upstream", "TSDNSPROXY_REFUSE_DEFAULT_UPSTREAM"), "with -unmatched=refuse, never send a matched rule to the default upstreams")
	fs.StringVar(&cfg.UnknownEnv, "unknown-env", envOr(getenv, "TSDNSPROXY_UNKNOWN_ENV", UnknownEnvReject), "unknown TSDNSPROXY_ environment variables: warn or reject")
	fs.DurationVar(&cfg.LogUnmatched, "log-unmatched", env.duration("log-unmatched", "TSDNSPROXY_LOG_UNMATCHED", 0), "how often to log the top unmatched names without callers, 0 disables")
	fs.DurationVar(&cfg.RefusalLogInterval, "refusal-log-interval", env.duration("refusal-log-interval", "TSDNSPROXY_REFUSAL_LOG_INTERVAL", time.Minute), "log one REFUSED query per name in this interval; 0 logs every one at warn")
}

func init() {
	for _, name := range []string{"peerapi-acl", "refusal-log-interval", "log-unmatched", "unknown-env", "refuse-default-upstream", "last-good-per-rule"} {
		advancedFlags[name] = true
	}
}

func (c *Config) normalizeExtra() {
	c.UnknownEnv = strings.ToLower(strings.TrimSpace(c.UnknownEnv))
	c.PeerAPIACL = strings.ToLower(strings.TrimSpace(c.PeerAPIACL))
}

func (c Config) validateExtra() error {
	switch c.PeerAPIACL {
	case "", PeerAPIACLOff, PeerAPIACLLog, PeerAPIACLEnforce:
	default:
		return fmt.Errorf("peerapi-acl %q is not off, log, or enforce", c.PeerAPIACL)
	}
	switch c.UnknownEnv {
	case "", UnknownEnvWarn, UnknownEnvReject:
	default:
		return fmt.Errorf("unknown-env %q is not warn or reject", c.UnknownEnv)
	}
	if c.LogUnmatched < 0 {
		return fmt.Errorf("log-unmatched must be zero or positive")
	}
	if c.RefusalLogInterval < 0 {
		return fmt.Errorf("refusal-log-interval must be zero or positive")
	}
	return nil
}

// defaultBurst is two seconds of queries at the given rate, and at least 50.
func defaultBurst(rate float64) int {
	if rate > 1e6 {
		return 2e6
	}
	return max(50, int(2*rate))
}
