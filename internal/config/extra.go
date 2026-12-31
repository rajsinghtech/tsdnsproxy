package config

import (
	"flag"
	"fmt"
	"strings"
)

// Values of -peerapi-acl.
const (
	PeerAPIACLOff     = "off"
	PeerAPIACLLog     = "log"
	PeerAPIACLEnforce = "enforce"
)

func registerExtraFlags(fs *flag.FlagSet, cfg *Config, getenv func(string) string, env *envParser) {
	fs.StringVar(&cfg.PeerAPIACL, "peerapi-acl", envOr(getenv, "TSDNSPROXY_PEERAPI_ACL", PeerAPIACLLog), "check that a PeerAPI caller may reach port 53 on this node: off, log, or enforce")
	fs.BoolVar(&cfg.LastGoodPerRule, "last-good-per-rule", env.bool("last-good-per-rule", "TSDNSPROXY_LAST_GOOD_PER_RULE"), "after a bad grant update, keep only the last good version of each rule that failed")
	fs.BoolVar(&cfg.RefuseDefaultUpstream, "refuse-default-upstream", env.bool("refuse-default-upstream", "TSDNSPROXY_REFUSE_DEFAULT_UPSTREAM"), "with -unmatched=refuse, never send a matched rule to the default upstreams")
	fs.StringVar(&cfg.UnknownEnv, "unknown-env", envOr(getenv, "TSDNSPROXY_UNKNOWN_ENV", UnknownEnvWarn), "unknown TSDNSPROXY_ environment variables: warn or reject")
}

func init() {
	for _, name := range []string{"peerapi-acl", "unknown-env", "refuse-default-upstream", "last-good-per-rule"} {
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
	return nil
}
