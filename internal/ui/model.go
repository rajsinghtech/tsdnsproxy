// Package ui serves a read-only status site on the tailnet.
package ui

import "time"

// Snapshot is the public configuration and runtime view.
// It never includes auth keys, state-store contents, or raw secrets.
type Snapshot struct {
	Version         string     `json:"version"`
	UptimeSec       int64      `json:"uptime_sec"`
	Started         time.Time  `json:"started"`
	CapName         string     `json:"cap_name"`
	RulesOnly       bool       `json:"rules_only"`
	RefuseUnmatched bool       `json:"refuse_unmatched"`
	RulesUpdated    time.Time  `json:"rules_updated"`
	HistoryEnabled  bool       `json:"history_enabled"`
	HistoryLimit    int        `json:"history_limit"`
	Viewer          Viewer     `json:"viewer,omitempty"`
	Listeners       []Listener `json:"listeners"`
	Service         Service    `json:"service"`
	Caches          Caches     `json:"caches"`
	Rules           []Rule     `json:"rules"`
	// ServiceVIPs are the service rules from the rules file and the
	// server's own grants, with their current answers.
	ServiceVIPs []ServiceVIP `json:"service_vips"`
}

// Listener is one bound DNS socket.
type Listener struct {
	Proto   string `json:"proto"`
	Addr    string `json:"addr"`
	Service string `json:"service,omitempty"`
	State   string `json:"state"`
}

// Service is the hosted Tailscale Service, if one is configured.
type Service struct {
	Name  string `json:"name"`
	Port  int    `json:"port"`
	State string `json:"state"`
}

// Caches reports the answer, whois, and grant caches.
type Caches struct {
	Answer CacheStat `json:"answer"`
	Whois  CacheStat `json:"whois"`
	Grants CacheStat `json:"grants"`
}

// CacheStat is one cache.
type CacheStat struct {
	Enabled   bool   `json:"enabled"`
	Entries   int    `json:"entries"`
	Limit     int    `json:"limit,omitempty"`
	Hits      uint64 `json:"hits,omitempty"`
	Misses    uint64 `json:"misses,omitempty"`
	Evictions uint64 `json:"evictions,omitempty"`
	Stale     uint64 `json:"stale,omitempty"`
	TTLSec    int64  `json:"ttl_sec,omitempty"`
}

// Rule is one domain or zone and the policy that applies to it.
type Rule struct {
	Domain string `json:"domain"`
	Source string `json:"source"`
	Kind   string `json:"kind"`
	// From is the rules file path, or the grant value and who it was
	// granted to, such as "grant 1 to alice.example.ts.net".
	From        string      `json:"from,omitempty"`
	Rewrite     string      `json:"rewrite,omitempty"`
	Backends    []string    `json:"backends,omitempty"`
	TranslateID *int        `json:"translate_id,omitempty"`
	SitePrefix  string      `json:"site_prefix,omitempty"`
	AllowIPs    []string    `json:"allow_ips,omitempty"`
	DenyIPs     []string    `json:"deny_ips,omitempty"`
	AllowSrc    []string    `json:"allow_src,omitempty"`
	IPNames     *IPNames    `json:"ipnames,omitempty"`
	Static      *Static     `json:"static,omitempty"`
	Zone        *Zone       `json:"zone,omitempty"`
	NXDomain    bool        `json:"nxdomain,omitempty"`
	Reason      string      `json:"reason,omitempty"`
	Priority    int         `json:"priority,omitempty"`
	Timeout     string      `json:"timeout,omitempty"`
	Retries     *int        `json:"retries,omitempty"`
	ServiceVIP  *ServiceVIP `json:"service,omitempty"`
}

// ServiceVIP is a service rule and the answer it gives now.
// From is "netmap", "addrs", or "upstream". Resolved lists the addresses
// served, and is empty when the query is forwarded upstream.
type ServiceVIP struct {
	Domain   string   `json:"domain,omitempty"`
	Source   string   `json:"source,omitempty"`
	Name     string   `json:"name"`
	Addrs    []string `json:"addrs,omitempty"`
	TTL      int      `json:"ttl"`
	From     string   `json:"from,omitempty"`
	Resolved []string `json:"resolved,omitempty"`
}

// Zone is zone forwarding on a rule. An empty Fallback uses the default upstreams.
type Zone struct {
	Fallback []string `json:"fallback,omitempty"`
	Timeout  string   `json:"timeout,omitempty"`
}

// Static is a configured address answer for one name or single-label wildcard.
type Static struct {
	A    []string `json:"a,omitempty"`
	AAAA []string `json:"aaaa,omitempty"`
	TTL  int      `json:"ttl,omitempty"`
	Apex bool     `json:"apex,omitempty"`
}

// IPNames is the encoded-name zone on a rule.
type IPNames struct {
	SiteID     int      `json:"site_id"`
	A          string   `json:"a,omitempty"`
	AllowSrc   []string `json:"allow_src,omitempty"`
	AllowIPs   []string `json:"allow_ips,omitempty"`
	DirectSrc  []string `json:"direct_src,omitempty"`
	SitePrefix string   `json:"site_prefix,omitempty"`
}

// Peer is a recently seen caller, the rules it gets, and the raw
// capability values under the grant capability. Caps is only sent to
// auditors.
type Peer struct {
	Node   string    `json:"node"`
	User   string    `json:"user,omitempty"`
	Tags   []string  `json:"tags,omitempty"`
	IPs    []string  `json:"ips"`
	Seen   time.Time `json:"seen"`
	Origin string    `json:"origin"`
	Rules  []Rule    `json:"rules"`
	Caps   []string  `json:"caps,omitempty"`
	// Summary counts Rules by source, as "2 rules: 1 from grant, 1 from rules file".
	Summary string `json:"summary"`
}

// Query is one recent DNS question.
type Query struct {
	Time        time.Time `json:"time"`
	PeerIP      string    `json:"peer_ip"`
	Node        string    `json:"node"`
	User        string    `json:"user"`
	Tags        []string  `json:"tags"`
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	Zone        string    `json:"zone"`
	Source      string    `json:"source"`
	Rewrite     string    `json:"rewrite,omitempty"`
	TranslateID *int      `json:"translate_id,omitempty"`
	Action      string    `json:"action"`
	Backend     string    `json:"backend"`
	Upstream    string    `json:"upstream,omitempty"`
	RCode       string    `json:"rcode"`
	LatencyMS   int64     `json:"latency_ms"`
	Cache       string    `json:"cache"`
	Path        string    `json:"path"`
}

// Viewer is the person looking at the status site.
// ViaProxy is set when the TCP peer is a trusted proxy and the identity
// came from forwarded headers.
type Viewer struct {
	Login    string   `json:"login,omitempty"`
	Name     string   `json:"name,omitempty"`
	Node     string   `json:"node,omitempty"`
	Groups   []string `json:"groups,omitempty"`
	ViaProxy bool     `json:"via_proxy"`
	// GrantedCap is the capability that granted this viewer access.
	// It is empty for a trusted-proxy viewer and when no capability matched.
	GrantedCap string `json:"granted_cap,omitempty"`
}

// Lookup is the dry-run result for one name, type, and peer.
//
// Scope is "self" when the viewer may only ask about its own address and
// "any" when it may name another peer.
// Origin is where the peer's rules came from: grant, rules, or default.
// Action is forward, rewrite, 4via6, authoritative, static, ipnames, zone,
// or default.
// Cache is hit, miss, or off for the answer cache entry this peer would use.
// Upstreams lists the servers that answered when Forwarded is true.
type Lookup struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Peer      string   `json:"peer"`
	Scope     string   `json:"scope"`
	Identity  string   `json:"identity"`
	Node      string   `json:"node,omitempty"`
	User      string   `json:"user,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	Origin    string   `json:"origin,omitempty"`
	Matched   bool     `json:"matched"`
	Rule      *Rule    `json:"rule,omitempty"`
	Action    string   `json:"action,omitempty"`
	RewriteTo string   `json:"rewrite_to,omitempty"`
	Cache     string   `json:"cache,omitempty"`
	Forwarded bool     `json:"forwarded"`
	Upstreams []string `json:"upstreams,omitempty"`
	RCode     string   `json:"rcode,omitempty"`
	Answers   []string `json:"answers,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// LookupRequest is a dry run. Forward asks the proxy to resolve upstream.
type LookupRequest struct {
	Name    string
	Type    string
	Peer    string
	Forward bool
}
