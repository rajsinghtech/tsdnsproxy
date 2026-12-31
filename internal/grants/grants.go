package grants

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"github.com/rajsinghtech/tsdnsproxy/internal/backend"
	"github.com/rajsinghtech/tsdnsproxy/internal/cidr"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
)

// NormalizeDomain converts a domain to lowercase and removes trailing dot
func NormalizeDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(domain), ".")
}

// MaxTranslateID is the largest site id that can be encoded for translation.
const MaxTranslateID = 65535

// DNSGrant represents a DNS configuration grant.
// TranslateID is nil when the field is omitted. Nil and any negative value
// forward the query. An explicit value from 0 through MaxTranslateID is
// authoritative: 0 returns backend addresses unchanged, and a positive value
// is the site id used for translation.
type DNSGrant struct {
	DNS         []string `json:"dns,omitempty"`     // Backend DNS servers
	Rewrite     string   `json:"rewrite,omitempty"` // Domain rewrite target
	TranslateID *int     `json:"translateid,omitempty"`
	// AllowIPs, when non-empty, limits which IPv4 answers are translated.
	// DenyIPs are never translated. Both use the shared CIDR matcher.
	AllowIPs []string `json:"allowips,omitempty"`
	DenyIPs  []string `json:"denyips,omitempty"`
	// IPNames synthesizes answers for dashed IPv4 labels under this zone.
	// It cannot be combined with Rewrite or TranslateID.
	IPNames *IPNamesConfig `json:"ipnames,omitempty"`
	// Static answers the matched name from configured addresses.
	// It cannot be combined with DNS, Rewrite, TranslateID, or IPNames.
	Static *StaticConfig `json:"static,omitempty"`
	// Zone forwards every name under the key and translates private answers.
	// It requires DNS and a positive TranslateID.
	Zone *ZoneConfig `json:"zone,omitempty"`
	// NXDomain answers NXDOMAIN for the key and every name under it without
	// asking an upstream. It cannot be combined with any other field but
	// Priority.
	NXDomain bool `json:"nxdomain,omitempty"`
	// Reason says why an nxdomain rule blocks its names, such as a policy
	// summary or a help URL. It is sent to EDNS clients as the RFC 8914
	// extended error text and shown on the status page. Only nxdomain rules
	// may set it.
	Reason string `json:"reason,omitempty"`
	// Timeout bounds one attempt against one upstream for this rule.
	// Empty uses -upstream-timeout.
	Timeout string `json:"timeout,omitempty"`
	// Retries is how many more passes over the upstreams follow a pass where
	// every upstream failed. Nil uses -upstream-retries.
	Retries *int `json:"retries,omitempty"`
	// Priority decides between rules that match a name equally well, such
	// as two grants that give the same key. The higher value wins. It never
	// lets a rule beat a more specific one.
	Priority int `json:"priority,omitempty"`
	// Service answers A and AAAA for the exact key with the VIPs of this
	// Tailscale Service, for example "svc:app". Addrs are used when the
	// service is not in the netmap. TTL is the answer TTL in seconds.
	Service string   `json:"service,omitempty"`
	Addrs   []string `json:"addrs,omitempty"`
	TTL     *int     `json:"ttl,omitempty"`
	// Exact limits the rule to its own name. Subdomains fall through to a
	// less specific rule.
	Exact bool `json:"exact,omitempty"`
	// StrictFilter drops addresses that AllowIPs and DenyIPs reject.
	StrictFilter bool `json:"strictfilter,omitempty"`
	// ForwardTypes lists extra query types (SRV, TXT, MX) a translateid rule
	// asks its upstreams for.
	ForwardTypes []string `json:"forwardtypes,omitempty"`
}

// IPPolicy builds the translation filter for this grant.
// Defaults block shared and non-routable ranges unless AllowIPs covers them.
func (g DNSGrant) IPPolicy() (cidr.Policy, error) {
	allow, err := cidr.ParseList(g.AllowIPs)
	if err != nil {
		return cidr.Policy{}, err
	}
	deny, err := cidr.ParseList(g.DenyIPs)
	if err != nil {
		return cidr.Policy{}, err
	}
	return cidr.Policy{Allow: allow, Deny: deny, ApplyDefaults: true}, nil
}

// PrefixKey parses key as a CIDR rule. Domain keys return false.
func PrefixKey(key string) (netip.Prefix, bool) {
	if !strings.Contains(key, "/") {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(key)
	if err != nil {
		return netip.Prefix{}, false
	}
	return p, true
}

// ExplicitTranslateID reports whether translateid was present in the grant.
func (g DNSGrant) ExplicitTranslateID() (int, bool) {
	if g.TranslateID == nil {
		return 0, false
	}
	return *g.TranslateID, true
}

// Authoritative reports whether the grant should answer the query itself.
func (g DNSGrant) Authoritative() bool {
	id, ok := g.ExplicitTranslateID()
	return ok && id >= 0 && id <= MaxTranslateID
}

// GrantConfig maps domains to their DNS grants
type GrantConfig map[string]DNSGrant

// Parser handles parsing of grants from one peer capability.
type Parser struct {
	capName string
}

// NewParser creates a parser that reads DefaultCapName.
func NewParser() *Parser {
	return &Parser{capName: DefaultCapName}
}

// NewParserWithName returns a parser that reads name.
// Surrounding whitespace is removed before validation.
func NewParserWithName(name string) (*Parser, error) {
	name = strings.TrimSpace(name)
	if err := ValidateCapName(name); err != nil {
		return nil, err
	}
	return &Parser{capName: name}, nil
}

// CapName returns the capability this parser reads.
// A zero parser reads DefaultCapName.
func (p *Parser) CapName() string {
	if p == nil || p.capName == "" {
		return DefaultCapName
	}
	return p.capName
}

// ParseFailure is one grant value, or one rule in it, that was dropped
// because it did not parse or validate. Rule is empty when the whole value
// failed.
type ParseFailure struct {
	Index int
	Rule  string
	Err   error
}

func (f ParseFailure) String() string {
	if f.Rule == "" {
		return fmt.Sprintf("grant %d: %v", f.Index, f.Err)
	}
	return fmt.Sprintf("grant %d rule %s: %v", f.Index, f.Rule, f.Err)
}

// ParseGrants extracts DNS grants for this parser's capability from capMap.
// Entries under any other capability name are ignored.
func (p *Parser) ParseGrants(capMap tailcfg.PeerCapMap) ([]GrantConfig, error) {
	cfgs, _ := p.ParseGrantsChecked(capMap)
	return cfgs, nil
}

// ParseGrantsChecked is ParseGrants that also reports what it dropped.
func (p *Parser) ParseGrantsChecked(capMap tailcfg.PeerCapMap) ([]GrantConfig, []ParseFailure) {
	var grantConfigs []GrantConfig
	var failures []ParseFailure

	rawMessages, exists := capMap[peercap.Cap(p.CapName())]
	if !exists {
		return nil, nil
	}

	for i, raw := range rawMessages {
		slog.Debug(fmt.Sprintf("parsing grant %d, raw: %s", i, raw))
		var rules map[string]json.RawMessage
		if err := json.Unmarshal([]byte(raw), &rules); err != nil {
			slog.Warn("failed to unmarshal grant", "index", i, "err", err.Error())
			slog.Debug("raw grant", "index", i, "raw", string(raw))
			failures = append(failures, ParseFailure{Index: i, Err: err})
			continue
		}
		grant := make(GrantConfig, len(rules))
		for key, ruleRaw := range rules {
			rule, unknown, err := decodeRule(ruleRaw)
			if err == nil {
				rule, err = p.validateRule(key, rule)
			}
			if err != nil {
				slog.Warn("dropping invalid grant rule", "index", i, "rule", key, "err", err.Error())
				failures = append(failures, ParseFailure{Index: i, Rule: NormalizeDomain(key), Err: err})
				continue
			}
			if unknown != nil {
				slog.Warn("ignoring unknown field in grant rule", "index", i, "rule", key, "err", unknown.Error())
			}
			grant[key] = rule
		}
		slog.Debug(fmt.Sprintf("parsed grant %d: %d domains", i, len(grant)))
		if len(grant) > 0 {
			grantConfigs = append(grantConfigs, grant)
		}
	}

	return resolveIPNamesConflicts(grantConfigs), failures
}

// FindBestMatch finds the most specific domain match for a query.
// A static name matches only itself. A static wildcard matches one label
// under its parent, and the parent only when apex is set.
// A service rule matches only its own name.
// Other domain rules match themselves and any name under them.
// An exact static or service name beats a wildcard, a wildcard beats a zone
// of the same parent, and a longer name beats a shorter one. Between equal
// matches the higher priority wins, and the first one seen wins a full tie.
func (p *Parser) FindBestMatch(queryDomain string, grants []GrantConfig) (string, DNSGrant, bool) {
	queryDomain = NormalizeDomain(queryDomain)

	var bestMatch string
	var bestGrant DNSGrant
	var bestScore int
	var found bool

	for _, grantConfig := range grants {
		for domain, grant := range grantConfig {
			domain = NormalizeDomain(domain)
			if _, ok := PrefixKey(domain); ok {
				continue
			}
			score, ok := matchScore(queryDomain, domain, grant)
			if !ok {
				continue
			}
			if !found || score > bestScore || (score == bestScore && (grant.Priority > bestGrant.Priority ||
				(grant.Priority == bestGrant.Priority && len(domain) > len(bestMatch)))) {
				bestMatch = domain
				bestGrant = grant
				bestScore = score
				found = true
			}
		}
	}

	return bestMatch, bestGrant, found
}

// MatchPrefix returns the longest CIDR-keyed grant that covers ip.
// Between equal lengths the higher priority wins.
func (p *Parser) MatchPrefix(ip netip.Addr, grants []GrantConfig) (netip.Prefix, DNSGrant, bool) {
	var best netip.Prefix
	var bestGrant DNSGrant
	var found bool

	for _, grantConfig := range grants {
		for key, grant := range grantConfig {
			prefix, ok := PrefixKey(NormalizeDomain(key))
			if !ok || !prefix.Contains(ip) {
				continue
			}
			if !found || prefix.Bits() > best.Bits() || (prefix.Bits() == best.Bits() && grant.Priority > bestGrant.Priority) {
				best = prefix
				bestGrant = grant
				found = true
			}
		}
	}
	return best, bestGrant, found
}

// decodeRule decodes one rule value. unknown is non-nil when the value has a
// field the schema does not define; the rule is still decoded without it.
func decodeRule(raw json.RawMessage) (rule DNSGrant, unknown error, err error) {
	if err := json.Unmarshal(raw, &rule); err != nil {
		return DNSGrant{}, nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var strict DNSGrant
	if err := dec.Decode(&strict); err != nil {
		unknown = errors.New(strings.TrimPrefix(err.Error(), "json: "))
	}
	return rule, unknown, nil
}

// validateGrant validates every rule in grant and stores the prepared rules.
// It returns the first error.
func (p *Parser) validateGrant(grant GrantConfig) error {
	for domain, dnsGrant := range grant {
		prepared, err := p.validateRule(domain, dnsGrant)
		if err != nil {
			return err
		}
		grant[domain] = prepared
	}
	return nil
}

// validateRule checks one rule and returns it with static and ipnames
// settings prepared.
func (p *Parser) validateRule(domain string, dnsGrant DNSGrant) (DNSGrant, error) {
	if domain == "" {
		return DNSGrant{}, fmt.Errorf("empty domain in grant")
	}

	prefix, isPrefix := PrefixKey(domain)
	if strings.Contains(domain, "/") && !isPrefix {
		return DNSGrant{}, fmt.Errorf("invalid CIDR %q", domain)
	}
	if isPrefix && !prefix.IsValid() {
		return DNSGrant{}, fmt.Errorf("invalid CIDR %q", domain)
	}
	var wildcard bool
	if !isPrefix {
		var err error
		wildcard, _, err = splitRecordKey(domain)
		if err != nil {
			return DNSGrant{}, err
		}
	}

	if dnsGrant.NXDomain {
		if isPrefix {
			return DNSGrant{}, fmt.Errorf("nxdomain cannot use CIDR key %s", domain)
		}
		if wildcard {
			return DNSGrant{}, fmt.Errorf("nxdomain cannot use wildcard %s; the plain key already covers every name under it", NormalizeDomain(domain))
		}
		if err := validateNXDomain(NormalizeDomain(domain), dnsGrant); err != nil {
			return DNSGrant{}, err
		}
		return dnsGrant, nil
	}
	if dnsGrant.Reason != "" {
		return DNSGrant{}, fmt.Errorf("reason requires nxdomain for %s", NormalizeDomain(domain))
	}

	hasFilter := len(dnsGrant.AllowIPs) > 0 || len(dnsGrant.DenyIPs) > 0
	hasTranslate := dnsGrant.TranslateID != nil
	hasIPNames := dnsGrant.IPNames != nil
	hasStatic := dnsGrant.Static != nil
	hasService := dnsGrant.Service != ""
	if err := validateService(NormalizeDomain(domain), dnsGrant, isPrefix, wildcard); err != nil {
		return DNSGrant{}, err
	}
	if hasIPNames && isPrefix {
		return DNSGrant{}, fmt.Errorf("ipnames cannot use CIDR key %s", domain)
	}
	if hasStatic && isPrefix {
		return DNSGrant{}, fmt.Errorf("static cannot use CIDR key %s", domain)
	}
	if err := validateUpstream(NormalizeDomain(domain), dnsGrant, isPrefix); err != nil {
		return DNSGrant{}, err
	}
	if dnsGrant.Zone != nil {
		if isPrefix {
			return DNSGrant{}, fmt.Errorf("zone cannot use CIDR key %s", domain)
		}
		if err := validateZone(NormalizeDomain(domain), dnsGrant); err != nil {
			return DNSGrant{}, err
		}
	}
	if hasStatic {
		if !wildcard && dnsGrant.Static.ApexEnabled() {
			return DNSGrant{}, fmt.Errorf("apex is only valid on a wildcard for %s", domain)
		}
		if dnsGrant.Rewrite != "" {
			return DNSGrant{}, fmt.Errorf("static cannot be combined with rewrite for %s", domain)
		}
		if dnsGrant.TranslateID != nil {
			return DNSGrant{}, fmt.Errorf("static cannot be combined with translateid for %s", domain)
		}
		if len(dnsGrant.DNS) > 0 {
			return DNSGrant{}, fmt.Errorf("static cannot be combined with dns for %s", domain)
		}
		if hasIPNames {
			return DNSGrant{}, fmt.Errorf("static cannot be combined with ipnames for %s", domain)
		}
		if err := dnsGrant.Static.prepare(); err != nil {
			return DNSGrant{}, fmt.Errorf("static %s: %w", domain, err)
		}
	}
	if wildcard && !hasStatic {
		return DNSGrant{}, fmt.Errorf("wildcard %s requires static", NormalizeDomain(domain))
	}
	if isPrefix && (len(dnsGrant.DNS) > 0 || dnsGrant.Rewrite != "") {
		slog.Warn("dns and rewrite do nothing on a CIDR key", "rule", domain)
	}
	if isPrefix {
		if !hasFilter && !hasTranslate && !hasIPNames && !hasStatic && len(dnsGrant.DNS) == 0 && dnsGrant.Rewrite == "" {
			return DNSGrant{}, fmt.Errorf("empty grant for %s", domain)
		}
	} else if !hasIPNames && !hasStatic && !hasService && len(dnsGrant.DNS) == 0 && dnsGrant.Rewrite == "" {
		return DNSGrant{}, fmt.Errorf("empty grant for %s", domain)
	}
	if hasIPNames {
		if err := validateIPNamesZone(domain); err != nil {
			return DNSGrant{}, err
		}
		if dnsGrant.Rewrite != "" {
			return DNSGrant{}, fmt.Errorf("ipnames cannot be combined with rewrite for %s", domain)
		}
		if dnsGrant.TranslateID != nil {
			return DNSGrant{}, fmt.Errorf("ipnames cannot be combined with translateid for %s", domain)
		}
		if len(dnsGrant.DNS) > 0 {
			slog.Warn("dns servers on an ipnames zone are ignored", "zone", domain)
		}
		if err := dnsGrant.IPNames.prepare(); err != nil {
			return DNSGrant{}, fmt.Errorf("ipnames %s: %w", domain, err)
		}
	}

	// Validate DNS server addresses. bare, direct://, and tailnet:// are allowed.
	for _, server := range dnsGrant.DNS {
		if server == "" {
			return DNSGrant{}, fmt.Errorf("empty DNS server in grant for %s", domain)
		}
		if _, err := backend.ParseEndpoint(server, backend.DialDirect); err != nil {
			return DNSGrant{}, fmt.Errorf("dns server %q for %s: %w", server, domain, err)
		}
	}

	if _, err := dnsGrant.IPPolicy(); err != nil {
		return DNSGrant{}, fmt.Errorf("grant %s: %w", domain, err)
	}

	// Negative values select forwarding. Only a non-negative site id is bounded.
	if id, ok := dnsGrant.ExplicitTranslateID(); ok && id > MaxTranslateID {
		return DNSGrant{}, fmt.Errorf("translateid %d for %s is outside 0-%d", id, domain, MaxTranslateID)
	}

	if err := validateOptions(NormalizeDomain(domain), dnsGrant, isPrefix); err != nil {
		return DNSGrant{}, err
	}

	return dnsGrant, nil
}

// RewriteDomain applies domain rewrite to a query name
func (p *Parser) RewriteDomain(queryName, targetDomain, rewriteDomain string) string {
	// Preserve original format (with or without trailing dot)
	hadTrailingDot := strings.HasSuffix(queryName, ".")

	queryName = NormalizeDomain(queryName)
	targetDomain = NormalizeDomain(targetDomain)
	rewriteDomain = NormalizeDomain(rewriteDomain)

	var result string

	// If query exactly matches target, replace with rewrite
	if queryName == targetDomain {
		result = rewriteDomain
	} else if strings.HasSuffix(queryName, "."+targetDomain) {
		// If query is subdomain of target, replace suffix
		prefix := strings.TrimSuffix(queryName, "."+targetDomain)
		result = prefix + "." + rewriteDomain
	} else {
		result = queryName
	}

	// Restore trailing dot if original had one
	if hadTrailingDot && !strings.HasSuffix(result, ".") {
		result += "."
	}

	return result
}
