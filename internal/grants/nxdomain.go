package grants

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// NXDomainNegativeTTL is the SOA minimum, and so the negative-cache TTL,
	// on an nxdomain answer.
	NXDomainNegativeTTL = 60
	// MaxReasonLen is the longest reason an nxdomain rule may set, in bytes.
	MaxReasonLen = 200
	// DefaultBlockedReason is the extended DNS error text and status page
	// message for an nxdomain rule without a reason.
	DefaultBlockedReason = "Blocked by DNS policy"
)

// validateNXDomain rejects an nxdomain rule that sets any other field but
// priority. An nxdomain rule never asks an upstream and returns no records,
// so every other field would be silently ignored.
func validateNXDomain(domain string, g DNSGrant) error {
	var extra []string
	if len(g.DNS) > 0 {
		extra = append(extra, "dns")
	}
	if g.Rewrite != "" {
		extra = append(extra, "rewrite")
	}
	if g.TranslateID != nil {
		extra = append(extra, "translateid")
	}
	if len(g.AllowIPs) > 0 {
		extra = append(extra, "allowips")
	}
	if len(g.DenyIPs) > 0 {
		extra = append(extra, "denyips")
	}
	if g.IPNames != nil {
		extra = append(extra, "ipnames")
	}
	if g.Static != nil {
		extra = append(extra, "static")
	}
	if g.Zone != nil {
		extra = append(extra, "zone")
	}
	if g.Service != "" {
		extra = append(extra, "service")
	}
	if len(g.Addrs) > 0 {
		extra = append(extra, "addrs")
	}
	if g.TTL != nil {
		extra = append(extra, "ttl")
	}
	if g.Timeout != "" {
		extra = append(extra, "timeout")
	}
	if g.Retries != nil {
		extra = append(extra, "retries")
	}
	if g.StrictFilter {
		extra = append(extra, "strictfilter")
	}
	if len(g.ForwardTypes) > 0 {
		extra = append(extra, "forwardtypes")
	}
	if len(extra) > 0 {
		return fmt.Errorf("nxdomain cannot be combined with %s for %s", strings.Join(extra, ", "), domain)
	}
	if err := validateReason(g.Reason); err != nil {
		return fmt.Errorf("reason for %s: %w", domain, err)
	}
	return nil
}

// validateReason checks the optional reason on an nxdomain rule. It goes
// into the extended DNS error of every blocked answer, so it is short,
// printable UTF-8 text.
func validateReason(reason string) error {
	if reason == "" {
		return nil
	}
	if strings.TrimSpace(reason) != reason {
		return fmt.Errorf("has leading or trailing space")
	}
	if len(reason) > MaxReasonLen {
		return fmt.Errorf("is longer than %d bytes", MaxReasonLen)
	}
	if !utf8.ValidString(reason) {
		return fmt.Errorf("is not valid UTF-8")
	}
	for _, r := range reason {
		if !unicode.IsPrint(r) {
			return fmt.Errorf("has a control or non-printing character %U", r)
		}
	}
	return nil
}
