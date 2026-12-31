package grants

import (
	"fmt"
	"strings"
)

// NXDomainNegativeTTL is the SOA minimum, and so the negative-cache TTL,
// on an nxdomain answer.
const NXDomainNegativeTTL = 60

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
	if len(extra) > 0 {
		return fmt.Errorf("nxdomain cannot be combined with %s for %s", strings.Join(extra, ", "), domain)
	}
	return nil
}
