package metrics

import "strings"

// Suffix labels for names that do not reduce to their last two labels.
const (
	SuffixSingleLabel  = "single_label"
	SuffixRoot         = "root"
	SuffixInAddrArpa   = "in-addr.arpa"
	SuffixIP6Arpa      = "ip6.arpa"
	SuffixClusterLocal = "cluster.local"
	// SuffixOther labels suffixes past the suffix limit.
	SuffixOther = RuleOther
)

// UnmatchedSuffix reduces qname to a short suffix for a low-cardinality
// label. The name is lowercased and the trailing dot removed. Reverse zones
// and cluster.local collapse to the zone, a name with no dot is
// single_label, and anything else keeps its last two labels.
func UnmatchedSuffix(qname string) string {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(qname), "."))
	if name == "" {
		return SuffixRoot
	}
	for _, zone := range []string{SuffixInAddrArpa, SuffixIP6Arpa, SuffixClusterLocal} {
		if name == zone || strings.HasSuffix(name, "."+zone) {
			return zone
		}
	}
	last := strings.LastIndexByte(name, '.')
	if last < 0 {
		return SuffixSingleLabel
	}
	prev := strings.LastIndexByte(name[:last], '.')
	return name[prev+1:]
}

// RcodeBucket maps an rcode name to NOERROR, NXDOMAIN, SERVFAIL, REFUSED,
// FORMERR, or OTHER.
func RcodeBucket(rcode string) string {
	switch rcode {
	case "NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "FORMERR":
		return rcode
	default:
		return "OTHER"
	}
}

// knownQTypes are the query types that keep their own label value on the
// unmatched metric. Others are OTHER.
var knownQTypes = map[string]struct{}{
	"A": {}, "AAAA": {}, "ANY": {}, "CAA": {}, "CNAME": {}, "DNSKEY": {}, "DS": {},
	"HTTPS": {}, "MX": {}, "NAPTR": {}, "NS": {}, "PTR": {}, "SOA": {}, "SRV": {},
	"SVCB": {}, "TXT": {},
}

// numberedQTypes names common query types that dnsmessage prints as numbers.
var numberedQTypes = map[string]string{
	"43": "DS", "257": "CAA", "48": "DNSKEY", "35": "NAPTR", "52": "TLSA", "44": "SSHFP", "46": "RRSIG", "47": "NSEC",
}

// QTypeBucket maps a query type name, with or without the dnsmessage "Type"
// prefix, to a bounded label value.
func QTypeBucket(qtype string) string {
	t := strings.ToUpper(strings.TrimPrefix(qtype, "Type"))
	if name, ok := numberedQTypes[t]; ok {
		t = name
	}
	if t == "ALL" {
		t = "ANY"
	}
	if _, ok := knownQTypes[t]; ok {
		return t
	}
	return "OTHER"
}

// queryTypes are the type names dnsmessage prints. They keep their original
// label on tsdnsproxy_queries_total.
var queryTypes = map[string]struct{}{
	"A": {}, "NS": {}, "CNAME": {}, "SOA": {}, "PTR": {}, "MX": {}, "TXT": {}, "AAAA": {}, "SRV": {},
	"OPT": {}, "SVCB": {}, "HTTPS": {}, "WKS": {}, "HINFO": {}, "MINFO": {}, "AXFR": {}, "ALL": {},
}

// queryTypeLabel bounds the qtype label of tsdnsproxy_queries_total. Known
// types such as TypeA pass through unchanged.
func queryTypeLabel(qtype string) string {
	if qtype == "" {
		return "none"
	}
	if _, ok := queryTypes[strings.TrimPrefix(qtype, "Type")]; ok {
		return qtype
	}
	if name, ok := numberedQTypes[qtype]; ok {
		return "Type" + name
	}
	return "other"
}
