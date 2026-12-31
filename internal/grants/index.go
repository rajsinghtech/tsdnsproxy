package grants

import "strings"

// Index answers FindBestMatch and MatchPrefix for one fixed rule set
// without scanning every rule. It is safe for concurrent use.
type Index struct {
	// byName holds candidates under the name they hang off: the key itself,
	// or the parent of a wildcard.
	byName   map[string][]indexedRule
	prefixes []GrantConfig
}

type indexedRule struct {
	key   string
	grant DNSGrant
	order int
}

// NewIndex indexes cfgs, which must not change afterwards.
func NewIndex(cfgs []GrantConfig) *Index {
	ix := &Index{byName: map[string][]indexedRule{}}
	for i, cfg := range cfgs {
		var prefixes GrantConfig
		for raw, grant := range cfg {
			key := NormalizeDomain(raw)
			if _, ok := PrefixKey(key); ok {
				if prefixes == nil {
					prefixes = GrantConfig{}
				}
				prefixes[raw] = grant
				continue
			}
			wildcard, parent, err := splitRecordKey(key)
			if err != nil {
				continue
			}
			name := key
			if wildcard {
				name = parent
			}
			ix.byName[name] = append(ix.byName[name], indexedRule{key: key, grant: grant, order: i})
		}
		if prefixes != nil {
			ix.prefixes = append(ix.prefixes, prefixes)
		}
	}
	return ix
}

// FindBestMatch returns what Parser.FindBestMatch returns for the indexed rules.
func (ix *Index) FindBestMatch(query string) (string, DNSGrant, bool) {
	query = NormalizeDomain(query)
	var best indexedRule
	bestScore, found := 0, false
	for name := query; ; {
		for _, c := range ix.byName[name] {
			score, ok := matchScore(query, c.key, c.grant)
			if !ok {
				continue
			}
			if !found || score > bestScore || (score == bestScore && beats(c, best)) {
				best, bestScore, found = c, score, true
			}
		}
		_, rest, more := strings.Cut(name, ".")
		if !more {
			break
		}
		name = rest
	}
	return best.key, best.grant, found
}

func beats(c, best indexedRule) bool {
	if c.grant.Priority != best.grant.Priority {
		return c.grant.Priority > best.grant.Priority
	}
	if len(c.key) != len(best.key) {
		return len(c.key) > len(best.key)
	}
	return c.order < best.order
}

// Prefixes returns only the CIDR-keyed rules, for Parser.MatchPrefix.
func (ix *Index) Prefixes() []GrantConfig { return ix.prefixes }
