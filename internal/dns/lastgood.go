package dns

import (
	"log/slog"
	"strings"
	"sync"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
)

// lastGoodGrants keeps each identity's last rules that parsed, so a grant
// update that fails to parse does not drop rules the peer already had.
type lastGoodGrants struct {
	// perRule carries over only the rules that failed.
	perRule bool
	mu      sync.Mutex
	rules   map[string]grants.GrantConfig
	// stale holds the identities serving carried rules, with the failure.
	stale map[string]string
}

// apply returns the rules to serve for identity after a parse. With no
// failures, parsed becomes the new last good set, so a rule removed on
// purpose goes away. With failures, every last good rule whose key is
// missing from parsed is carried over, and so is one that outranks the
// parsed rule for its key when the failure hit that key or a whole value.
// carried is the number of rules kept.
func (l *lastGoodGrants) apply(identity string, parsed []grants.GrantConfig, failures []grants.ParseFailure) (out []grants.GrantConfig, carried int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.rules == nil {
		l.rules = map[string]grants.GrantConfig{}
		l.stale = map[string]string{}
	}
	fresh := grants.GrantConfig{}
	for _, cfg := range parsed {
		for key, rule := range cfg {
			key = grants.NormalizeDomain(key)
			if old, ok := fresh[key]; !ok || rule.Priority >= old.Priority {
				fresh[key] = rule
			}
		}
	}
	if len(failures) == 0 {
		delete(l.stale, identity)
		if len(fresh) == 0 {
			delete(l.rules, identity)
		} else {
			l.rules[identity] = fresh
		}
		return parsed, 0
	}
	msgs := make([]string, len(failures))
	for i, f := range failures {
		msgs[i] = f.String()
	}
	failed := map[string]bool{}
	for _, f := range failures {
		failed[f.Rule] = true
	}
	keep := grants.GrantConfig{}
	for key, rule := range l.rules[identity] {
		cur, ok := fresh[key]
		if l.perRule && !failed[key] && !failed[""] {
			continue
		}
		if !ok || ((failed[key] || failed[""]) && rule.Priority > cur.Priority) {
			keep[key] = rule
			fresh[key] = rule
		}
	}
	if len(keep) == 0 {
		delete(l.stale, identity)
	} else {
		l.stale[identity] = strings.Join(msgs, "; ")
	}
	if len(fresh) > 0 {
		l.rules[identity] = fresh
	} else if l.perRule {
		delete(l.rules, identity)
	}
	if len(keep) == 0 {
		return parsed, 0
	}
	return append([]grants.GrantConfig{keep}, parsed...), len(keep)
}

func (l *lastGoodGrants) setPerRule(on bool) {
	l.mu.Lock()
	l.perRule = on
	l.mu.Unlock()
}

// staleCount is the number of identities serving carried rules, and one of
// their failures.
func (l *lastGoodGrants) staleCount() (int, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, msg := range l.stale {
		return len(l.stale), msg
	}
	return 0, ""
}

func (s *Server) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}
