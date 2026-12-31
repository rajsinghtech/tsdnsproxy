package ui

import (
	"net/http"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
)

// BlockedDomain is one nxdomain rule: the key, whose names all get
// NXDOMAIN, and why.
type BlockedDomain struct {
	Domain   string `json:"domain"`
	Reason   string `json:"reason,omitempty"`
	Source   string `json:"source"`
	From     string `json:"from,omitempty"`
	Priority int    `json:"priority,omitempty"`
}

// blockedDomains keeps the nxdomain rules, in rule order.
func blockedDomains(rules []Rule) []BlockedDomain {
	out := []BlockedDomain{}
	for _, r := range rules {
		if !r.NXDomain {
			continue
		}
		out = append(out, BlockedDomain{
			Domain:   r.Domain,
			Reason:   r.Reason,
			Source:   r.Source,
			From:     r.From,
			Priority: r.Priority,
		})
	}
	return out
}

// blocked lists the nxdomain rules from the rules file and the proxy node's
// own grants, the same rules /api/config shows, so any viewer may read it.
// default_reason is the message for a rule without a reason.
func (s *Server) blocked(w http.ResponseWriter, r *http.Request) {
	viewer, ok := s.allow(w, r, false)
	if !ok {
		return
	}
	var rules []Rule
	if s.Snapshot != nil {
		rules = s.Snapshot().Rules
	}
	writeJSON(w, map[string]any{
		"domains":        blockedDomains(rules),
		"default_reason": grants.DefaultBlockedReason,
		"viewer":         viewer,
	})
}
