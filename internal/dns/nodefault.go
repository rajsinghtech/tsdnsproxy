package dns

import (
	"errors"
	"strings"
)

var errNoDefaultUpstream = errors.New("default upstreams are disabled for matched rules")

// noDefaultUpstream reports whether matched rules must not use the default upstreams.
func (s *Server) noDefaultUpstream() bool {
	return s != nil && s.RefuseUnmatched && s.RefuseDefaultUpstream
}

func hasServers(servers []string) bool {
	for _, raw := range servers {
		if strings.TrimSpace(raw) != "" {
			return true
		}
	}
	return false
}
