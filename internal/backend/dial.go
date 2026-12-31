package backend

import (
	"fmt"
	"net"
	"strings"
)

// DialMode selects how a backend address is dialed.
// Direct uses the host network. Tailnet uses the tsnet dialer.
type DialMode string

const (
	// DialDirect dials through the host network.
	DialDirect DialMode = "direct"
	// DialTailnet dials through the tailnet, including subnet routes.
	DialTailnet DialMode = "tailnet"
)

// Endpoint is one upstream DNS server and the network used to reach it.
// Explicit is true when the address named its mode with direct:// or tailnet://.
type Endpoint struct {
	Addr     string
	Mode     DialMode
	Explicit bool
}

// Dialers holds the host and tailnet dialers. A bare address and a
// tailnet:// address both use Tailnet, and direct:// uses Direct.
type Dialers struct {
	Direct  DNSDialer
	Tailnet DNSDialer
}

// ParseEndpoint reads one backend address.
// tailnet:// and direct:// select the mode. A bare address uses def.
// A missing port becomes 53.
func ParseEndpoint(raw string, def DialMode) (Endpoint, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Endpoint{}, fmt.Errorf("empty backend address")
	}
	if def == "" {
		def = DialDirect
	}
	mode := def
	explicit := false
	addr := raw
	if scheme, rest, ok := strings.Cut(raw, "://"); ok {
		switch strings.ToLower(scheme) {
		case string(DialTailnet):
			mode = DialTailnet
		case string(DialDirect):
			mode = DialDirect
		default:
			return Endpoint{}, fmt.Errorf("unknown backend scheme %q", scheme)
		}
		explicit = true
		addr = strings.TrimSpace(rest)
		if addr == "" || strings.Contains(addr, "://") {
			return Endpoint{}, fmt.Errorf("invalid backend address %q", raw)
		}
	}
	normalized, err := normalizeAddr(addr)
	if err != nil {
		return Endpoint{}, fmt.Errorf("backend %q: %w", raw, err)
	}
	return Endpoint{Addr: normalized, Mode: mode, Explicit: explicit}, nil
}

func normalizeAddr(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		addr = net.JoinHostPort(addr, "53")
		host, port, err = net.SplitHostPort(addr)
		if err != nil {
			return "", err
		}
	}
	if host == "" || port == "" {
		return "", fmt.Errorf("missing host or port")
	}
	return net.JoinHostPort(host, port), nil
}

// HostDialer dials through the host network.
func HostDialer() DNSDialer {
	return netDialer{}
}
