package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

// ErrHelp and ErrHelpAll are returned by Parse for -help and -help-all.
var (
	ErrHelp    = errors.New("help requested")
	ErrHelpAll = errors.New("help for every flag requested")
)

// advancedFlags are left out of -help and shown by -help-all.
var advancedFlags = map[string]bool{
	"id-token":               true,
	"id-token-audience":      true,
	"spiffe-agent":           true,
	"spiffe-agent-ca":        true,
	"spiffe-agent-token":     true,
	"control-url":            true,
	"peer-cache-ttl":         true,
	"max-inflight":           true,
	"max-udp-bytes":          true,
	"rate-limit":             true,
	"rate-burst":             true,
	"serve-stale":            true,
	"cache-min-ttl":          true,
	"cache-max-ttl":          true,
	"ui-history":             true,
	"ui-proxy-login-header":  true,
	"ui-proxy-name-header":   true,
	"ui-proxy-groups-header": true,
	"metrics-rule-limit":     true,
	"upstream-budget":        true,
	"failover-on-rcode":      true,
	"translate-soa":          true,
	"validate-replies":       true,
	"require-whois":          true,
	"detach-whois":           true,
	"normalize-queries":      true,
	"detach-cache-load":      true,
}

// helpArg reports whether args ask for help, and for which flags.
func helpArg(args []string) error {
	for _, a := range args {
		if a == "--" {
			return nil
		}
		if !strings.HasPrefix(a, "-") {
			continue
		}
		switch strings.TrimLeft(a, "-") {
		case "h", "help":
			return ErrHelp
		case "help-all":
			return ErrHelpAll
		}
	}
	return nil
}

// Usage writes the flag list to w. Advanced flags are included when all is set.
func Usage(w io.Writer, all bool) {
	var cfg Config
	var raw rawFlags
	fs := flag.NewFlagSet("tsdnsproxy", flag.ContinueOnError)
	empty := func(string) string { return "" }
	registerFlags(fs, &cfg, &raw, empty, &envParser{getenv: empty, errs: map[string]error{}})
	fmt.Fprintln(w, "Usage: tsdnsproxy [flags]")
	fmt.Fprintln(w, "       tsdnsproxy validate [-cap-name name] [-json] file...")
	fmt.Fprintln(w, "       tsdnsproxy check-config [flags]")
	fmt.Fprintln(w, "Every flag can also be set with the environment variable listed in the README.")
	fmt.Fprintln(w)
	fs.VisitAll(func(f *flag.Flag) {
		if advancedFlags[f.Name] && !all {
			return
		}
		name, usage := flag.UnquoteUsage(f)
		line := "  -" + f.Name
		if name != "" {
			line += " " + name
		}
		fmt.Fprintln(w, line)
		if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "0" {
			usage += fmt.Sprintf(" (default %s)", f.DefValue)
		}
		fmt.Fprintln(w, "    \t"+usage)
	})
	if !all {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "Run with -help-all to also list the advanced flags.")
	}
}
