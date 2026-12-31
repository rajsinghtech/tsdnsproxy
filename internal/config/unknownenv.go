package config

import (
	"flag"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Values of -unknown-env.
const (
	UnknownEnvWarn   = "warn"
	UnknownEnvReject = "reject"
)

// serviceLinkRE matches the variables Kubernetes injects for each Service
// in the namespace whose name starts with tsdnsproxy.
var serviceLinkRE = regexp.MustCompile(`^TSDNSPROXY(_[A-Z0-9_]+)?_(SERVICE_HOST|SERVICE_PORT(_[A-Z0-9_]+)?|PORT|PORT_[0-9]+_(TCP|UDP|SCTP)(_(PROTO|PORT|ADDR))?)$`)

// UnknownEnv returns the sorted names in environ (KEY=value pairs) that
// start with TSDNSPROXY_ and that no flag reads. Removed settings and
// Kubernetes service links are left out.
func UnknownEnv(environ []string) []string {
	known := map[string]bool{}
	for _, r := range removedSettings {
		known[r.Env] = true
	}
	record := func(key string) string {
		known[key] = true
		return ""
	}
	var cfg Config
	var raw rawFlags
	registerFlags(flag.NewFlagSet("tsdnsproxy", flag.ContinueOnError), &cfg, &raw, record, &envParser{getenv: record, errs: map[string]error{}})

	var out []string
	for _, kv := range environ {
		key, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(key, "TSDNSPROXY_") && !known[key] && !serviceLinkRE.MatchString(key) {
			out = append(out, key)
		}
	}
	sort.Strings(out)
	return out
}

// UnknownEnvError is the error for unknown variables in reject mode.
func UnknownEnvError(names []string) error {
	if len(names) == 0 {
		return nil
	}
	return fmt.Errorf("unknown environment variables: %s", strings.Join(names, ", "))
}
