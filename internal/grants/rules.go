package grants

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tailscale/hujson"
)

// RulesPollInterval is how often a rules file is checked for changes.
const RulesPollInterval = 2 * time.Second

// RulesFile is a grant map loaded from disk and applied to every client.
// Reload keeps the previous rules when a new read fails.
type RulesFile struct {
	mu      sync.RWMutex
	path    string
	rules   GrantConfig
	loaded  bool
	sum     [32]byte
	updated time.Time

	// err is the last failed read or parse. It is cleared by a good load.
	err    string
	errAt  time.Time
	badSum [32]byte
	// OnError, when set, is called once for each new failure: a read error
	// with a new message, or file contents that differ from the last bad
	// contents. Set it before Watch starts.
	OnError func(error)
}

// ParseRules parses a JSON or HuJSON rules document.
// The document is one map of domain or CIDR to a grant, the same shape as a
// single ACL grant value. A rule that would be rejected as a grant is an error.
func ParseRules(data []byte) (GrantConfig, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, fmt.Errorf("rules file is empty")
	}
	standardized, err := hujson.Standardize(data)
	if err != nil {
		return nil, fmt.Errorf("parse rules: %w", err)
	}
	var raws map[string]json.RawMessage
	if err := json.Unmarshal(standardized, &raws); err != nil {
		return nil, fmt.Errorf("parse rules: %w", err)
	}
	var cfg GrantConfig
	if raws != nil {
		cfg = make(GrantConfig, len(raws))
	}
	for key, raw := range raws {
		rule, unknown, err := decodeRule(raw)
		if err != nil {
			return nil, fmt.Errorf("parse rules: rule %s: %w", key, err)
		}
		if unknown != nil {
			return nil, fmt.Errorf("rule %s: %w", key, unknown)
		}
		cfg[key] = rule
	}
	cfg, err = normalizeRules(cfg)
	if err != nil {
		return nil, err
	}
	if err := validateRulesConfig(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// OpenRulesFile reads and validates path. The process should exit when this fails.
func OpenRulesFile(path string) (*RulesFile, error) {
	if path == "" {
		return nil, fmt.Errorf("rules file path is empty")
	}
	r := &RulesFile{path: path}
	if _, err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// Path returns the file this set of rules was loaded from.
func (r *RulesFile) Path() string {
	if r == nil {
		return ""
	}
	return r.path
}

// Current returns the last valid rules. The boolean is false when nothing is loaded.
func (r *RulesFile) Current() (GrantConfig, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if !r.loaded {
		return nil, false
	}
	return cloneGrantConfig(r.rules), true
}

// Snapshot returns the last valid rules without copying them, and a value
// that changes with each load. The caller must not modify the rules.
func (r *RulesFile) Snapshot() (GrantConfig, [32]byte, bool) {
	if r == nil {
		return nil, [32]byte{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if !r.loaded {
		return nil, [32]byte{}, false
	}
	return r.rules, r.sum, true
}

// cloneGrantConfig copies the map and its slices so a caller cannot
// mutate the rules that are being served.
func cloneGrantConfig(in GrantConfig) GrantConfig {
	if in == nil {
		return nil
	}
	out := make(GrantConfig, len(in))
	for key, grant := range in {
		grant.DNS = append([]string(nil), grant.DNS...)
		grant.AllowIPs = append([]string(nil), grant.AllowIPs...)
		grant.DenyIPs = append([]string(nil), grant.DenyIPs...)
		grant.ForwardTypes = append([]string(nil), grant.ForwardTypes...)
		if grant.IPNames != nil {
			cp := *grant.IPNames
			cp.AllowSrc = append([]string(nil), grant.IPNames.AllowSrc...)
			cp.DirectSrc = append([]string(nil), grant.IPNames.DirectSrc...)
			cp.AllowIPs = append([]string(nil), grant.IPNames.AllowIPs...)
			grant.IPNames = &cp
		}
		if grant.Static != nil {
			grant.Static = grant.Static.clone()
		}
		grant.Zone = grant.Zone.clone()
		if grant.Retries != nil {
			n := *grant.Retries
			grant.Retries = &n
		}
		grant.Addrs = append([]string(nil), grant.Addrs...)
		if grant.TTL != nil {
			ttl := *grant.TTL
			grant.TTL = &ttl
		}
		out[key] = grant
	}
	return out
}

// Reload reads the file again. changed is false when the bytes are unchanged.
// A parse error leaves the previous rules in place.
func (r *RulesFile) Reload() (bool, error) {
	data, err := os.ReadFile(r.path)
	if err != nil {
		err = fmt.Errorf("read rules file: %w", err)
		r.fail(err, [32]byte{})
		return false, err
	}
	sum := sha256.Sum256(data)
	r.mu.RLock()
	same := r.loaded && sum == r.sum
	r.mu.RUnlock()
	if same {
		return false, nil
	}
	cfg, err := ParseRules(data)
	if err != nil {
		err = fmt.Errorf("rules file %s: %w", r.path, err)
		r.fail(err, sum)
		return false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err = ""
	r.errAt = time.Time{}
	r.badSum = [32]byte{}
	if r.loaded && sum == r.sum {
		return false, nil
	}
	r.rules = cfg
	r.sum = sum
	r.loaded = true
	r.updated = time.Now()
	return true, nil
}

// fail records a failed load. The previous rules stay in place.
func (r *RulesFile) fail(err error, sum [32]byte) {
	r.mu.Lock()
	msg := err.Error()
	var fresh bool
	switch {
	case r.err == "":
		fresh = true
	case sum == [32]byte{}:
		fresh = msg != r.err
	default:
		fresh = sum != r.badSum
	}
	r.err = msg
	r.errAt = time.Now()
	r.badSum = sum
	hook := r.OnError
	r.mu.Unlock()
	if fresh && hook != nil {
		hook(err)
	}
}

// LastError is the last failed load and when it happened, or empty when the
// last load succeeded. While it is set, Current serves the last good rules.
func (r *RulesFile) LastError() (string, time.Time) {
	if r == nil {
		return "", time.Time{}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.err, r.errAt
}

// Updated is when the current rules were last loaded successfully.
func (r *RulesFile) Updated() time.Time {
	if r == nil {
		return time.Time{}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.updated
}

// Watch reloads the file until ctx is cancelled.
// interval is RulesPollInterval when it is not positive.
func (r *RulesFile) Watch(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = RulesPollInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var lastErr string
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			changed, err := r.Reload()
			if err != nil {
				msg := err.Error()
				if msg != lastErr {
					slog.Error("rules reload failed", "err", err.Error())
					lastErr = msg
				}
				continue
			}
			lastErr = ""
			if changed {
				slog.Info("reloaded rules", "path", r.path)
			}
		}
	}
}

// ApplyRules combines a rules file with ACL grants.
// rulesOnly returns the file and ignores grants.
// An ACL grant that names the same domain or CIDR replaces the file rule.
// File rules for every other name are kept.
func ApplyRules(file GrantConfig, acl []GrantConfig, rulesOnly bool) []GrantConfig {
	if rulesOnly {
		if len(file) == 0 {
			return nil
		}
		return []GrantConfig{file}
	}
	if len(file) == 0 {
		return acl
	}

	overridden := map[string]struct{}{}
	for _, cfg := range acl {
		for domain := range cfg {
			key := NormalizeDomain(domain)
			if fileHas(file, key) {
				overridden[key] = struct{}{}
			}
		}
	}

	base := make(GrantConfig, len(file))
	for domain, grant := range file {
		key := NormalizeDomain(domain)
		if _, skip := overridden[key]; skip {
			continue
		}
		base[key] = grant
	}

	out := make([]GrantConfig, 0, len(acl)+1)
	if len(base) > 0 {
		out = append(out, base)
	}
	for _, cfg := range acl {
		if len(cfg) == 0 {
			continue
		}
		out = append(out, cfg)
	}
	return out
}

func fileHas(file GrantConfig, key string) bool {
	if _, ok := file[key]; ok {
		return true
	}
	for domain := range file {
		if NormalizeDomain(domain) == key {
			return true
		}
	}
	return false
}

func normalizeRules(cfg GrantConfig) (GrantConfig, error) {
	if cfg == nil {
		return nil, fmt.Errorf("rules file must be an object")
	}
	out := make(GrantConfig, len(cfg))
	for domain, grant := range cfg {
		key := NormalizeDomain(domain)
		if key == "" {
			return nil, fmt.Errorf("empty domain in rules file")
		}
		if _, exists := out[key]; exists {
			return nil, fmt.Errorf("duplicate rule for %s", key)
		}
		out[key] = grant
	}
	return out, nil
}

func validateRulesConfig(cfg GrantConfig) error {
	if err := NewParser().validateGrant(cfg); err != nil {
		return err
	}
	var zones []string
	for domain, grant := range cfg {
		if grant.IPNames != nil {
			zones = append(zones, NormalizeDomain(domain))
		}
	}
	sort.Strings(zones)
	for i := 0; i < len(zones); i++ {
		for j := i + 1; j < len(zones); j++ {
			if ipNamesNested(zones[i], zones[j]) {
				return fmt.Errorf("nested ipnames zones %s and %s", zones[i], zones[j])
			}
		}
	}
	return nil
}
