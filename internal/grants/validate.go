package grants

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/tailscale/hujson"
)

// Problem is one error found by ValidateDocument. Path locates the grant
// value in the document and Rule is the rule key; either may be empty.
type Problem struct {
	Path  string `json:"path,omitempty"`
	Rule  string `json:"rule,omitempty"`
	Error string `json:"error"`
}

func (p Problem) String() string {
	var b strings.Builder
	if p.Path != "" {
		b.WriteString(p.Path + " ")
	}
	if p.Rule != "" {
		b.WriteString("rule " + p.Rule)
	}
	s := strings.TrimSpace(b.String())
	if s == "" {
		return p.Error
	}
	return s + ": " + p.Error
}

// policyKeys are top-level keys that mark a document as a tailnet policy.
var policyKeys = []string{"grants", "acls", "groups", "hosts", "tagOwners", "tests", "ssh", "nodeAttrs", "autoApprovers", "postures", "ipsets"}

// ValidateDocument strictly checks every rule in a JSON or HuJSON document
// and returns how many rules it read. The document is a tailnet policy, an
// array of policy grants, an array of grant values, or one rules map. Unlike
// ParseGrantsChecked it reports unknown, miscased and duplicate fields.
// err is set only when data is not JSON.
func (p *Parser) ValidateDocument(data []byte) (rules int, problems []Problem, err error) {
	std, err := hujson.Standardize(bytes.Clone(data))
	if err != nil {
		return 0, nil, err
	}
	v := &validator{parser: p}
	switch jsonKind(std) {
	case '[':
		var items []json.RawMessage
		if err := json.Unmarshal(std, &items); err != nil {
			return 0, nil, err
		}
		for i, item := range items {
			path := fmt.Sprintf("[%d]", i)
			if isPolicyGrant(item) {
				v.grant(path, item)
			} else {
				v.value(path, item)
			}
		}
	case '{':
		var top map[string]json.RawMessage
		if err := json.Unmarshal(std, &top); err != nil {
			return 0, nil, err
		}
		if isPolicy(top) {
			v.policy(top["grants"])
		} else {
			v.value("", std)
		}
	default:
		v.add("", "", "want a policy, an array of grants, or a rules object")
	}
	if !v.found {
		names := make([]string, 0, len(v.others))
		for name := range v.others {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			v.add(v.others[name], "", "no rules under %s: pass -cap-name %s to validate this capability", p.CapName(), name)
		}
	}
	return v.rules, v.problems, nil
}

// holdsRules reports whether capability values look like DNS rules.
func holdsRules(raw json.RawMessage) bool {
	var values []map[string]json.RawMessage
	if json.Unmarshal(raw, &values) != nil {
		return false
	}
	for _, value := range values {
		for key, rule := range value {
			if !strings.Contains(key, ".") {
				continue
			}
			var fields map[string]json.RawMessage
			if json.Unmarshal(rule, &fields) != nil {
				continue
			}
			for _, f := range []string{"dns", "translateid", "static", "ipnames", "nxdomain"} {
				if _, ok := fields[f]; ok {
					return true
				}
			}
		}
	}
	return false
}

func jsonKind(raw []byte) byte {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return 0
	}
	return raw[0]
}

func isPolicy(top map[string]json.RawMessage) bool {
	for _, key := range policyKeys {
		if raw, ok := top[key]; ok && jsonKind(raw) != '{' {
			return true
		}
		if raw, ok := top[key]; ok && key != "grants" && key != "acls" && !looksLikeRule(raw) {
			return true
		}
	}
	return false
}

func looksLikeRule(raw json.RawMessage) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return false
	}
	known := jsonFields(reflect.TypeFor[DNSGrant]())
	for name := range fields {
		if _, ok := known[name]; ok {
			return true
		}
	}
	return false
}

func isPolicyGrant(raw json.RawMessage) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return false
	}
	return jsonKind(fields["src"]) == '[' || jsonKind(fields["dst"]) == '['
}

type validator struct {
	parser   *Parser
	rules    int
	problems []Problem
	found    bool
	others   map[string]string
}

func (v *validator) add(path, rule, format string, args ...any) {
	v.problems = append(v.problems, Problem{Path: path, Rule: rule, Error: fmt.Sprintf(format, args...)})
}

func (v *validator) policy(raw json.RawMessage) {
	if raw == nil || jsonKind(raw) == 'n' {
		return
	}
	var list []json.RawMessage
	if err := json.Unmarshal(raw, &list); err != nil {
		v.add("grants", "", "want an array of grants")
		return
	}
	for i, g := range list {
		v.grant(fmt.Sprintf("grants[%d]", i), g)
	}
}

func (v *validator) grant(path string, raw json.RawMessage) {
	var g struct {
		App map[string]json.RawMessage `json:"app"`
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		v.add(path, "", "malformed grant: %v", err)
		return
	}
	name := v.parser.CapName()
	caps, ok := g.App[name]
	if !ok {
		for other, values := range g.App {
			if strings.HasSuffix(strings.ToLower(other), "/tsdnsproxy") || holdsRules(values) {
				if v.others == nil {
					v.others = map[string]string{}
				}
				if _, seen := v.others[other]; !seen {
					v.others[other] = fmt.Sprintf("%s.app[%q]", path, other)
				}
			}
		}
		return
	}
	v.found = true
	path = fmt.Sprintf("%s.app[%q]", path, name)
	var values []json.RawMessage
	if err := json.Unmarshal(caps, &values); err != nil {
		v.add(path, "", "want an array of grant values")
		return
	}
	for i, value := range values {
		v.value(fmt.Sprintf("%s[%d]", path, i), value)
	}
}

func (v *validator) value(path string, raw json.RawMessage) {
	if jsonKind(raw) != '{' {
		v.add(path, "", "want an object of rules")
		return
	}
	members, err := objectMembers(raw)
	if err != nil {
		v.add(path, "", "%v", err)
		return
	}
	seen := map[string]bool{}
	var zones []string
	for _, m := range members {
		v.rules++
		key := NormalizeDomain(m.key)
		if key == "" {
			v.add(path, "", "empty rule key")
			continue
		}
		if seen[key] {
			v.add(path, m.key, "duplicate rule for %s", key)
		}
		seen[key] = true
		if jsonKind(m.value) != '{' {
			v.add(path, m.key, "want an object")
			continue
		}
		var fieldErrs []string
		checkFields("", m.value, reflect.TypeFor[DNSGrant](), &fieldErrs)
		for _, e := range fieldErrs {
			v.add(path, m.key, "%s", e)
		}
		var rule DNSGrant
		if err := json.Unmarshal(m.value, &rule); err != nil {
			v.add(path, m.key, "%s", strings.TrimPrefix(err.Error(), "json: "))
			continue
		}
		if _, err := v.parser.validateRule(m.key, rule); err != nil {
			v.add(path, m.key, "%v", err)
			continue
		}
		if rule.IPNames != nil {
			zones = append(zones, key)
		}
	}
	sort.Strings(zones)
	for i := range zones {
		for j := i + 1; j < len(zones); j++ {
			if zones[i] != zones[j] && ipNamesNested(zones[i], zones[j]) {
				v.add(path, zones[j], "nested ipnames zones %s and %s", zones[i], zones[j])
			}
		}
	}
}

type member struct {
	key   string
	value json.RawMessage
}

// objectMembers returns the members of a JSON object in order, keeping duplicates.
func objectMembers(raw []byte) ([]member, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	var out []member
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := tok.(string)
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		out = append(out, member{key, value})
	}
	return out, nil
}

func jsonFields(t reflect.Type) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if f.IsExported() && name != "" && name != "-" {
			out[name] = f.Type
		}
	}
	return out
}

// checkFields reports unknown, miscased, duplicate and null fields of the
// object raw, descending into nested structs.
func checkFields(prefix string, raw []byte, t reflect.Type, errs *[]string) {
	members, err := objectMembers(raw)
	if err != nil {
		*errs = append(*errs, err.Error())
		return
	}
	known := jsonFields(t)
	seen := map[string]bool{}
	for _, m := range members {
		name := prefix + m.key
		if seen[m.key] {
			*errs = append(*errs, fmt.Sprintf("duplicate field %q", name))
			continue
		}
		seen[m.key] = true
		ft, ok := known[m.key]
		if !ok {
			msg := fmt.Sprintf("unknown field %q", name)
			for k := range known {
				if strings.EqualFold(k, m.key) {
					msg = fmt.Sprintf("field %q must be spelled %q", name, prefix+k)
				}
			}
			*errs = append(*errs, msg)
			continue
		}
		if jsonKind(m.value) == 'n' {
			*errs = append(*errs, fmt.Sprintf("field %q is null", name))
			continue
		}
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if ft.Kind() == reflect.Struct && jsonKind(m.value) == '{' {
			checkFields(name+".", m.value, ft, errs)
		}
	}
}
