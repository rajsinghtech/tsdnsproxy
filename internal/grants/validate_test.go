package grants

import (
	"os"
	"strings"
	"testing"
)

func TestValidateDocument(t *testing.T) {
	good := `{"example.com": {"dns": ["192.0.2.53"], "translateid": 1}}`
	typo := `{"example.com": {"dns": ["192.0.2.53"], "translate_id": 1}}`
	grant := func(v string) string {
		return `{"src": ["*"], "dst": ["tag:dns"], "app": {"` + DefaultCapName + `": [` + v + `], "example.com/cap/other": [{"x": 1}]}}`
	}
	for _, tc := range []struct {
		name, doc string
		rules     int
		want      string
	}{
		{"map", good, 1, ""},
		{"hujson", "// c\n{\"example.com\": {\"dns\": [\"192.0.2.53\"],},}", 1, ""},
		{"values", "[" + good + "," + good + "]", 2, ""},
		{"grants", "[" + grant(typo) + "]", 1, `[0].app["` + DefaultCapName + `"][0] rule example.com: unknown field "translate_id"`},
		{"policy", `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]},` + grant(typo) + `]}`, 1, `grants[1].app["` + DefaultCapName + `"][0] rule example.com`},
		{"policy without grants", `{"acls": [], "tagOwners": {}}`, 0, ""},
		{"miscased", `{"example.com": {"DNS": ["192.0.2.53"]}}`, 1, `must be spelled "dns"`},
		{"nested", `{"example.com": {"static": {"a": ["192.0.2.1"], "tll": 5}}}`, 1, `unknown field "static.tll"`},
		{"duplicate key", `{"example.com": {"nxdomain": true}, "Example.com.": {"nxdomain": true}}`, 2, "duplicate rule"},
		{"duplicate field", `{"example.com": {"nxdomain": true, "nxdomain": true}}`, 1, "duplicate field"},
		{"null field", `{"example.com": {"dns": ["192.0.2.53"], "translateid": null}}`, 1, "is null"},
		{"invalid", `{"example.com": {"static": {"a": ["PLACEHOLDER"]}}}`, 1, "PLACEHOLDER"},
		{"wrong type", `{"example.com": {"translateid": "1"}}`, 1, "rule example.com"},
		{"not object", `{"example.com": null}`, 1, "want an object"},
		{"scalar", `3`, 0, "want a policy"},
		{"nested ipnames", `{"example.com": {"ipnames": {"siteid": 1}}, "a.example.com": {"ipnames": {"siteid": 2}}}`, 2, "nested ipnames"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, problems, err := NewParser().ValidateDocument([]byte(tc.doc))
			if err != nil {
				t.Fatal(err)
			}
			var all []string
			for _, p := range problems {
				all = append(all, p.String())
			}
			got := strings.Join(all, "\n")
			if n != tc.rules {
				t.Errorf("rules = %d, want %d", n, tc.rules)
			}
			if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
				t.Errorf("problems = %q, want %q", got, tc.want)
			}
		})
	}
	if _, _, err := NewParser().ValidateDocument([]byte("{")); err == nil {
		t.Error("broken JSON accepted")
	}
}

func TestValidateExampleACL(t *testing.T) {
	data, err := os.ReadFile("../../example-acl.json")
	if err != nil {
		t.Fatal(err)
	}
	n, problems, err := NewParser().ValidateDocument(data)
	if err != nil || n == 0 || len(problems) > 0 {
		t.Fatalf("rules %d, problems %v, err %v", n, problems, err)
	}
}

func TestValidateReportsOtherCapName(t *testing.T) {
	doc := `{"grants": [{"src": ["*"], "dst": ["*"], "app": {"example.com/cap/tsdnsproxy": [{}]}}]}`
	_, problems, err := NewParser().ValidateDocument([]byte(doc))
	if err != nil || len(problems) != 1 || !strings.Contains(problems[0].Error, "-cap-name example.com/cap/tsdnsproxy") {
		t.Fatalf("problems %v, err %v", problems, err)
	}
}

func TestValidateOtherCapabilities(t *testing.T) {
	rule := `[{"example.com": {"dns": ["192.0.2.53"]}}]`
	doc := func(app string) []byte {
		return []byte(`{"grants": [{"src": ["*"], "dst": ["*"], "app": {` + app + `}}]}`)
	}
	if _, problems, _ := NewParser().ValidateDocument(doc(`"example.com/cap/dns": ` + rule)); len(problems) != 1 {
		t.Fatalf("custom name: %v", problems)
	}
	both := doc(`"` + DefaultCapName + `": ` + rule + `, "example.com/cap/tsdnsproxy": ` + rule)
	if n, problems, _ := NewParser().ValidateDocument(both); n != 1 || len(problems) != 0 {
		t.Fatalf("two capabilities: %d %v", n, problems)
	}
}
