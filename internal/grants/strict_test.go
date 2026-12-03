package grants

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"tailscale.com/tailcfg"
)

// captureWarnings sends the default logger to a buffer for the test.
func captureWarnings(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func parseGrantJSON(t *testing.T, raw string) []GrantConfig {
	t.Helper()
	cfgs, err := NewParser().ParseGrants(tailcfg.PeerCapMap{
		DefaultCapName: {tailcfg.RawMessage(raw)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return cfgs
}

func TestParseGrantsDropsOnlyTheBadKey(t *testing.T) {
	logs := captureWarnings(t)
	cfgs := parseGrantJSON(t, `{
		"example.internal": {"dns": ["10.0.0.53:53"]},
		"bad.example.internal": {"dns": ["10.0.0.53:53"], "translateid": 70000},
		"typed.example.internal": {"dns": "10.0.0.53:53"},
		"10.0.0.0/8": {"translateid": 2}
	}`)
	if len(cfgs) != 1 {
		t.Fatalf("grants = %d, want 1", len(cfgs))
	}
	for _, key := range []string{"example.internal", "10.0.0.0/8"} {
		if _, ok := cfgs[0][key]; !ok {
			t.Errorf("valid rule %s was dropped: %v", key, cfgs[0])
		}
	}
	for _, key := range []string{"bad.example.internal", "typed.example.internal"} {
		if _, ok := cfgs[0][key]; ok {
			t.Errorf("invalid rule %s was kept", key)
		}
		if !strings.Contains(logs.String(), "rule="+key) {
			t.Errorf("no warning names %s:\n%s", key, logs)
		}
	}
}

func TestParseGrantsAllBadKeysGiveNoGrant(t *testing.T) {
	captureWarnings(t)
	if cfgs := parseGrantJSON(t, `{"bad.example.internal": {"translateid": 1}}`); len(cfgs) != 0 {
		t.Fatalf("grants = %v, want none", cfgs)
	}
}

func TestParseGrantsWarnsOnUnknownField(t *testing.T) {
	logs := captureWarnings(t)
	cfgs := parseGrantJSON(t, `{
		"example.internal": {"dns": ["10.0.0.53:53"], "translateId": 1, "rewite": "example.com"},
		"app.example.com": {"static": {"a": ["192.0.2.10"], "ttll": 60}}
	}`)
	if len(cfgs) != 1 || len(cfgs[0]) != 2 {
		t.Fatalf("grants = %v", cfgs)
	}
	if cfgs[0]["example.internal"].TranslateID == nil {
		t.Fatal("case-insensitive field translateId was not read")
	}
	out := logs.String()
	for _, want := range []string{`unknown field \"rewite\"`, `unknown field \"ttll\"`, "rule=example.internal", "rule=app.example.com"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in:\n%s", want, out)
		}
	}
}

func TestParseRulesRejectsUnknownField(t *testing.T) {
	for _, tc := range []struct {
		doc  string
		want string
	}{
		{`{"example.internal": {"dns": ["10.0.0.53:53"], "dnss": ["10.0.0.54:53"]}}`, `rule example.internal: unknown field "dnss"`},
		{`{"app.example.com": {"static": {"a": ["192.0.2.10"], "ttll": 60}}}`, `rule app.example.com: unknown field "ttll"`},
		{`{"example.internal": {"dns": ["10.0.0.53:53"], "translateid": 1, "zone": {"fallbak": []}}}`, `rule example.internal: unknown field "fallbak"`},
	} {
		_, err := ParseRules([]byte(tc.doc))
		if err == nil || err.Error() != tc.want {
			t.Errorf("ParseRules(%s) = %v, want %s", tc.doc, err, tc.want)
		}
	}
}

func TestCIDRKeyWarnsOnDNSAndRewrite(t *testing.T) {
	logs := captureWarnings(t)
	if _, err := ParseRules([]byte(`{
		"example.internal": {"dns": ["10.0.0.53:53"], "translateid": 1},
		"10.1.0.0/16": {"translateid": 2, "dns": ["10.0.0.54:53"]},
		"10.2.0.0/16": {"translateid": 3, "rewrite": "example.com"},
		"10.3.0.0/16": {"translateid": 4}
	}`)); err != nil {
		t.Fatal(err)
	}
	out := logs.String()
	for _, key := range []string{"10.1.0.0/16", "10.2.0.0/16"} {
		if !strings.Contains(out, "rule="+key) {
			t.Errorf("no warning for %s:\n%s", key, out)
		}
	}
	if strings.Contains(out, "10.3.0.0/16") {
		t.Errorf("warned about a clean CIDR key:\n%s", out)
	}
}
