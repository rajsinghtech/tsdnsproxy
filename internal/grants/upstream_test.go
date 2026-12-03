package grants

import (
	"testing"
	"time"
)

func TestParseRulesUpstreamPolicy(t *testing.T) {
	cfg, err := ParseRules([]byte(`{
		// homelab rewrite
		"example.ts.net": {"dns": ["10.0.0.53"], "rewrite": "example.internal", "timeout": "500ms", "retries": 2},
		"example.com": {"dns": ["10.0.0.53"], "translateid": 7, "timeout": "300ms", "zone": {"timeout": "1s"}},
		"example.internal": {"dns": ["10.0.0.53"]},
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if p := cfg["example.ts.net"].UpstreamPolicy(); p.Timeout != 500*time.Millisecond || p.Retries != 2 {
		t.Fatalf("rewrite policy = %+v", p)
	}
	if p := cfg["example.com"].UpstreamPolicy(); p.Timeout != 300*time.Millisecond || p.Retries != -1 {
		t.Fatalf("zone policy = %+v", p)
	}
	plain := cfg["example.internal"]
	if plain.HasUpstreamPolicy() {
		t.Fatal("plain rule reports a policy")
	}
	if p := plain.UpstreamPolicy(); p.Timeout != 0 || p.Retries != -1 {
		t.Fatalf("plain policy = %+v", p)
	}
}

func TestUpstreamPolicyRejected(t *testing.T) {
	cases := map[string]string{
		"bad timeout":   `{"example.internal": {"dns": ["10.0.0.53"], "timeout": "soon"}}`,
		"short timeout": `{"example.internal": {"dns": ["10.0.0.53"], "timeout": "10ms"}}`,
		"long timeout":  `{"example.internal": {"dns": ["10.0.0.53"], "timeout": "1m"}}`,
		"neg retries":   `{"example.internal": {"dns": ["10.0.0.53"], "retries": -1}}`,
		"many retries":  `{"example.internal": {"dns": ["10.0.0.53"], "retries": 6}}`,
		"static":        `{"app.example.internal": {"static": {"a": ["192.0.2.10"]}, "timeout": "1s"}}`,
		"ipnames":       `{"site.example.internal": {"ipnames": {"siteid": 1}, "retries": 1}}`,
		"cidr key":      `{"10.0.0.0/8": {"translateid": 1, "timeout": "1s"}}`,
		"policy only":   `{"example.internal": {"timeout": "1s"}}`,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseRules([]byte(doc)); err == nil {
				t.Fatal("rule was accepted")
			}
		})
	}
}

func TestCurrentCopiesRetries(t *testing.T) {
	cfg, err := ParseRules([]byte(`{"example.internal": {"dns": ["10.0.0.53"], "retries": 2}}`))
	if err != nil {
		t.Fatal(err)
	}
	cp := cloneGrantConfig(cfg)
	*cp["example.internal"].Retries = 5
	if *cfg["example.internal"].Retries != 2 {
		t.Fatal("clone shares retries")
	}
}
