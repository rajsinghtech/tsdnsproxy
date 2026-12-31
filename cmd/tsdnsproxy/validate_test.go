package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestRunValidate(t *testing.T) {
	policy := `{"grants": [{"src": ["*"], "dst": ["*"], "app": {"example.com/cap/dns": [{"example.com": {"dns": ["192.0.2.53"], "translate_id": 1}}]}}]}`
	run := func(in string, args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := runValidate(args, func(string) string { return "" }, strings.NewReader(in), &out, &errb)
		return code, out.String(), errb.String()
	}
	if code, out, _ := run(`{"example.com": {"dns": ["192.0.2.53"]}}`, "-"); code != 0 || !strings.Contains(out, "1 rules valid") {
		t.Fatalf("valid: %d %q", code, out)
	}
	if code, _, errOut := run(policy, "-cap-name", "example.com/cap/dns", "-"); code != 1 || !strings.Contains(errOut, `"translate_id"`) {
		t.Fatalf("typo: %d %q", code, errOut)
	}
	code, out, _ := run(policy, "-json", "-cap-name=example.com/cap/dns", "-")
	var report validateReport
	if err := json.Unmarshal([]byte(out), &report); err != nil || code != 1 || report.Valid || len(report.Errors) != 1 || report.Errors[0].Rule != "example.com" {
		t.Fatalf("json: %d %q %v", code, out, err)
	}
	if code, _, _ := run("{", "-"); code != 1 {
		t.Fatalf("broken json: %d", code)
	}
	for _, args := range [][]string{nil, {"/nonexistent/rules.json"}, {"-cap-name=bad", "-"}, {"-nope"}} {
		if code, _, _ := run("{}", args...); code != 2 {
			t.Fatalf("%v: exit %d, want 2", args, code)
		}
	}
}
