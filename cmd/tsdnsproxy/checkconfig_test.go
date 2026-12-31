package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckUnknownEnv(t *testing.T) {
	env := []string{"TSDNSPROXY_UNMATCHD=refuse"}
	if err := checkUnknownEnv("warn", env); err != nil {
		t.Fatal(err)
	}
	if err := checkUnknownEnv("reject", env); err == nil || !strings.Contains(err.Error(), "TSDNSPROXY_UNMATCHD") {
		t.Fatalf("reject: %v", err)
	}
}

func TestRunCheckConfig(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(bad, []byte(`{"example.com": {"nope": 1}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	getenv := func(k string) string {
		if k == "TS_AUTHKEY" {
			return "tskey-test"
		}
		return ""
	}
	for _, tc := range []struct {
		args []string
		env  []string
		want int
	}{
		{nil, []string{"TSDNSPROXY_UNMATCHED=refuse"}, 0},
		{nil, []string{"TSDNSPROXY_UNMATCHD=refuse"}, 1},
		{[]string{"-unmatched=drop"}, nil, 1},
		{[]string{"-rules-file", bad}, nil, 1},
		{[]string{"-override-dns=foo://192.0.2.1"}, nil, 1},
		{[]string{"-override-dns=192.0.2.1"}, nil, 0},
		{[]string{"-help"}, nil, 0},
	} {
		var out, errb bytes.Buffer
		if got := runCheckConfig(tc.args, getenv, tc.env, &out, &errb); got != tc.want {
			t.Errorf("%v %v: exit %d, want %d: %s", tc.args, tc.env, got, tc.want, errb.String())
		}
	}
}
