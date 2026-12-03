package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
)

func TestAppendDNSServer(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{in: "10.0.0.53", want: "10.0.0.53:53"},
		{in: "10.0.0.53:5353", want: "10.0.0.53:5353"},
		{in: "2001:db8::53", want: "[2001:db8::53]:53"},
		{in: "[2001:db8::53]:5353", want: "[2001:db8::53]:5353"},
		{in: "  ", want: ""},
	}
	for _, tc := range tests {
		got := appendDNSServer(nil, tc.in)
		if tc.want == "" {
			if len(got) != 0 {
				t.Fatalf("%q -> %v", tc.in, got)
			}
			continue
		}
		if len(got) != 1 || got[0] != tc.want {
			t.Fatalf("%q -> %v, want %s", tc.in, got, tc.want)
		}
	}
}

func TestNeedsTailnetRoutes(t *testing.T) {
	no, err := needsTailnetRoutes([]string{"10.0.0.53:53", "direct://10.0.0.54:53"}, nil)
	if err != nil || no {
		t.Fatalf("bare default = %v %v", no, err)
	}
	yes, err := needsTailnetRoutes([]string{"10.0.0.53:53", "tailnet://10.0.0.53:53"}, nil)
	if err != nil || !yes {
		t.Fatalf("prefix = %v %v", yes, err)
	}

	path := filepath.Join(t.TempDir(), "rules.json")
	body := `{
	  "example.internal": {
	    "dns": ["tailnet://10.0.0.53:53"],
	    "translateid": 1
	  }
	}`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	rules, err := grants.OpenRulesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	yes, err = needsTailnetRoutes([]string{"10.0.0.53:53"}, rules)
	if err != nil || !yes {
		t.Fatalf("rules file = %v %v", yes, err)
	}

	barePath := filepath.Join(t.TempDir(), "bare.json")
	bareBody := `{
	  "example.internal": {
	    "dns": ["10.0.0.53:53"],
	    "translateid": 1
	  }
	}`
	if err := os.WriteFile(barePath, []byte(bareBody), 0o644); err != nil {
		t.Fatal(err)
	}
	bareRules, err := grants.OpenRulesFile(barePath)
	if err != nil {
		t.Fatal(err)
	}
	no, err = needsTailnetRoutes([]string{"10.0.0.53:53"}, bareRules)
	if err != nil || no {
		t.Fatalf("bare rules = %v %v", no, err)
	}
	if _, err := needsTailnetRoutes([]string{"ftp://10.0.0.53:53"}, nil); err == nil {
		t.Fatal("expected bad scheme error")
	}
}
