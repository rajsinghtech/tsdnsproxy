package grants

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/tailscale/hujson"
)

// The shipped examples must load under the same strict rules as a real
// rules file, so a typo in them fails here instead of on a user's node.

func TestK8sRulesExampleParses(t *testing.T) {
	data, err := os.ReadFile("../../k8s/deployment.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc []string
	in := false
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "rules.json: |" {
			in = true
			continue
		}
		if in {
			if !strings.HasPrefix(line, "    ") {
				break
			}
			doc = append(doc, line)
		}
	}
	if len(doc) == 0 {
		t.Fatal("no rules.json in k8s/deployment.yaml")
	}
	if _, err := ParseRules([]byte(strings.Join(doc, "\n"))); err != nil {
		t.Fatalf("k8s rules.json: %v", err)
	}
}

func TestExampleACLGrantsParse(t *testing.T) {
	data, err := os.ReadFile("../../example-acl.json")
	if err != nil {
		t.Fatal(err)
	}
	std, err := hujson.Standardize(data)
	if err != nil {
		t.Fatal(err)
	}
	var acl struct {
		Grants []struct {
			App map[string][]json.RawMessage `json:"app"`
		} `json:"grants"`
	}
	if err := json.Unmarshal(std, &acl); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, g := range acl.Grants {
		for _, value := range g.App["example.com/cap/dns"] {
			n++
			if _, err := ParseRules(value); err != nil {
				t.Errorf("grant value %d: %v", n, err)
			}
		}
	}
	if n == 0 {
		t.Fatal("example-acl.json has no example.com/cap/dns grant")
	}
}
