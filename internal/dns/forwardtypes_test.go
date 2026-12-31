package dns

import (
	"testing"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
	"golang.org/x/net/dns/dnsmessage"
)

func TestForwardTypes(t *testing.T) {
	var asked []dnsmessage.Question
	s := replyServer(func(q dnsmessage.Question, resp *dnsmessage.Message) {
		asked = append(asked, q)
		hdr := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("alias.example.net."), Type: q.Type, Class: q.Class, TTL: 30}
		target := dnsmessage.MustNewName("host.example.com.")
		switch q.Type {
		case dnsmessage.TypeSRV:
			resp.Answers = append(resp.Answers, dnsmessage.Resource{Header: hdr, Body: &dnsmessage.SRVResource{Port: 443, Target: target}})
		case dnsmessage.TypeMX:
			resp.Answers = append(resp.Answers, dnsmessage.Resource{Header: hdr, Body: &dnsmessage.MXResource{MX: target}})
		}
		resp.Answers = append(resp.Answers, zoneA(q, "198.51.100.1"))
		resp.Authorities = append(strictSOA("example.com"), zoneA(q, "198.51.100.2"))
		resp.Additionals = []dnsmessage.Resource{zoneA(q, "198.51.100.3")}
	})
	rules := `{"example.com": {"dns": ["192.0.2.53"], "translateid": 1, "rewrite": "example.org", "forwardtypes": ["SRV", "txt", "MX"]}}`
	for _, qt := range []dnsmessage.Type{dnsmessage.TypeSRV, dnsmessage.TypeMX} {
		resp := resolveRule(t, s, rules, "_svc.example.com.", qt)
		if len(resp.Answers) != 1 || resp.Answers[0].Header.Type != qt || resp.Answers[0].Header.Name.String() != "_svc.example.com." {
			t.Fatalf("%v answers = %v", qt, resp.Answers)
		}
		if len(resp.Additionals)+len(resp.Authorities) != 0 {
			t.Fatalf("%v leaked records", qt)
		}
	}
	if asked[0].Type != dnsmessage.TypeSRV || asked[0].Name.String() != "_svc.example.org." {
		t.Fatalf("asked %v", asked[0])
	}
	resp := resolveRule(t, s, rules, "example.com.", dnsmessage.TypeTXT)
	if len(resp.Answers) != 0 || len(resp.Authorities) != 1 || len(resp.Additionals) != 0 {
		t.Fatalf("empty TXT = %+v", resp)
	}
	n := len(asked)
	for _, qt := range []dnsmessage.Type{dnsmessage.TypeHTTPS, dnsmessage.TypeSVCB, dnsmessage.TypeALL, dnsmessage.TypeNS} {
		if resp := resolveRule(t, s, rules, "example.com.", qt); len(resp.Answers) != 0 {
			t.Fatalf("%v answered", qt)
		}
	}
	resolveRule(t, s, `{"example.com": {"dns": ["192.0.2.53"], "translateid": 1}}`, "example.com.", dnsmessage.TypeSRV)
	if len(asked) != n {
		t.Fatal("suppressed type reached upstream")
	}
	for _, doc := range []string{
		`{"example.com": {"dns": ["192.0.2.53"], "translateid": 1, "forwardtypes": ["HTTPS"]}}`,
		`{"example.com": {"dns": ["192.0.2.53"], "forwardtypes": ["SRV"]}}`,
		`{"example.com": {"dns": ["192.0.2.53"], "translateid": 1, "zone": {}, "forwardtypes": ["SRV"]}}`,
		`{"example.com": {"nxdomain": true, "forwardtypes": ["SRV"]}}`,
	} {
		if _, err := grants.ParseRules([]byte(doc)); err == nil {
			t.Errorf("%s accepted", doc)
		}
	}
}
