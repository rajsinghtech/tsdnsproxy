package dns

import (
	"context"
	"fmt"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/client/tailscale/apitype"
)

func TestTranslateSOAHonorsCNAME(t *testing.T) {
	server, _ := optInServer(t, answerWith(
		optInCNAME("app.site.example.com.", "target.example.com."),
		optInA("target.example.com.", "192.0.2.10", 300),
	))
	server.TranslateSOA = true
	rr, ok := findSOA(optInAsk(t, server, optInQuery("app.site.example.com.", dnsmessage.TypeA)))
	if !ok || rr.Header.TTL != 60 {
		t.Fatalf("SOA ttl %d, want 60 from the CNAME", rr.Header.TTL)
	}
}

func TestRequireWhoisSkipsHostListeners(t *testing.T) {
	server, _ := optInServer(t, echoA)
	server.RequireWhois = true
	server.LocalClient = &mockLocalClient{whoisFunc: func(context.Context, string) (*apitype.WhoIsResponse, error) {
		return nil, fmt.Errorf("no whois")
	}}
	if _, err := server.getGrantsForSource(listenerContext(context.Background(), true), "100.64.0.2:53"); err == nil {
		t.Fatal("tailnet listener accepted a failed lookup")
	}
	if _, err := server.getGrantsForSource(listenerContext(context.Background(), false), "100.64.0.2:53"); err != nil {
		t.Fatalf("host listener: %v", err)
	}
}

func TestNormalizeQueriesDropsUnaskedOPT(t *testing.T) {
	server, _ := optInServer(t, func(ctx context.Context, q dnsmessage.Message, resp *dnsmessage.Message) error {
		resp.Additionals = q.Additionals
		return echoA(ctx, q, resp)
	})
	server.NormalizeQueries = true
	q := optInQuery("app.fwd.example.com.", dnsmessage.TypeA)
	if msg := optInAsk(t, server, q); hasOPT(msg) {
		t.Fatal("OPT sent to a client that sent none")
	}
	if msg := optInAsk(t, server, withOPT(t, q, 1232, false)); !hasOPT(msg) {
		t.Fatal("OPT missing for an EDNS client")
	}
}

func TestForwardTypesWithValidatedReplies(t *testing.T) {
	s := replyServer(func(q dnsmessage.Question, resp *dnsmessage.Message) {
		target := dnsmessage.MustNewName("host.example.com.")
		hdr := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("alias.example.com."), Type: q.Type, Class: q.Class, TTL: 30}
		stray := hdr
		stray.Name = dnsmessage.MustNewName("other.example.com.")
		resp.Answers = []dnsmessage.Resource{
			optInCNAME(q.Name.String(), "alias.example.com."),
			{Header: hdr, Body: &dnsmessage.SRVResource{Port: 443, Target: target}},
			{Header: stray, Body: &dnsmessage.SRVResource{Port: 80, Target: target}},
		}
	})
	s.ValidateReplies = true
	resp := resolveRule(t, s, `{"example.com": {"dns": ["192.0.2.53"], "translateid": 1, "forwardtypes": ["SRV"]}}`, "_svc.example.com.", dnsmessage.TypeSRV)
	if len(resp.Answers) != 1 || resp.Answers[0].Body.(*dnsmessage.SRVResource).Port != 443 {
		t.Fatalf("answers = %v", resp.Answers)
	}
}

func TestStrictFilterEmptiedByCIDRHasSOA(t *testing.T) {
	s := replyServer(func(q dnsmessage.Question, resp *dnsmessage.Message) {
		resp.Answers = []dnsmessage.Resource{zoneA(q, "198.51.100.5")}
	})
	rules := `{"example.com": {"dns": ["192.0.2.53"], "translateid": 1, "allowips": ["198.51.100.0/24"], "strictfilter": true}, "198.51.100.0/24": {"translateid": 0}}`
	resp := resolveRule(t, s, rules, "a.example.com.", dnsmessage.TypeA)
	if len(resp.Answers) != 0 || len(soaRecords(resp.Authorities)) != 1 {
		t.Fatalf("got %v %v", resp.Answers, resp.Authorities)
	}
}
