package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/tsnet"
)

// rawCapMarker is an unknown field planted in alice's grant. Grant parsing
// ignores it, so it only appears where the raw capmap JSON is shown.
const rawCapMarker = "e2e-rawcap-marker-7f3a"

func (r *run) markedGrant() string {
	return fmt.Sprintf(`{"grant.example": {"dns": ["direct://%s"], "note": %q}}`, r.ups["grant"].Addr, rawCapMarker)
}

type identity struct {
	host, node, ip, login string
	tags                  []string
}

func identityOf(s *tsnet.Server, host string, tn *Tailnet) identity {
	id := identity{host: host}
	lc, err := s.LocalClient()
	if err != nil {
		return id
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := lc.Status(ctx)
	if err != nil || st.Self == nil {
		return id
	}
	id.node = strings.TrimSuffix(st.Self.DNSName, ".")
	if len(st.Self.TailscaleIPs) > 0 {
		id.ip = st.Self.TailscaleIPs[0].String()
	}
	if st.Self.Tags != nil {
		id.tags = st.Self.Tags.AsSlice()
	}
	if u, ok := st.User[st.Self.UserID]; ok {
		id.login = u.LoginName
	}
	return id
}

// apiPaths lists the JSON endpoints the page uses, read from app.js, plus
// the Peers paths the amended page is expected to add.
func apiPaths(c *http.Client, base string) []string {
	set := map[string]bool{"/api/config": true, "/api/queries": true, "/api/peers": true}
	if code, js := HTTPGet(c, base+"/assets/app.js", nil); code == 200 {
		for _, m := range regexp.MustCompile(`["'\x60](/api/[a-z_/-]+)`).FindAllStringSubmatch(js, -1) {
			if !strings.HasSuffix(m[1], "/") && m[1] != "/api/lookup" {
				set[m[1]] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

type view struct {
	codes map[string]int
	body  string // all 200 bodies, concatenated
	objs  []map[string]any
}

func fetchView(c *http.Client, base string, paths []string, hdr map[string]string) view {
	v := view{codes: map[string]int{}}
	for _, p := range paths {
		code, body := HTTPGet(c, base+p, hdr)
		v.codes[p] = code
		if code != 200 {
			continue
		}
		v.body += body + "\n"
		var doc any
		if json.Unmarshal([]byte(body), &doc) == nil {
			walk(doc, func(m map[string]any) { v.objs = append(v.objs, m) })
		}
	}
	return v
}

func walk(x any, f func(map[string]any)) {
	switch t := x.(type) {
	case map[string]any:
		f(t)
		for _, v := range t {
			walk(v, f)
		}
	case []any:
		for _, v := range t {
			walk(v, f)
		}
	}
}

// queryRows keeps the objects that are query log rows.
func queryRows(objs []map[string]any) []map[string]any {
	var out []map[string]any
	for _, m := range objs {
		if _, ok := m["rcode"]; ok {
			out = append(out, m)
		}
	}
	return out
}

// objsWith returns the objects that have a string field equal to one of vals,
// ignoring a trailing dot.
func objsWith(objs []map[string]any, vals ...string) []map[string]any {
	var out []map[string]any
	for _, m := range objs {
		for _, fv := range m {
			s, ok := fv.(string)
			if !ok {
				continue
			}
			for _, v := range vals {
				if strings.TrimSuffix(s, ".") == strings.TrimSuffix(v, ".") {
					out = append(out, m)
					goto next
				}
			}
		}
	next:
	}
	return out
}

func full(m map[string]any) string {
	b, _ := json.Marshal(m)
	return string(b)
}

func compact(m map[string]any) string {
	s := full(m)
	if len(s) > 400 {
		s = s[:400]
	}
	return s
}

// uiViewChecks covers the amended one-page UI: sender identity on query
// rows, the Peers view with raw capmap JSON, viewer and auditor scope, and
// the source of grant-sourced rules.
func (r *run) uiViewChecks(clients map[string]*tsnet.Server, v4, dns4 string) {
	alice, carol, tagged := clients["alice"], clients["carol"], clients["uiproxy"]
	aid := identityOf(alice, "alice", r.tn)
	tid := identityOf(tagged, "uiproxy", r.tn)
	stamp := time.Now().UnixNano() % 1000000
	aliceName := fmt.Sprintf("who-%d.grant.example.", stamp)
	taggedName := fmt.Sprintf("who-%d.tagged.example.", stamp)
	Query(alice.Dial, "udp", dns4, aliceName, dnsmessage.TypeA, 8*time.Second)
	Query(tagged.Dial, "udp", dns4, taggedName, dnsmessage.TypeA, 8*time.Second)
	time.Sleep(500 * time.Millisecond)

	base := "http://" + v4
	paths := apiPaths(alice.HTTPClient(), base)
	r.note("UI JSON endpoints probed: %v", paths)
	aud := fetchView(alice.HTTPClient(), base, paths, nil)
	vw := fetchView(carol.HTTPClient(), base, paths, nil)
	r.note("auditor status codes %v; viewer status codes %v", aud.codes, vw.codes)

	// Q1, Q2: identity on query rows, as seen by an auditor.
	rows := queryRows(objsWith(aud.objs, aliceName))
	got := "no query row for " + aliceName
	pass := false
	if len(rows) > 0 {
		row := full(rows[0])
		pass = strings.Contains(row, aid.ip) && aid.node != "" && strings.Contains(row, aid.node) && aid.login != "" && strings.Contains(row, aid.login)
		got = compact(rows[0])
	}
	r.rec("ui-view", "Q1", "query row from a user-owned node names its node, Tailscale IP and user login",
		fmt.Sprintf("node %s, ip %s, login %s", aid.node, aid.ip, aid.login), got, pass)
	rows = queryRows(objsWith(aud.objs, taggedName))
	got, pass = "no query row for "+taggedName, false
	if len(rows) > 0 {
		row := full(rows[0])
		pass = strings.Contains(row, tid.ip) && tid.node != "" && strings.Contains(row, tid.node) && strings.Contains(row, "tag:proxy")
		got = compact(rows[0])
	}
	r.rec("ui-view", "Q2", "query row from a tagged node names its node, Tailscale IP and tags",
		fmt.Sprintf("node %s, ip %s, tags %v", tid.node, tid.ip, tid.tags), got, pass)

	// A1, A2: auditors see the Peers view with raw capmap JSON.
	r.rec("ui-view", "A1", "auditor sees the raw capmap JSON under -cap-name",
		"marker "+rawCapMarker+" present", fmt.Sprint(strings.Contains(aud.body, rawCapMarker)), strings.Contains(aud.body, rawCapMarker))
	var peerRows []map[string]any
	hasGrant := false
	for _, m := range objsWith(aud.objs, aid.ip, aid.node) {
		if _, isQuery := m["rcode"]; isQuery {
			continue
		}
		peerRows = append(peerRows, m)
		if strings.Contains(full(m), "grant.example") {
			hasGrant = true
		}
	}
	r.rec("ui-view", "A2", "auditor's Peers view lists alice with her grant rules", "a peer entry for alice naming grant.example",
		fmt.Sprintf("%d entries naming alice, grant rule listed=%v", len(peerRows), hasGrant), hasGrant)

	// GS1: grant-sourced rule rows name their source.
	ruleRows := objsWith(aud.objs, "grant.example")
	got, pass = "no rule row for grant.example", false
	for _, m := range ruleRows {
		if _, isRule := m["kind"]; !isRule {
			continue
		}
		row := full(m)
		got = compact(m)
		if (aid.node != "" && strings.Contains(row, aid.node)) || strings.Contains(row, aid.ip) || strings.Contains(row, aid.login) {
			pass = true
			break
		}
	}
	r.rec("ui-view", "GS1", "grant-sourced rule row names the peer or grant it came from",
		"rule grant.example names "+aid.node+" or "+aid.ip, got, pass)

	// V1 to V3: viewer scope.
	var keyed []string
	for _, k := range []string{"example.internal", "zone.example", "corp.example", "static.example"} {
		for _, m := range objsWith(vw.objs, k) {
			d, _ := m["domain"].(string)
			if d == "" {
				d, _ = m["key"].(string)
			}
			if strings.TrimSuffix(d, ".") != k {
				continue
			}
			if kind, _ := m["kind"].(string); kind != "" {
				keyed = append(keyed, k+"="+kind)
				break
			}
		}
	}
	want := "example.internal=4via6, zone.example=zone, corp.example=rewrite, static.example=static"
	r.rec("ui-view", "V1", "viewer sees rule keys and kinds", want, strings.Join(keyed, ", "), strings.Join(keyed, ", ") == want)
	r.rec("ui-view", "V2", "viewer does not see raw capmap JSON", "marker absent",
		fmt.Sprint(strings.Contains(vw.body, rawCapMarker)), !strings.Contains(vw.body, rawCapMarker))
	leaked := []string{}
	for _, n := range []string{aliceName, taggedName} {
		if strings.Contains(vw.body, strings.TrimSuffix(n, ".")) {
			leaked = append(leaked, n)
		}
	}
	r.rec("ui-view", "V3", "viewer does not see other peers' query names", "none of alice's or uiproxy's names",
		fmt.Sprintf("leaked=%v (viewer codes %v)", leaked, vw.codes), len(leaked) == 0)
	if code, html := HTTPGet(carol.HTTPClient(), base+"/", nil); code == 200 {
		r.rec("ui-view", "V4", "viewer's HTML page holds no raw capmap JSON or other peers' names", "none",
			fmt.Sprint(strings.Contains(html, rawCapMarker) || strings.Contains(html, strings.TrimSuffix(aliceName, "."))),
			!strings.Contains(html, rawCapMarker) && !strings.Contains(html, strings.TrimSuffix(aliceName, ".")))
	}
}
