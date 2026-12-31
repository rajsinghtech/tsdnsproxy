package ui

import (
	"io/fs"
	"strings"
	"testing"
)

// The status site is one page: status, Lookup, rules, and recent queries.
func TestWebAssetsAreOnePage(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		b, err := fs.ReadFile(web, "web/"+name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	html, js := read("index.html"), read("app.js")
	for _, want := range []string{`id="status"`, `id="lookup"`, `id="blocked"`, `id="rules"`, `id="peers"`, `id="queries"`} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html is missing %s", want)
		}
	}
	for _, gone := range []string{"data-tab", "Overview", "Backends", "Access"} {
		if strings.Contains(html, gone) {
			t.Errorf("index.html still has %q", gone)
		}
	}
	for _, gone := range []string{"/api/access", "location.hash", "innerHTML", "insertAdjacentHTML"} {
		if strings.Contains(js, gone) {
			t.Errorf("app.js still uses %q", gone)
		}
	}
	for _, want := range []string{"/api/config", "/api/queries", "/api/lookup", "/api/peers", "/api/blocked", "data.default_reason", "linkify(b.reason)", "identity(q.node, q.peer_ip, q.user, q.tags)", "identity(d.node, d.peer, d.user, d.tags)", "r.from", "p.summary"} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js does not call %s", want)
		}
	}
}
