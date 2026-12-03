package ui

import (
	"io/fs"
	"strings"
	"testing"
)

// The browser behavior behind these strings was checked by hand at 1440px.
// The test keeps the fixes from being undone.
func TestWebAssetsPeerAndQueryFixes(t *testing.T) {
	js, err := fs.ReadFile(web, "web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	css, err := fs.ReadFile(web, "web/app.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		what, file, text string
		want             bool
	}{
		{"Rules subtitle names grants", string(js), `"Effective rules from ACL grants and the rules file`, true},
		{"peer detail box is created on the first click", string(js), "const box = peerDetailBox();", true},
		{"Queries filter has its own state", string(js), `labeled("Peer", "q-peer", state.queryPeer)`, true},
		{"Queries filter never takes the internal peer id", string(js), `labeled("Peer", "q-peer", state.peer`, false},
		{"long query cells wrap", string(css), ".query-table td { overflow-wrap: anywhere; }", true},
	} {
		if got := strings.Contains(tc.file, tc.text); got != tc.want {
			t.Errorf("%s: contains %q = %v", tc.what, tc.text, got)
		}
	}
}
