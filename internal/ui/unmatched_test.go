package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func fixedClock(start time.Time) (func() time.Time, func(time.Duration)) {
	var mu sync.Mutex
	now := start
	return func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}, func(d time.Duration) {
			mu.Lock()
			now = now.Add(d)
			mu.Unlock()
		}
}

func TestUnmatchedTrackerCounts(t *testing.T) {
	tr := NewUnmatchedTracker(16)
	clock, advance := fixedClock(time.Unix(1_700_000_000, 0))
	tr.now = clock
	tr.Record("Foo.Example.Com.", "example.com", "A", "NXDOMAIN", "100.64.0.1", "a.example.ts.net")
	advance(time.Second)
	tr.Record("foo.example.com", "example.com", "AAAA", "NXDOMAIN", "100.64.0.2", "")
	advance(time.Second)
	tr.Record("foo.example.com.", "example.com", "A", "SERVFAIL", "100.64.0.1", "a.example.ts.net")
	tr.Record("bar.example.com.", "example.com", "A", "NOERROR", "100.64.0.3", "")
	tr.Record("wpad.", "single_label", "A", "NXDOMAIN", "", "")

	r := tr.Report()
	if r.Tracked != 3 || r.Limit != 16 || r.Evicted != 0 {
		t.Fatalf("report header %+v", r)
	}
	foo := r.Names[0]
	if foo.Name != "foo.example.com" || foo.Suffix != "example.com" {
		t.Fatalf("top name %+v", foo)
	}
	if foo.Total != 3 || foo.NXDomain != 2 || foo.ServFail != 1 {
		t.Fatalf("foo counts %+v", foo)
	}
	if foo.QTypes["A"] != 2 || foo.QTypes["AAAA"] != 1 {
		t.Fatalf("foo qtypes %v", foo.QTypes)
	}
	if !foo.LastSeen.Equal(clock()) {
		t.Fatalf("foo last seen %v, want %v", foo.LastSeen, clock())
	}
	// Most recent caller first, one entry per address.
	wantCallers := []UnmatchedCaller{{IP: "100.64.0.1", Identity: "a.example.ts.net"}, {IP: "100.64.0.2"}}
	if fmt.Sprint(foo.Callers) != fmt.Sprint(wantCallers) {
		t.Fatalf("callers %v, want %v", foo.Callers, wantCallers)
	}
	if len(r.Suffixes) != 2 {
		t.Fatalf("suffixes %+v", r.Suffixes)
	}
	top := r.Suffixes[0]
	if top.Name != "" || top.Suffix != "example.com" || top.Total != 4 || top.NXDomain != 2 || top.ServFail != 1 {
		t.Fatalf("suffix %+v", top)
	}
	if len(top.Callers) != 3 {
		t.Fatalf("suffix callers %v", top.Callers)
	}
	wpad := r.Names[2]
	if wpad.Name != "wpad" || len(wpad.Callers) != 0 {
		t.Fatalf("wpad %+v", wpad)
	}
}

func TestUnmatchedTrackerCallerLimit(t *testing.T) {
	tr := NewUnmatchedTracker(4)
	for i := range 9 {
		tr.Record("a.example.com.", "example.com", "A", "NXDOMAIN", fmt.Sprintf("100.64.0.%d", i), "")
	}
	callers := tr.Report().Names[0].Callers
	if len(callers) != unmatchedCallers {
		t.Fatalf("callers = %d, want %d", len(callers), unmatchedCallers)
	}
	if callers[0].IP != "100.64.0.8" || callers[4].IP != "100.64.0.4" {
		t.Fatalf("callers not most recent first: %v", callers)
	}
}

func TestUnmatchedTrackerQTypeLimit(t *testing.T) {
	tr := NewUnmatchedTracker(4)
	for i := range unmatchedQTypes + 5 {
		tr.Record("a.example.com.", "example.com", fmt.Sprintf("TYPE%d", i), "NOERROR", "", "")
	}
	q := tr.Report().Names[0].QTypes
	if len(q) != unmatchedQTypes+1 || q["OTHER"] != 5 {
		t.Fatalf("qtypes %v", q)
	}
}

func TestUnmatchedTrackerEvictsLeastHit(t *testing.T) {
	tr := NewUnmatchedTracker(3)
	clock, advance := fixedClock(time.Unix(1_700_000_000, 0))
	tr.now = clock
	for range 5 {
		tr.Record("hot.example.com.", "example.com", "A", "NXDOMAIN", "", "")
	}
	for range 2 {
		tr.Record("warm.example.com.", "example.com", "A", "NXDOMAIN", "", "")
	}
	tr.Record("old.example.com.", "example.com", "A", "NXDOMAIN", "", "")
	advance(time.Second)
	for i := range 20 {
		advance(time.Millisecond)
		tr.Record(fmt.Sprintf("once%d.example.net.", i), "example.net", "A", "NXDOMAIN", "", "")
	}
	r := tr.Report()
	if r.Tracked != 3 {
		t.Fatalf("tracked %d, want 3", r.Tracked)
	}
	if r.Evicted != 20 {
		t.Fatalf("evicted %d, want 20", r.Evicted)
	}
	names := []string{r.Names[0].Name, r.Names[1].Name, r.Names[2].Name}
	if names[0] != "hot.example.com" || names[1] != "warm.example.com" || names[2] != "once19.example.net" {
		t.Fatalf("kept %v", names)
	}
	if r.Names[0].Total != 5 {
		t.Fatalf("hot total %d", r.Names[0].Total)
	}
}

func TestUnmatchedTrackerSuffixLimit(t *testing.T) {
	tr := NewUnmatchedTracker(2)
	tr.Record("a.example.com.", "example.com", "A", "NXDOMAIN", "", "")
	tr.Record("a.example.com.", "example.com", "A", "NXDOMAIN", "", "")
	tr.Record("a.example.net.", "example.net", "A", "NXDOMAIN", "", "")
	tr.Record("a.example.org.", "example.org", "A", "NXDOMAIN", "", "")
	r := tr.Report()
	if len(r.Suffixes) != 2 || r.Suffixes[0].Suffix != "example.com" || r.Suffixes[1].Suffix != "example.org" {
		t.Fatalf("suffixes %+v", r.Suffixes)
	}
}

func TestUnmatchedTrackerTopN(t *testing.T) {
	tr := NewUnmatchedTracker(1000)
	for i := range 150 {
		for range i + 1 {
			tr.Record(fmt.Sprintf("h.n%d.example.com.", i), fmt.Sprintf("n%d.example.com", i), "A", "NXDOMAIN", "", "")
		}
	}
	r := tr.Report()
	if len(r.Names) != unmatchedNames || len(r.Suffixes) != unmatchedSuffixes {
		t.Fatalf("names %d suffixes %d", len(r.Names), len(r.Suffixes))
	}
	if r.Names[0].Name != "h.n149.example.com" || r.Names[0].Total != 150 || r.Names[99].Total != 51 {
		t.Fatalf("order %s %d ... %d", r.Names[0].Name, r.Names[0].Total, r.Names[99].Total)
	}
	if r.Tracked != 150 {
		t.Fatalf("tracked %d", r.Tracked)
	}
}

func TestUnmatchedTrackerReportIsACopy(t *testing.T) {
	tr := NewUnmatchedTracker(4)
	tr.Record("a.example.com.", "example.com", "A", "NXDOMAIN", "100.64.0.1", "")
	r := tr.Report()
	r.Names[0].QTypes["A"] = 99
	r.Names[0].Callers[0].IP = "changed"
	again := tr.Report().Names[0]
	if again.QTypes["A"] != 1 || again.Callers[0].IP != "100.64.0.1" {
		t.Fatalf("report shares state: %+v", again)
	}
}

func TestUnmatchedTrackerNil(t *testing.T) {
	if NewUnmatchedTracker(0) != nil {
		t.Fatal("zero limit returned a tracker")
	}
	var tr *UnmatchedTracker
	tr.Record("a.example.com.", "example.com", "A", "NXDOMAIN", "", "")
	r := tr.Report()
	if r.Names == nil || r.Suffixes == nil || len(r.Names) != 0 {
		t.Fatalf("nil report %+v", r)
	}
}

func TestUnmatchedTrackerConcurrent(t *testing.T) {
	tr := NewUnmatchedTracker(32)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				tr.Record(fmt.Sprintf("h%d.z%d.example.com.", i%50, g), fmt.Sprintf("z%d.example.com", g), "A", "NXDOMAIN", fmt.Sprintf("100.64.0.%d", g), "")
				if i%20 == 0 {
					tr.Report()
				}
			}
		}()
	}
	wg.Wait()
	r := tr.Report()
	if r.Tracked > 32 || len(r.Suffixes) != 8 {
		t.Fatalf("tracked %d suffixes %d", r.Tracked, len(r.Suffixes))
	}
	var total uint64
	for _, s := range r.Suffixes {
		total += s.Total
	}
	if total != 8*200 {
		t.Fatalf("suffix total %d, want %d", total, 8*200)
	}
}

func TestUnmatchedAPI(t *testing.T) {
	tr := NewUnmatchedTracker(8)
	tr.Record("tskey-auth-secret.example.com.", "example.com", "A", "NXDOMAIN", "100.64.0.7", "a.example.ts.net")
	tr.Record("db.example.com.", "example.com", "AAAA", "SERVFAIL", "100.64.0.8", "")
	srv := &Server{
		Viewers:   []string{"example.com/cap/dns"},
		Auditors:  []string{"example.com/cap/dns/audit"},
		Unmatched: tr,
		WhoIs: func(_ context.Context, ip string) (*Caller, error) {
			switch ip {
			case "192.0.2.1":
				return &Caller{Caps: []string{"example.com/cap/dns/audit"}, Login: "alice@example.com"}, nil
			case "192.0.2.2":
				return &Caller{Caps: []string{"example.com/cap/dns"}, Login: "bob@example.com"}, nil
			default:
				return nil, errDenied
			}
		},
	}
	h := srv.Handler()
	if res := call(h, "192.0.2.9:9", "/api/unmatched"); res.Code != http.StatusForbidden {
		t.Fatalf("unknown peer %d", res.Code)
	}
	if res := call(h, "192.0.2.2:9", "/api/unmatched"); res.Code != http.StatusForbidden {
		t.Fatalf("viewer without audit %d", res.Code)
	}
	res := call(h, "192.0.2.1:9", "/api/unmatched")
	if res.Code != http.StatusOK {
		t.Fatalf("auditor %d %s", res.Code, res.Body.String())
	}
	if strings.Contains(res.Body.String(), "tskey-auth-secret") {
		t.Fatalf("unmatched leaked a key: %s", res.Body.String())
	}
	var body struct {
		Enabled  bool            `json:"enabled"`
		Names    []UnmatchedStat `json:"names"`
		Suffixes []UnmatchedStat `json:"suffixes"`
		Tracked  int             `json:"tracked"`
		Limit    int             `json:"limit"`
		Viewer   Viewer          `json:"viewer"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !body.Enabled || body.Tracked != 2 || body.Limit != 8 || len(body.Names) != 2 || len(body.Suffixes) != 1 {
		t.Fatalf("body %+v", body)
	}
	if body.Suffixes[0].Suffix != "example.com" || body.Suffixes[0].Total != 2 {
		t.Fatalf("suffix %+v", body.Suffixes[0])
	}
	if body.Viewer.Login != "alice@example.com" {
		t.Fatalf("viewer %+v", body.Viewer)
	}
	for _, key := range []string{`"last_seen"`, `"qtypes"`, `"callers"`, `"nxdomain"`, `"servfail"`} {
		if !strings.Contains(res.Body.String(), key) {
			t.Fatalf("missing %s in %s", key, res.Body.String())
		}
	}

	srv.Unmatched = nil
	res = call(srv.Handler(), "192.0.2.1:9", "/api/unmatched")
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"enabled":false`) || !strings.Contains(res.Body.String(), `"names":[]`) {
		t.Fatalf("disabled %d %s", res.Code, res.Body.String())
	}
}
