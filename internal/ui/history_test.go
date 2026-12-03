package ui

import (
	"sync"
	"testing"
)

func TestRingKeepsNewest(t *testing.T) {
	r := NewRing(2)
	r.Add(Query{Name: "one.example.internal", RCode: "NOERROR"})
	r.Add(Query{Name: "two.example.internal", RCode: "NOERROR"})
	r.Add(Query{Name: "three.example.internal", RCode: "REFUSED"})
	got := r.Recent(10)
	if len(got) != 2 || got[0].Name != "three.example.internal" || got[1].Name != "two.example.internal" {
		t.Fatalf("%+v", got)
	}
	off := NewRing(0)
	off.Add(Query{Name: "x.example.internal"})
	if got := off.Recent(10); len(got) != 0 {
		t.Fatalf("disabled ring stored %+v", got)
	}
}

func TestRingRecentLimitAndRedaction(t *testing.T) {
	r := NewRing(8)
	r.Add(Query{Name: "tskey-auth-secret.example.internal", RCode: "REFUSED"})
	r.Add(Query{Name: "app.example.internal", RCode: "NOERROR"})
	r.Add(Query{Name: "db.example.internal", RCode: "NOERROR"})
	got := r.Recent(2)
	if len(got) != 2 || got[0].Name != "db.example.internal" {
		t.Fatalf("%+v", got)
	}
	if all := r.Recent(10); all[2].Name != "tskey-redacted.example.internal" {
		t.Fatalf("name %q", all[2].Name)
	}
}

func TestRingConcurrentAdd(t *testing.T) {
	r := NewRing(64)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.Add(Query{Name: "app.example.internal", RCode: "NOERROR", PeerIP: "100.64.0.2"})
		}()
	}
	wg.Wait()
	if n := len(r.Recent(100)); n != 32 {
		t.Fatalf("len %d", n)
	}
}
