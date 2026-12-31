package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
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

var _ prefsEditor = (*local.Client)(nil)

type fakePrefs struct {
	prefs   ipn.Prefs
	getErr  error
	editErr error
	ignore  bool
	edits   []ipn.MaskedPrefs
}

func (f *fakePrefs) GetPrefs(context.Context) (*ipn.Prefs, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	p := f.prefs
	return &p, nil
}

func (f *fakePrefs) EditPrefs(_ context.Context, mp *ipn.MaskedPrefs) (*ipn.Prefs, error) {
	f.edits = append(f.edits, *mp)
	if f.editErr != nil {
		return nil, f.editErr
	}
	if mp.RouteAllSet && !f.ignore {
		f.prefs.RouteAll = mp.RouteAll
	}
	p := f.prefs
	return &p, nil
}

func TestAcceptRoutesTurnsOnRouteAll(t *testing.T) {
	f := &fakePrefs{}
	if err := acceptRoutes(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if !f.prefs.RouteAll {
		t.Fatal("RouteAll is still off")
	}
	if len(f.edits) != 1 || !f.edits[0].RouteAllSet || !f.edits[0].RouteAll {
		t.Fatalf("edits = %+v, want one RouteAll=true edit", f.edits)
	}
	// Only RouteAll is masked, so other prefs are left alone.
	if mp := f.edits[0]; mp.WantRunningSet || mp.ExitNodeIDSet || mp.AdvertiseRoutesSet || mp.CorpDNSSet {
		t.Fatalf("edit touches more than RouteAll: %+v", mp)
	}

	if err := acceptRoutes(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if len(f.edits) != 1 {
		t.Fatalf("RouteAll was already on but EditPrefs ran again: %d edits", len(f.edits))
	}
}

func TestAcceptRoutesReportsFailures(t *testing.T) {
	ctx := context.Background()
	if err := acceptRoutes(ctx, &fakePrefs{getErr: errors.New("no localapi")}); err == nil || !strings.Contains(err.Error(), "no localapi") {
		t.Fatalf("GetPrefs failure = %v", err)
	}
	if err := acceptRoutes(ctx, &fakePrefs{editErr: errors.New("denied")}); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("EditPrefs failure = %v", err)
	}
	if err := acceptRoutes(ctx, &fakePrefs{ignore: true}); err == nil || !strings.Contains(err.Error(), "still false") {
		t.Fatalf("ignored edit = %v", err)
	}
}
