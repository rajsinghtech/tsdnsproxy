package dns

import (
	"net/netip"
	"strconv"
	"sync"
	"testing"

	"github.com/rajsinghtech/tsdnsproxy/internal/grants"
)

// Run with -race. Queries record peers and translate answers from many
// goroutines, so lazily created state must not be written unguarded.

func TestNotePeerConcurrent(t *testing.T) {
	s := &Server{}
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			s.notePeer("100.64.0."+strconv.Itoa(i+1), nil, nil, "default", false)
		}()
		go func() {
			defer wg.Done()
			_ = s.learnedPeers()
			_ = s.peerBrief("100.64.0.1")
		}()
	}
	wg.Wait()
	if n := len(s.peers().list()); n != 16 {
		t.Fatalf("peers %d, want 16", n)
	}
}

func TestTranslationTargetWithoutParserConcurrent(t *testing.T) {
	s := &Server{}
	id := 1
	grant := &grants.DNSGrant{TranslateID: &id, AllowIPs: []string{"10.0.0.0/8"}}
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if site, ok := s.translationTarget(netip.MustParseAddr("10.1.2.3"), grant, nil); !ok || site != 1 {
				t.Errorf("site %d %v", site, ok)
			}
		}()
	}
	wg.Wait()
	if s.GrantParser != nil {
		t.Fatal("translationTarget wrote the shared parser")
	}
}
