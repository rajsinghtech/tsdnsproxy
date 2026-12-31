package ui

import (
	"context"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// unmatchedNames and unmatchedSuffixes are how many entries
	// /api/unmatched returns.
	unmatchedNames    = 100
	unmatchedSuffixes = 50
	// unmatchedCallers is how many recent callers each entry keeps.
	unmatchedCallers = 5
	// unmatchedQTypes caps the query types counted per entry. Later types
	// are counted under OTHER.
	unmatchedQTypes = 16
)

// UnmatchedCaller is a client that recently asked for an unmatched name.
type UnmatchedCaller struct {
	IP       string `json:"ip"`
	Identity string `json:"identity,omitempty"`
}

// UnmatchedStat is one unmatched name or suffix. Name is empty for a suffix.
type UnmatchedStat struct {
	Name     string            `json:"name,omitempty"`
	Suffix   string            `json:"suffix"`
	Total    uint64            `json:"total"`
	NXDomain uint64            `json:"nxdomain"`
	ServFail uint64            `json:"servfail"`
	LastSeen time.Time         `json:"last_seen"`
	QTypes   map[string]uint64 `json:"qtypes"`
	Callers  []UnmatchedCaller `json:"callers"`
}

// UnmatchedReport is the /api/unmatched body.
type UnmatchedReport struct {
	Names    []UnmatchedStat `json:"names"`
	Suffixes []UnmatchedStat `json:"suffixes"`
	// Tracked is the number of names held, up to Limit.
	Tracked int `json:"tracked"`
	Limit   int `json:"limit"`
	// Evicted counts names dropped to stay within Limit.
	Evicted uint64 `json:"evicted"`
}

// UnmatchedTracker keeps bounded counts of names that matched no rule, for
// debugging. It holds at most limit names and limit suffixes. When full, the
// entry with the fewest hits, and then the oldest, makes room, so frequent
// names stay while one-off names churn. Counts are exact for names that were
// never evicted. It is safe for concurrent use.
type UnmatchedTracker struct {
	limit int
	// noCallers keeps counts only.
	noCallers bool
	now       func() time.Time

	mu       sync.Mutex
	names    map[string]*unmatchedEntry
	suffixes map[string]*unmatchedEntry
	evicted  uint64
}

type unmatchedEntry struct {
	name     string
	suffix   string
	total    uint64
	nxdomain uint64
	servfail uint64
	lastSeen time.Time
	qtypes   map[string]uint64
	callers  []UnmatchedCaller
}

// NewUnmatchedTracker returns a tracker that keeps limit names and limit
// suffixes. A non-positive limit returns nil, which records nothing.
func NewUnmatchedTracker(limit int) *UnmatchedTracker {
	if limit <= 0 {
		return nil
	}
	return &UnmatchedTracker{
		limit:    limit,
		now:      time.Now,
		names:    map[string]*unmatchedEntry{},
		suffixes: map[string]*unmatchedEntry{},
	}
}

// WithoutCallers stops the tracker from keeping who asked. Call it before
// the tracker is shared.
func (t *UnmatchedTracker) WithoutCallers() *UnmatchedTracker {
	if t != nil {
		t.noCallers = true
	}
	return t
}

// Record counts one unmatched query. name is lowercased and loses its
// trailing dot. suffix is the bounded suffix of name.
func (t *UnmatchedTracker) Record(name, suffix, qtype, rcode, ip, identity string) {
	if t == nil {
		return
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" {
		name = "."
	}
	caller := UnmatchedCaller{IP: ip, Identity: identity}
	if t.noCallers {
		caller = UnmatchedCaller{}
	}
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if e := t.entryLocked(t.names, name, true); e != nil {
		e.name, e.suffix = name, suffix
		e.add(qtype, rcode, caller, now)
	}
	if e := t.entryLocked(t.suffixes, suffix, false); e != nil {
		e.suffix = suffix
		e.add(qtype, rcode, caller, now)
	}
}

func (t *UnmatchedTracker) entryLocked(m map[string]*unmatchedEntry, key string, countEvict bool) *unmatchedEntry {
	if e, ok := m[key]; ok {
		return e
	}
	if len(m) >= t.limit {
		var victim string
		var min *unmatchedEntry
		for k, e := range m {
			if min == nil || e.total < min.total || (e.total == min.total && e.lastSeen.Before(min.lastSeen)) {
				victim, min = k, e
			}
		}
		delete(m, victim)
		if countEvict {
			t.evicted++
		}
	}
	e := &unmatchedEntry{qtypes: map[string]uint64{}}
	m[key] = e
	return e
}

func (e *unmatchedEntry) add(qtype, rcode string, caller UnmatchedCaller, now time.Time) {
	e.total++
	switch rcode {
	case "NXDOMAIN":
		e.nxdomain++
	case "SERVFAIL":
		e.servfail++
	}
	e.lastSeen = now
	if qtype == "" {
		qtype = "none"
	}
	if _, ok := e.qtypes[qtype]; !ok && len(e.qtypes) >= unmatchedQTypes {
		qtype = "OTHER"
	}
	e.qtypes[qtype]++
	if caller.IP == "" && caller.Identity == "" {
		return
	}
	for i, c := range e.callers {
		if c.IP == caller.IP {
			e.callers = append(e.callers[:i], e.callers[i+1:]...)
			break
		}
	}
	e.callers = append([]UnmatchedCaller{caller}, e.callers...)
	if len(e.callers) > unmatchedCallers {
		e.callers = e.callers[:unmatchedCallers]
	}
}

func (e *unmatchedEntry) stat() UnmatchedStat {
	qtypes := make(map[string]uint64, len(e.qtypes))
	for k, v := range e.qtypes {
		qtypes[k] = v
	}
	return UnmatchedStat{
		Name:     e.name,
		Suffix:   e.suffix,
		Total:    e.total,
		NXDomain: e.nxdomain,
		ServFail: e.servfail,
		LastSeen: e.lastSeen,
		QTypes:   qtypes,
		Callers:  append([]UnmatchedCaller{}, e.callers...),
	}
}

// Report returns the top names and suffixes by total hits, most first.
// Ties go to the most recent, then by name.
func (t *UnmatchedTracker) Report() UnmatchedReport {
	if t == nil {
		return UnmatchedReport{Names: []UnmatchedStat{}, Suffixes: []UnmatchedStat{}}
	}
	t.mu.Lock()
	names := make([]UnmatchedStat, 0, len(t.names))
	for _, e := range t.names {
		names = append(names, e.stat())
	}
	suffixes := make([]UnmatchedStat, 0, len(t.suffixes))
	for _, e := range t.suffixes {
		suffixes = append(suffixes, e.stat())
	}
	report := UnmatchedReport{Tracked: len(t.names), Limit: t.limit, Evicted: t.evicted}
	t.mu.Unlock()
	report.Names = topUnmatched(names, unmatchedNames)
	report.Suffixes = topUnmatched(suffixes, unmatchedSuffixes)
	return report
}

func topUnmatched(list []UnmatchedStat, n int) []UnmatchedStat {
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.Total != b.Total {
			return a.Total > b.Total
		}
		if !a.LastSeen.Equal(b.LastSeen) {
			return a.LastSeen.After(b.LastSeen)
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Suffix < b.Suffix
	})
	if len(list) > n {
		list = list[:n]
	}
	return list
}

// LogEvery writes the top unmatched names to log every interval until ctx
// is done. Callers are left out. Nothing is written while no name is tracked.
func (t *UnmatchedTracker) LogEvery(ctx context.Context, log *slog.Logger, interval time.Duration) {
	if t == nil || interval <= 0 {
		return
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			t.logReport(log)
		}
	}
}

func (t *UnmatchedTracker) logReport(log *slog.Logger) {
	for _, n := range t.Report().Names {
		log.Info("unmatched name", "name", n.Name, "suffix", n.Suffix, "total", n.Total,
			"nxdomain", n.NXDomain, "servfail", n.ServFail, "qtypes", n.QTypes, "last_seen", n.LastSeen)
	}
}
