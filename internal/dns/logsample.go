package dns

import (
	"sync"
	"time"
)

// logSamplerKeys bounds the keys one logSampler tracks.
const logSamplerKeys = 4096

// logSampler lets one log line per key through in each interval and counts
// the lines it held back.
type logSampler struct {
	mu   sync.Mutex
	keys map[string]*sampledKey
	// swept is when expired keys were last removed from a full map.
	swept time.Time
	// overflow stands in for new keys while the map is full.
	overflow sampledKey
	// dropped counts lines held back for keys that were removed.
	dropped int
}

type sampledKey struct {
	last       time.Time
	suppressed int
}

// allow reports whether key may log at now, and how many lines were held
// back since the last one. When every slot holds a key logged within the
// interval, new keys share one slot. Counts held for removed keys are added
// to the next line.
func (l *logSampler) allow(key string, interval time.Duration, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.keys == nil {
		l.keys = map[string]*sampledKey{}
	}
	k, ok := l.keys[key]
	if !ok {
		if len(l.keys) >= logSamplerKeys && now.Sub(l.swept) >= time.Second {
			l.swept = now
			for name, old := range l.keys {
				if now.Sub(old.last) >= interval {
					l.dropped += old.suppressed
					delete(l.keys, name)
				}
			}
		}
		if len(l.keys) >= logSamplerKeys {
			k = &l.overflow
		} else {
			k = &sampledKey{}
			l.keys[key] = k
		}
	}
	if !k.last.IsZero() && now.Sub(k.last) < interval {
		k.suppressed++
		return false, 0
	}
	held := k.suppressed + l.dropped
	l.dropped = 0
	k.last, k.suppressed = now, 0
	return true, held
}
