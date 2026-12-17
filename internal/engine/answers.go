package engine

import (
	"net/netip"
	"sync"
	"time"
)

// The answer cache's two bounds (spec §6): entries per device, and how long
// an entry lives from its last Note.
const (
	AnswersPerDevice = 512
	AnswerTTL        = time.Hour
)

type answer struct {
	name string
	at   time.Time
}

// Answers remembers, per device, which address each of its lookups resolved
// to (spec §6, decision D7). The lookup log feeds it at the moment a query
// pairs with its answer; the usage unit reads it once, at a tuple's first
// sighting, to put a name on a destination. Device zero — lookups nobody
// owned — is never noted: a name nobody asked for labels nobody's traffic.
type Answers struct {
	mu       sync.Mutex
	byDevice map[int64]map[netip.Addr]answer
}

// NewAnswers builds an empty cache. It holds no clock of its own: Name is
// measured against the instant the caller passes — the moment a tuple was
// first seen — and Sweep against the instant the rollup scheduler passes, so
// there is nothing left for a stored clock to answer (m3c.md:362-363).
func NewAnswers() *Answers {
	return &Answers{byDevice: map[int64]map[netip.Addr]answer{}}
}

// Note records that device's lookup of name resolved to addr at at. Past the
// per-device bound, the entry noted longest ago makes room: newest kept.
func (a *Answers) Note(device int64, addr netip.Addr, name string, at time.Time) {
	if device == 0 || name == "" || !addr.IsValid() {
		return
	}
	addr = addr.Unmap()
	a.mu.Lock()
	defer a.mu.Unlock()
	m := a.byDevice[device]
	if m == nil {
		m = map[netip.Addr]answer{}
		a.byDevice[device] = m
	}
	if _, known := m[addr]; !known && len(m) >= AnswersPerDevice {
		var oldest netip.Addr
		var oldestAt time.Time
		first := true
		for k, v := range m {
			if first || v.at.Before(oldestAt) {
				oldest, oldestAt, first = k, v.at, false
			}
		}
		delete(m, oldest)
	}
	m[addr] = answer{name: name, at: at}
}

// Name is the label device's own lookups gave addr, or "" when none was
// noted inside AnswerTTL of at. It is measured against at — the moment the
// tuple was first seen — rather than the wall clock: the two are the same in
// production and only the former is deterministic under test.
func (a *Answers) Name(device int64, addr netip.Addr, at time.Time) string {
	if device == 0 || !addr.IsValid() {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.byDevice[device][addr.Unmap()]
	if !ok || at.Sub(e.at) >= AnswerTTL {
		return ""
	}
	return e.name
}

// Sweep forgets entries past AnswerTTL, and devices with none left. Called
// from the rollup scheduler's hourly step beside the attribution sweep.
func (a *Answers) Sweep(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for dev, m := range a.byDevice {
		for k, v := range m {
			if now.Sub(v.at) >= AnswerTTL {
				delete(m, k)
			}
		}
		if len(m) == 0 {
			delete(a.byDevice, dev)
		}
	}
}

// Reset forgets every answer: the lookup log was switched off (D7), and a
// name learned from it must not label a connection sighted afterwards.
func (a *Answers) Reset() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.byDevice = map[int64]map[netip.Addr]answer{}
}

// entryCount is the tests' seam.
func (a *Answers) entryCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, m := range a.byDevice {
		n += len(m)
	}
	return n
}
