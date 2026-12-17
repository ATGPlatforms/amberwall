package engine

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

// attrTTL is how long one address's or MAC's owner is remembered (decision
// P13). The receiver admits up to 50 lines a second and a phone keeps its
// lease for hours, so without this the two logs would issue a hundred
// identical queries a second between them.
const attrTTL = 30 * time.Second

type attrEntry struct {
	id *int64
	at time.Time
}

// Attribution answers "which device was this?" for both writers that ask —
// the query log and the hits log (spec §7, decision P8). One cache, because
// it is the same phone: the device looking names up is the device whose
// blocked connections are being attributed, and two thirty-second caches
// would disagree about who owns an address for up to thirty seconds.
//
// Exported, with unexported fields, because cmd/amberwalld has to name the
// type when it hands one value to both logs.
type Attribution struct {
	st  *store.Store
	now func() time.Time

	// loggedFail is the set of keys whose attribution failure has already
	// been logged, so an unhappy store costs one line per key rather than one
	// per line.
	loggedFail sync.Map

	mu      sync.Mutex
	byIP    map[string]attrEntry
	byMAC   map[string]attrEntry
	lookups int
}

// NewAttribution builds the cache. now is the clock the TTL is measured on.
func NewAttribution(st *store.Store, now func() time.Time) *Attribution {
	if now == nil {
		now = time.Now
	}
	return &Attribution{st: st, now: now,
		byIP: map[string]attrEntry{}, byMAC: map[string]attrEntry{}}
}

// DeviceFor is spec §6's and §7's address attribution: the device that held
// this address at that moment, or nil for an address nobody owned — which is
// kept as a bare address rather than dropped. A lookup that errors is not
// cached, so a transient database problem costs one retry rather than up to
// attrTTL of silence.
func (a *Attribution) DeviceFor(ctx context.Context, ip string, at time.Time) *int64 {
	if ip == "" {
		return nil
	}
	if id, hit := a.cached(a.byIP, ip); hit {
		return id
	}
	owner, ok, err := a.st.Devices.OwnerOfIPAt(ctx, ip, at)
	if err != nil {
		a.warnOnce(ip, err)
		return nil
	}
	var id *int64
	if ok {
		id = &owner
	}
	a.store(a.byIP, ip, id)
	return id
}

// DeviceForMAC attributes a hit the router reported a source MAC for, which
// is every LAN-originated one (spec §7). The MAC is canonicalised because the
// devices table stores the upper-case form.
func (a *Attribution) DeviceForMAC(ctx context.Context, mac string) *int64 {
	if mac == "" {
		return nil
	}
	mac = strings.ToUpper(mac)
	if id, hit := a.cached(a.byMAC, mac); hit {
		return id
	}
	d, ok, err := a.st.Devices.GetByMAC(ctx, mac)
	if err != nil {
		a.warnOnce(mac, err)
		return nil
	}
	var id *int64
	if ok {
		// A merged device's observations belong to the device it was merged
		// into, which is the rule everything else in the engine follows.
		target := d.ID
		if d.MergedInto != nil {
			target = *d.MergedInto
		}
		id = &target
	}
	a.store(a.byMAC, mac, id)
	return id
}

func (a *Attribution) cached(m map[string]attrEntry, key string) (*int64, bool) {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if e, ok := m[key]; ok && now.Sub(e.at) < attrTTL {
		return e.id, true
	}
	a.lookups++
	return nil, false
}

func (a *Attribution) store(m map[string]attrEntry, key string, id *int64) {
	a.mu.Lock()
	m[key] = attrEntry{id: id, at: a.now()}
	a.mu.Unlock()
}

// warnOnce says a store will not answer once per key rather than once per
// line: the receiver admits fifty lines a second, which is enough to drown
// every other error beside it (the same device as collect's logDroppedSource).
func (a *Attribution) warnOnce(key string, err error) {
	if _, already := a.loggedFail.LoadOrStore(key, struct{}{}); !already {
		slog.Warn("a lookup could not be attributed to a device", "key", key, "err", err)
	}
}

// Sweep forgets entries past attrTTL. Called from each log's hourly tick: the
// cache is the one structure nothing else bounds, and on IPv6 a device's
// privacy address rotates about once a day, so an install that runs for a
// year would otherwise hold thousands of addresses nobody will ask about
// again.
func (a *Attribution) Sweep(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, m := range []map[string]attrEntry{a.byIP, a.byMAC} {
		for k, e := range m {
			if now.Sub(e.at) >= attrTTL {
				delete(m, k)
			}
		}
	}
}

// Forget drops one address's cached owner (P9). The engine calls it beside
// every Devices.RecordIP it makes, so a lease, ARP or Wi-Fi observation that
// moves an address to a different device cannot leave the next attrTTL of
// that address's lookups, blocked connections and bytes on the device that
// held it before (m3a.md:430-432). Only the address half is touched: a MAC
// never changes hands.
func (a *Attribution) Forget(ip string) {
	if ip == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.byIP, ip)
}

// lookupCount and entryCount are the caches' own tests' seams.
func (a *Attribution) lookupCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lookups
}

func (a *Attribution) entryCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.byIP) + len(a.byMAC)
}
