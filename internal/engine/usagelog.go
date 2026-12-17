package engine

import (
	"context"
	"log/slog"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

// Flush writes everything accumulated since the last flush in one
// transaction (spec §8). It runs after every conntrack observation and on
// every engine tick. The accumulators are swapped out under the lock and
// written outside it; a failure puts the rows back under their keys — what
// arrived during the failed write adds to them — and after maxFailedTicks
// consecutive failures they are dropped and counted, the hits log's own
// rule. One flush at a time, so two callers cannot both take the buffer.
func (u *Usage) Flush(ctx context.Context) {
	u.flushMu.Lock()
	defer u.flushMu.Unlock()
	u.mu.Lock()
	if len(u.minutes)+len(u.dests)+len(u.wan) == 0 {
		u.mu.Unlock()
		return // nothing to write is not a failed tick: the counter is untouched
	}
	minutes, dests, wan := u.minutes, u.dests, u.wan
	u.minutes, u.dests, u.wan = map[minuteKey]*bucket{}, map[destKey]*bucket{}, map[int64]*wanBucket{}
	u.mu.Unlock()

	err := u.cfg.Store.Usage.AddBatch(ctx, minuteRows(minutes), destRows(dests), wanRows(wan))

	u.mu.Lock()
	defer u.mu.Unlock()
	if err == nil {
		u.failedTicks = 0
		return
	}
	u.failedTicks++
	if u.failedTicks >= maxFailedTicks {
		u.failedTicks = 0
		u.noteDropLocked("the store could not be written for a minute of polls", len(minutes)+len(dests)+len(wan))
		slog.Error("usage rows could not be written for a minute; what was buffered has been dropped", "err", err)
		return
	}
	for k, b := range minutes {
		if cur := u.minutes[k]; cur != nil {
			cur.up += b.up
			cur.down += b.down
		} else {
			u.minutes[k] = b
		}
	}
	for k, b := range dests {
		if cur := u.dests[k]; cur != nil {
			cur.up += b.up
			cur.down += b.down
			cur.conns += b.conns
			if cur.name == "" {
				cur.name = b.name
			}
		} else {
			u.dests[k] = b
		}
	}
	for k, w := range wan {
		if cur := u.wan[k]; cur != nil {
			cur.rx += w.rx
			cur.tx += w.tx
		} else {
			u.wan[k] = w
		}
	}
}

func minuteRows(m map[minuteKey]*bucket) []store.UsageMinute {
	out := make([]store.UsageMinute, 0, len(m))
	for k, b := range m {
		out = append(out, store.UsageMinute{DeviceID: k.device, TS: time.Unix(k.ts, 0).UTC(), Up: b.up, Down: b.down})
	}
	return out
}

func destRows(m map[destKey]*bucket) []store.UsageDest {
	out := make([]store.UsageDest, 0, len(m))
	for k, b := range m {
		out = append(out, store.UsageDest{DeviceID: k.device, TS: time.Unix(k.ts, 0).UTC(), IP: k.ip, Port: k.port,
			Proto: k.proto, Name: b.name, Up: b.up, Down: b.down, Conns: b.conns})
	}
	return out
}

func wanRows(m map[int64]*wanBucket) []store.WANMinute {
	out := make([]store.WANMinute, 0, len(m))
	for ts, w := range m {
		out = append(out, store.WANMinute{TS: time.Unix(ts, 0).UTC(), Rx: w.rx, Tx: w.tx})
	}
	return out
}

// Seed reads the day so far from the tables (spec §7): after a restart,
// today's totals are what was written before it. The daemon calls it once
// before polling starts; from then on a new day starts at zero on its own.
// The current minute's rows count, so the window ends at the next minute.
func (u *Usage) Seed(ctx context.Context) error {
	now := u.cfg.Now()
	day := u.DayStart(now)
	to := now.Truncate(time.Minute).Add(time.Minute)
	attributed, err := u.cfg.Store.Usage.AllMinuteTotals(ctx, day, to)
	if err != nil {
		return err
	}
	router, err := u.cfg.Store.Usage.WANTotals(ctx, day, to)
	if err != nil {
		return err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.day = day
	u.today = TodayTotals{Up: attributed.Up, Down: attributed.Down, RouterUp: router.Up, RouterDown: router.Down}
	return nil
}
