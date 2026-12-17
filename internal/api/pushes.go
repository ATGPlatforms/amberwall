package api

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/notify"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// The push dispatcher (launch-safety spec S2). Every new alarm used to start
// a goroutine of its own for its push, which a webhook host that never
// answers could hold for dispatchAlarmTimeout. Now publishAlarm queues the
// alarm, and one goroutine, runPushes, sends the pushes in turn, through
// notify's limiter.
const (
	// pushQueueSize is how many alarms wait for the dispatcher in each of its
	// two queues. Past it, an alarm's push is dropped and counted.
	pushQueueSize = 64
	// pushDropLogEvery is the least time between two lines that count the
	// dropped pushes.
	pushDropLogEvery = time.Minute
	// pushTick is how often the dispatcher sends the summaries that are due
	// and logs the drops, queued alarms or not. New puts it in
	// Server.pushTickEvery, which a test can shorten before Run.
	pushTick = 10 * time.Second
)

// pushDropLog counts the pushes a full queue dropped, and writes the count at
// most once every pushDropLogEvery. publishAlarm counts, on Run's goroutine;
// the dispatcher's tick writes what is left. mu guards the rest.
type pushDropLog struct {
	mu      sync.Mutex
	count   int
	written time.Time // when the last line was written; zero before the first
}

// note counts one dropped push, and writes the line if it is due.
func (d *pushDropLog) note(now time.Time) {
	d.mu.Lock()
	d.count++
	d.mu.Unlock()
	d.flush(now)
}

// flush writes the count since the last line, when there is one and a line
// is due.
func (d *pushDropLog) flush(now time.Time) {
	d.mu.Lock()
	if d.count == 0 || now.Sub(d.written) < pushDropLogEvery {
		d.mu.Unlock()
		return
	}
	n := d.count
	d.count, d.written = 0, now
	d.mu.Unlock()
	slog.Warn("notify: dropped pushes, too many alarms at once", "count", n)
}

// queuePush hands al to the dispatcher, or drops its push when its queue is
// full. It never waits. The types that always go (launch-safety spec S2) have
// a queue of their own, so a burst of the others cannot crowd them out (final
// review, M1).
func (s *Server) queuePush(al store.Alarm) {
	q := s.pushQueue
	if notify.AlwaysPushes(al.Type) {
		q = s.pushUrgent
	}
	select {
	case q <- al:
	default:
		s.pushDrops.note(s.pushNow())
	}
}

// runPushes is the dispatcher. Run starts it, and it ends with ctx. It takes
// the types that always go first; each queued alarm's push goes when the
// limiter lets it, and each tick sends the summaries that are due.
func (s *Server) runPushes(ctx context.Context) {
	tick := time.NewTicker(s.pushTickEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case al := <-s.pushUrgent:
			s.pushAlarm(ctx, al)
			continue
		default:
		}
		select {
		case <-ctx.Done():
			return
		case al := <-s.pushUrgent:
			s.pushAlarm(ctx, al)
		case al := <-s.pushQueue:
			s.pushAlarm(ctx, al)
		case <-tick.C:
			s.pushesDue(ctx)
		}
	}
}

// pushAlarm sends al's push when some channel takes its type and the limiter
// lets it go. An alarm no channel takes counts towards nothing.
func (s *Server) pushAlarm(ctx context.Context, al store.Alarm) {
	if !s.cfg.Notify.Routed(al.Type) {
		return
	}
	if s.pushLimit.Allow(s.pushNow(), al.Type) {
		s.dispatchAlarm(ctx, al)
	}
}

// pushesDue sends the summaries that are due, and writes the drop count when
// a line is due.
func (s *Server) pushesDue(ctx context.Context) {
	now := s.pushNow()
	for _, sum := range s.pushLimit.Due(now) {
		s.dispatch(ctx, notify.SummaryMessage(sum, s.cfg.BaseURL))
	}
	s.pushDrops.flush(now)
}
