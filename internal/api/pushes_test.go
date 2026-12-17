package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/notify"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// blockedSender holds every Send until release is closed. It counts the
// sends, and says on started when each one begins.
type blockedSender struct {
	started chan struct{}
	release chan struct{}
	mu      sync.Mutex
	sends   int
}

func (b *blockedSender) Send(context.Context, string, notify.Message) error {
	b.mu.Lock()
	b.sends++
	b.mu.Unlock()
	b.started <- struct{}{}
	<-b.release
	return nil
}

func (b *blockedSender) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sends
}

// TestAThousandAlarmsWithABlockedSenderStartAtMostTheQueuesWorthOfWork is
// launch-safety spec S2: every new alarm used to start a goroutine of its own
// for its push, and a webhook host that never answers held each one. Now one
// dispatcher sends them in turn, 64 wait in its queue, and the rest are
// dropped.
func TestAThousandAlarmsWithABlockedSenderStartAtMostTheQueuesWorthOfWork(t *testing.T) {
	sender := &blockedSender{started: make(chan struct{}, 1000), release: make(chan struct{})}
	rec := &fakeReconciler{events: make(chan reconcile.Event)}
	ts, _, _ := testServerWithConfig(t, func(cfg *Config) {
		cfg.Notify = notify.NewRouter(sender)
		cfg.Reconcile = rec
	})
	srv := serverOf(t, ts)
	srv.cfg.Notify.SetChannels([]notify.Channel{{ID: 1, Name: "phone", URL: "ntfy://ntfy.sh/aw-test"}})
	ctx, cancel := context.WithCancel(context.Background())
	var once sync.Once
	release := func() { once.Do(func() { close(sender.release) }) }
	t.Cleanup(cancel)
	t.Cleanup(release) // runs first: nothing is left blocked in Send
	go srv.Run(ctx)

	// wan_down always pushes, so nothing but the queue stands between these
	// alarms and the sender.
	alarm := func(i int) reconcile.Event {
		return reconcile.Event{Name: "alarms", Data: store.Alarm{ID: int64(i), Type: "wan_down", State: "new",
			DedupeKey: fmt.Sprintf("wan-%d", i), Payload: json.RawMessage(`{"interface":"ether1"}`)}}
	}
	rec.events <- alarm(1)
	select {
	case <-sender.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the first alarm's push never started")
	}
	before := runtime.NumGoroutine()
	handled := make(chan struct{})
	go func() {
		for i := 2; i <= 1000; i++ {
			rec.events <- alarm(i)
		}
		// Run takes an event only once it is done with the one before, so
		// this send returns once all thousand alarms are handled.
		rec.events <- reconcile.Event{Name: "versions"}
		close(handled)
	}()
	select {
	case <-handled:
	case <-time.After(10 * time.Second):
		t.Fatal("Run stopped taking events: an alarm waited for its push")
	}
	if extra := runtime.NumGoroutine() - before; extra > 2 {
		t.Errorf("999 more alarms started %d goroutines, want none: they wait in the queue", extra)
	}
	release()
	for i := range 64 {
		select {
		case <-sender.started:
		case <-time.After(5 * time.Second):
			t.Fatalf("%d pushes after the first, want the queue's 64", i)
		}
	}
	if n := sender.count(); n != 65 {
		t.Fatalf("%d pushes for 1000 alarms, want 65: the one being sent and the queue's 64", n)
	}
}

// pushClock is a clock the test sets and the dispatcher reads.
type pushClock struct {
	mu sync.Mutex
	at time.Time
}

func (c *pushClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *pushClock) set(at time.Time) {
	c.mu.Lock()
	c.at = at
	c.mu.Unlock()
}

// logLines is the slog output a test captures, one line per entry.
type logLines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// matching returns the captured lines that contain s.
func (l *logLines) matching(s string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, line := range strings.Split(l.buf.String(), "\n") {
		if strings.Contains(line, s) {
			out = append(out, line)
		}
	}
	return out
}

// captureLogs sends slog's output to the returned lines until the test ends.
func captureLogs(t *testing.T) *logLines {
	t.Helper()
	l := &logLines{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(l, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return l
}

// pushServer is a server whose pushes go to one channel on sender, read the
// returned clock, and link to https://aw.example.
func pushServer(t *testing.T, sender notify.Sender) (*Server, *pushClock) {
	t.Helper()
	ts, _, _ := testServerWithConfig(t, func(cfg *Config) {
		cfg.Notify = notify.NewRouter(sender)
		cfg.BaseURL = "https://aw.example"
	})
	srv := serverOf(t, ts)
	srv.cfg.Notify.SetChannels([]notify.Channel{{ID: 1, Name: "phone", URL: "ntfy://ntfy.sh/aw-test"}})
	clock := &pushClock{at: time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)}
	srv.pushNow = clock.now
	return srv, clock
}

// newAlarm is a new alarm of type typ.
func newAlarm(id int64, typ string) store.Alarm {
	return store.Alarm{ID: id, Type: typ, State: "new", DedupeKey: fmt.Sprintf("%s-%d", typ, id),
		Payload: json.RawMessage(`{"name":"Kid's tablet","interface":"ether1"}`)}
}

// TestPushesGoThroughTheLimiter is launch-safety spec S2's wiring: the
// dispatcher asks notify's limiter before each push, and sends the summary
// it gives when the window ends, routed as the type it counts.
func TestPushesGoThroughTheLimiter(t *testing.T) {
	sender := &captureSender{ch: make(chan notify.Message, 100)}
	srv, clock := pushServer(t, sender)
	ctx := context.Background()
	start := clock.now()
	for i := range 5 {
		srv.pushAlarm(ctx, newAlarm(int64(i+1), "new_device"))
		srv.pushAlarm(ctx, newAlarm(int64(i+100), "wan_down"))
	}
	byType := map[string]int{}
	for len(sender.ch) > 0 {
		byType[(<-sender.ch).AlarmType]++
	}
	if want := map[string]int{"new_device": 3, "wan_down": 5}; fmt.Sprint(byType) != fmt.Sprint(want) {
		t.Fatalf("pushes by type = %v, want %v", byType, want)
	}
	clock.set(start.Add(10 * time.Minute))
	srv.pushesDue(ctx)
	if len(sender.ch) != 1 {
		t.Fatalf("%d pushes when the window ended, want the one summary", len(sender.ch))
	}
	want := notify.Message{AlarmType: "new_device",
		Title: "Amberwall held back 2 more 'New device joins' alerts. See Alerts.", Link: "https://aw.example/alerts"}
	if m := <-sender.ch; m != want {
		t.Fatalf("summary = %+v, want %+v", m, want)
	}
}

// TestFullQueueDropsAreLoggedAtMostOnceAMinute is launch-safety spec S2: a
// push the full queue turns away is dropped and counted, and the count is
// written at most once a minute, by the next drop or by the dispatcher's
// tick.
func TestFullQueueDropsAreLoggedAtMostOnceAMinute(t *testing.T) {
	logs := captureLogs(t)
	srv, clock := pushServer(t, nullSender{})
	start := clock.now()
	const msg = `msg="notify: dropped pushes, too many alarms at once"`
	// Nothing runs the dispatcher, so the queue fills and stays full.
	filled := make(chan struct{})
	go func() {
		for i := range pushQueueSize + 100 {
			srv.queuePush(newAlarm(int64(i+1), "new_device"))
		}
		close(filled)
	}()
	select {
	case <-filled:
	case <-time.After(5 * time.Second):
		t.Fatal("queuePush waited with the queue full, want the push dropped")
	}
	if got := logs.matching(msg); len(got) != 1 || !strings.HasSuffix(got[0], msg+" count=1") {
		t.Fatalf("lines after 100 drops = %q, want one, count=1", got)
	}
	clock.set(start.Add(time.Minute - time.Second))
	srv.queuePush(newAlarm(1000, "new_device"))
	srv.pushesDue(context.Background())
	if got := logs.matching(msg); len(got) != 1 {
		t.Fatalf("lines before the minute was up = %q, want 1", got)
	}
	clock.set(start.Add(time.Minute))
	srv.pushesDue(context.Background())
	got := logs.matching(msg)
	if len(got) != 2 || !strings.HasSuffix(got[1], msg+" count=100") {
		t.Fatalf("lines once the minute was up = %q, want a second, count=100", got)
	}
	clock.set(start.Add(time.Hour))
	srv.pushesDue(context.Background())
	if got := logs.matching(msg); len(got) != 2 {
		t.Fatalf("lines with nothing dropped since = %q, want 2", got)
	}
}

// TestTheDispatcherSendsADueSummaryWithNothingQueued: when the window ends
// and no alarm follows, the dispatcher's tick sends the summary, every 10 s
// outside tests.
func TestTheDispatcherSendsADueSummaryWithNothingQueued(t *testing.T) {
	sender := &captureSender{ch: make(chan notify.Message, 100)}
	srv, clock := pushServer(t, sender)
	if srv.pushTickEvery != 10*time.Second {
		t.Fatalf("the dispatcher wakes every %v, want 10s", srv.pushTickEvery)
	}
	srv.pushTickEvery = time.Millisecond
	start := clock.now()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Run(ctx)
	for i := range 5 {
		srv.queuePush(newAlarm(int64(i+1), "port_scan"))
	}
	// A first new device pushes, and the dispatcher takes its queue in order:
	// once that push is sent, all five scans have been counted. (Not a type
	// that always goes: those have a queue of their own, taken first.)
	srv.queuePush(newAlarm(6, "new_device"))
	for i := range 4 {
		select {
		case <-sender.ch:
		case <-time.After(5 * time.Second):
			t.Fatalf("%d pushes, want 4: three scans and the new device", i)
		}
	}
	clock.set(start.Add(10 * time.Minute))
	select {
	case m := <-sender.ch:
		if want := "Amberwall held back 2 more 'A device scanned other devices' alerts. See Alerts."; m.Title != want {
			t.Fatalf("push = %q, want %q", m.Title, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no summary 5s after the window ended")
	}
}

// TestAnAlarmNoChannelTakesSpendsNoPushes: device_online and device_offline
// are kept as alarms only by default, so a household's phones coming and
// going push nothing. Their alarms must not spend the hour's 30 pushes
// either, or a new device would be held back after them.
func TestAnAlarmNoChannelTakesSpendsNoPushes(t *testing.T) {
	sender := &captureSender{ch: make(chan notify.Message, 100)}
	srv, clock := pushServer(t, sender)
	ctx := context.Background()
	start := clock.now()
	id := int64(0)
	for w := range 5 {
		clock.set(start.Add(time.Duration(w) * 10 * time.Minute))
		for range 3 {
			for _, typ := range []string{"device_online", "device_offline"} {
				id++
				srv.pushAlarm(ctx, newAlarm(id, typ))
			}
		}
	}
	clock.set(start.Add(41 * time.Minute))
	srv.pushAlarm(ctx, newAlarm(id+1, "new_device"))
	if len(sender.ch) != 1 {
		t.Fatalf("%d pushes after 30 alarms no channel takes and a new device, want the new device's", len(sender.ch))
	}
	if m := <-sender.ch; m.AlarmType != "new_device" {
		t.Fatalf("the push is a %s, want the new device's", m.AlarmType)
	}
}

// typesSender records the alarm type of each push in order, says on started
// when each one begins, and holds each one until release is closed.
type typesSender struct {
	started chan struct{}
	release chan struct{}
	mu      sync.Mutex
	types   []string
}

func (s *typesSender) Send(_ context.Context, _ string, m notify.Message) error {
	s.mu.Lock()
	s.types = append(s.types, m.AlarmType)
	s.mu.Unlock()
	s.started <- struct{}{}
	<-s.release
	return nil
}

func (s *typesSender) sent() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.types...)
}

// TestAPushThatAlwaysGoesIsNotCrowdedOutByAFullQueue is the final review's
// M1: while a webhook host that never answers holds the dispatcher, a burst
// of new devices fills its queue, and a wan_down that came next was dropped
// with them, though launch-safety spec S2 says it always goes. The types that
// always go have a queue of their own, which the dispatcher takes first.
func TestAPushThatAlwaysGoesIsNotCrowdedOutByAFullQueue(t *testing.T) {
	sender := &typesSender{started: make(chan struct{}, 2*pushQueueSize), release: make(chan struct{})}
	srv, _ := pushServer(t, sender)
	ctx, cancel := context.WithCancel(context.Background())
	var once sync.Once
	release := func() { once.Do(func() { close(sender.release) }) }
	t.Cleanup(cancel)
	t.Cleanup(release) // runs first: nothing is left blocked in Send
	go srv.runPushes(ctx)

	srv.queuePush(newAlarm(1, "new_device"))
	select {
	case <-sender.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the first push never started")
	}
	for i := range pushQueueSize + 10 {
		srv.queuePush(newAlarm(int64(i+2), "new_device"))
	}
	srv.queuePush(newAlarm(1000, "wan_down"))
	release()
	select {
	case <-sender.started:
	case <-time.After(5 * time.Second):
		t.Fatal("no push after the first")
	}
	if got := sender.sent(); len(got) < 2 || got[1] != "wan_down" {
		t.Fatalf("pushes = %v, want the wan_down second: it waits behind no other alarm", got)
	}
}
