package api

import (
	"testing"
	"time"
)

func TestHubFanOut(t *testing.T) {
	h := newHub()
	ch1, cancel1 := h.subscribe()
	ch2, cancel2 := h.subscribe()
	defer cancel2()
	h.publish("status", map[string]int{"x": 1})
	for _, ch := range []chan sseMsg{ch1, ch2} {
		select {
		case m := <-ch:
			if m.name != "status" || string(m.data) != `{"x":1}` {
				t.Fatalf("msg = %+v", m)
			}
		case <-time.After(time.Second):
			t.Fatal("subscriber starved")
		}
	}
	cancel1()
	h.publish("status", map[string]int{"x": 2}) // must not panic or block
	select {
	case m := <-ch2:
		if string(m.data) != `{"x":2}` {
			t.Fatalf("msg = %+v", m)
		}
	case <-time.After(time.Second):
		t.Fatal("remaining subscriber starved")
	}
}

// TestHubCloseAllClosesEverySubscriberChannel is Task 29, item 2: shutdown
// must not depend on a stalled or merely long-open SSE client to notice
// ctx.Done() on its own — closeAll ends every handleStream loop itself by
// closing its channel.
func TestHubCloseAllClosesEverySubscriberChannel(t *testing.T) {
	h := newHub()
	ch1, cancel1 := h.subscribe()
	defer cancel1()
	ch2, cancel2 := h.subscribe()
	defer cancel2()
	h.closeAll()
	for i, ch := range []chan sseMsg{ch1, ch2} {
		select {
		case m, ok := <-ch:
			if ok {
				t.Fatalf("subscriber %d: channel still open, got %+v", i, m)
			}
		case <-time.After(time.Second):
			t.Fatalf("subscriber %d: channel never closed", i)
		}
	}
	// A publish racing (or following) closeAll must neither panic (send on a
	// closed channel) nor block: closeAll's replacement subs map holds
	// neither channel any more.
	h.publish("status", map[string]int{"x": 3})
	// A subscribe after closeAll must still work normally — a new client
	// connecting during shutdown is caught by handleStream's own
	// r.Context().Done() backstop instead, not by a hub left unusable.
	ch3, cancel3 := h.subscribe()
	defer cancel3()
	h.publish("status", map[string]int{"x": 4})
	select {
	case m := <-ch3:
		if string(m.data) != `{"x":4}` {
			t.Fatalf("msg = %+v", m)
		}
	case <-time.After(time.Second):
		t.Fatal("subscriber added after closeAll starved")
	}
}
