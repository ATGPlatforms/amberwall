package api

import (
	"encoding/json"
	"sync"
)

// sseMsg is one server-sent event, pre-marshalled.
type sseMsg struct {
	name string
	data []byte
}

// hub fans events out to all connected SSE subscribers. Slow subscribers drop
// messages rather than blocking the pipeline.
type hub struct {
	mu   sync.Mutex
	subs map[chan sseMsg]struct{}
}

func newHub() *hub { return &hub{subs: map[chan sseMsg]struct{}{}} }

// subscribe registers a subscriber; call cancel to leave.
func (h *hub) subscribe() (chan sseMsg, func()) {
	ch := make(chan sseMsg, 16)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.subs, ch)
		h.mu.Unlock()
	}
}

// publish marshals v and delivers it to every subscriber (best effort).
func (h *hub) publish(name string, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	m := sseMsg{name: name, data: data}
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- m:
		default:
		}
	}
}

// closeAll closes every subscriber's channel and forgets it, so each
// handleStream loop returns immediately instead of relying on a stalled or
// merely long-open client to notice on its own (Task 29, item 2: a browser
// left with the SSE stream open used to make shutdown wait out
// httpSrv.Shutdown's full grace period, every time, with nothing logged
// while it did). Replacing subs with a fresh map, rather than deleting from
// the existing one while ranging over it, also makes any subscribe racing
// this under the same lock harmless: it lands in the new map, and the
// backstop in handleStream's own ctx.Done case still catches it once
// shutdown's context cancellation reaches it.
func (h *hub) closeAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		close(ch)
	}
	h.subs = map[chan sseMsg]struct{}{}
}
