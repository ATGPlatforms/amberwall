package engine

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// FailedRadio is a radio Amberwall sets up that last said it has failed, as
// the Router screen lists it: its interface, its band and the router's
// reason.
type FailedRadio struct {
	Name   string `json:"name"`
	Band   string `json:"band"`
	Reason string `json:"reason"`
}

// failedRadio is a FailedRadio and when it was first read failed.
type failedRadio struct {
	FailedRadio
	since time.Time
}

// FailedRadios lists the radios the radio reads last found failed, by name.
func (e *Engine) FailedRadios() []FailedRadio {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]FailedRadio, 0, len(e.failedRadios))
	for _, r := range e.failedRadios {
		out = append(out, r.FailedRadio)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// processRadios takes one radio read from the runner. It holds radioMu from
// start to end, so a ForgetRadios that comes meanwhile waits for it, and it
// drops a read stamped at or before the last forget: a read the forgotten
// router's runner made, still queued for the engine or in flight when
// Disconnect stopped it.
func (e *Engine) processRadios(ctx context.Context, obs collect.Observation) error {
	e.radioMu.Lock()
	defer e.radioMu.Unlock()
	if !obs.At.After(e.radiosForgotAt) {
		return nil
	}
	return e.updateRadios(ctx, obs)
}

// updateRadios takes one read of the radios' own states. A radio that says
// it has failed is listed for the Router screen from that read, and raises
// radio_failed once it has said so for RadioFailedAfter. A read that could
// not ask it says nothing either way: it stays listed and its clock runs.
// Any other state ("running", or "cac" while it listens for radar) clears
// it, and so does a read that does not list it at all: the household has
// switched it off, or it is gone. Clearing acknowledges its open alarm.
//
// The store calls happen outside e.mu, as Tick's do. A store call that fails
// puts its radio's flag back, so the next read tries it again, and the other
// radios' calls still run. Its callers hold radioMu.
func (e *Engine) updateRadios(ctx context.Context, obs collect.Observation) error {
	if err := e.seedRadioAlarms(ctx); err != nil {
		return err
	}
	var due []FailedRadio
	var ack []string
	listed := map[string]bool{}
	e.mu.Lock()
	for _, r := range obs.Radios {
		listed[r.Name] = true
		switch r.State {
		case "":
			// Not read: what was known stands.
		case "failed":
			f, ok := e.failedRadios[r.Name]
			if !ok {
				f.since = obs.At
			}
			f.FailedRadio = FailedRadio{Name: r.Name, Band: r.Band, Reason: r.About}
			e.failedRadios[r.Name] = f
			if obs.At.Sub(f.since) >= e.cfg.RadioFailedAfter && !e.radioAlarms[r.Name] {
				e.radioAlarms[r.Name] = true
				due = append(due, f.FailedRadio)
			}
		default:
			delete(e.failedRadios, r.Name)
			if e.radioAlarms[r.Name] {
				delete(e.radioAlarms, r.Name)
				ack = append(ack, r.Name)
			}
		}
	}
	for name := range e.failedRadios {
		if !listed[name] {
			delete(e.failedRadios, name)
		}
	}
	for name := range e.radioAlarms {
		if !listed[name] {
			delete(e.radioAlarms, name)
			ack = append(ack, name)
		}
	}
	e.mu.Unlock()
	var errs []error
	for _, name := range ack {
		if _, err := e.store.Alarms.AckOpen(ctx, "radio_failed", name); err != nil {
			e.mu.Lock()
			e.radioAlarms[name] = true
			e.mu.Unlock()
			errs = append(errs, err)
		}
	}
	for _, r := range due {
		if e.beforeRadioRaise != nil {
			e.beforeRadioRaise()
		}
		if err := e.raise(ctx, store.NewAlarm{Type: "radio_failed", DedupeKey: r.Name, At: obs.At,
			Payload: map[string]string{"radio": r.Name, "band": r.Band, "reason": r.Reason}}); err != nil {
			e.mu.Lock()
			delete(e.radioAlarms, r.Name)
			e.mu.Unlock()
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ForgetRadios forgets the radios of a router the household has disconnected:
// no read is coming to clear them, so the next router's Router screen would
// list them, and their alerts would stay open until a router listed them
// again. It is an empty radios read, taken now, the read the radio poller
// hands over when a router's Wi-Fi is gone: it seeds the alerts a previous
// run left open, empties the list, and acknowledges every open alert outside
// e.mu, putting back the flag of one the store refused. A later read closes
// that one if it lists no radio of that name, or lists it healthy; one that
// lists it failed or unread leaves the old alert open for it.
//
// It holds radioMu, as processRadios does, so a read that has marked an
// alarm due raises it before the forget acknowledges it. From now on
// processRadios drops every read stamped at or before the forget. The radio
// poller stamps a read after it lists the radios and before it asks each
// one, so a read stamped later comes from a poll that asked them with the
// context Disconnect had cancelled, and reads every one as unread, which
// changes nothing.
func (e *Engine) ForgetRadios(ctx context.Context) error {
	e.lockRadios()
	defer e.radioMu.Unlock()
	e.radiosForgotAt = e.now()
	return e.updateRadios(ctx, collect.Observation{Kind: collect.KindRadios, At: e.radiosForgotAt})
}

// lockRadios takes radioMu for ForgetRadios. When a read holds it, the test
// seam radioMuBusy runs first.
func (e *Engine) lockRadios() {
	if e.radioMu.TryLock() {
		return
	}
	if e.radioMuBusy != nil {
		e.radioMuBusy()
	}
	e.radioMu.Lock()
}

// seedRadioAlarms reads back, once, the radio_failed alarms a previous run
// left open, so a radio that comes back after a restart still clears its
// alarm. It reads only the new ones. The store keeps an alarm the household
// acknowledged just as it keeps one a radio's return acknowledged, and
// reading those back would keep a new failure quiet. So a radio still failed
// across a restart raises its alarm again, two minutes on, though the
// household acknowledged it before. As seedGaps does, it reads outside e.mu,
// and a store that will not answer leaves it unseeded for the next read to
// try again.
func (e *Engine) seedRadioAlarms(ctx context.Context) error {
	e.mu.Lock()
	done := e.radiosSeeded
	e.mu.Unlock()
	if done {
		return nil
	}
	open, err := e.store.Alarms.List(ctx, store.AlarmFilter{Type: "radio_failed", State: "new"})
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, a := range open {
		e.radioAlarms[a.DedupeKey] = true
	}
	e.radiosSeeded = true
	return nil
}
