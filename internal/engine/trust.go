package engine

import (
	"context"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// processRouterTrust raises the router trust watch's two alarms (M5c §3.4).
//
// router_certificate_changed is raised once per confirmed re-pin, keyed by
// the new fingerprint, with plain raise, as every alarm raised once per
// event is. The owner made one exception (ruling PW-67): a confirmation
// reported Restored is the audit fix's rollback putting back the pin the
// fix began with, a certificate Amberwall trusted already. It raises
// nothing, and acknowledges the alarm the fix's own re-pin raised, keyed by
// the pin the rollback replaced, as AckOpen closes any alarm raised once
// per event: the Alerts list no longer shows it, and the history keeps it.
//
// router_identity_unconfirmed has the lasting acknowledgement (§5.1): each
// report retires every alarm of the type but the one to keep, keyed by the
// cause, a colon and the presented fingerprint, then raises that one unless
// it is new or acknowledged already. So an acknowledged alarm stays quiet
// through rechecks and restarts, a new cause or a new presented fingerprint
// pushes again, and the alarm closes when its episode ends.
//
// The watch keeps one episode per pin, and both can be unconfirmed at once.
// The household has one identity alarm, not two: the certificate's while it
// has one, otherwise the host key's. Two would retire each other at every
// check, and each would push again.
func (e *Engine) processRouterTrust(ctx context.Context, obs collect.Observation) error {
	t := obs.RouterTrust
	if t == nil {
		return nil
	}
	if t.State == collect.TrustConfirmed {
		if t.Restored {
			if _, err := e.store.Alarms.AckOpen(ctx, "router_certificate_changed", t.Previous); err != nil {
				return err
			}
		} else if err := e.raise(ctx, store.NewAlarm{Type: "router_certificate_changed", DedupeKey: t.Presented, At: obs.At,
			Payload: map[string]string{"previous": t.Previous, "current": t.Presented,
				"certificate": t.Certificate, "confirmedBy": "ssh"}}); err != nil {
			return err
		}
	}
	e.mu.Lock()
	if e.unconfirmed == nil {
		e.unconfirmed = map[string]collect.RouterTrust{}
	}
	switch t.State {
	case collect.TrustUnconfirmed:
		e.unconfirmed[t.Kind] = *t
	case collect.TrustConfirmed, collect.TrustMatches, collect.TrustEnded:
		if t.Kind == "" {
			clear(e.unconfirmed)
		} else {
			delete(e.unconfirmed, t.Kind)
		}
	default:
		e.mu.Unlock()
		return nil
	}
	keep, open := e.unconfirmed[collect.TrustCertificate]
	if !open {
		keep, open = e.unconfirmed[collect.TrustHostKey]
	}
	e.mu.Unlock()
	key := ""
	if open {
		key = keep.Cause + ":" + keep.Presented
	}
	if _, err := e.store.Alarms.RetireExcept(ctx, "router_identity_unconfirmed", key); err != nil {
		return err
	}
	if !open {
		return nil
	}
	return e.raiseUnlessSeen(ctx, store.NewAlarm{Type: "router_identity_unconfirmed", DedupeKey: key, At: obs.At,
		Payload: map[string]string{"cause": keep.Cause, "presented": keep.Presented,
			"pinned": keep.Pinned, "host": keep.Host}})
}
