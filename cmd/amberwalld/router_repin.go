package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// connectLockPoll is how often the audit fix's re-pin tries connectMu again
// while another holds it. sync.Mutex has no Lock that gives up when a
// context ends, so the re-pin polls TryLock.
const connectLockPoll = 10 * time.Millisecond

// repinError is the audit fix's re-pin refused, in the household's words.
// Reconcile shows it after "could not re-learn the router's new certificate:
// " when the probe fails, or in the warning after the change was put back.
// A type, as checkAgainError is, since an error string may not begin with a
// capital.
type repinError string

func (e repinError) Error() string { return string(e) }

const (
	// errRepinFromEnv: a router set from AW_ROUTER_* has no key to check
	// with, and never confirms (M5c §3.10).
	errRepinFromEnv repinError = "this router's connection is set in the server's environment, so Amberwall can't check it"
	// errRepinNoName: the rollback's re-pin was handed no name, because
	// the old certificate's could not be read, and the router presents
	// another certificate than the pinned one.
	errRepinNoName repinError = "Amberwall doesn't know which certificate the router should be using"
	// errRepinUnreachable: a Fetch of the router's web certificate failed.
	errRepinUnreachable repinError = "the router's web service didn't answer"
	// errRepinMoved: the two Fetches saw different certificates.
	errRepinMoved repinError = "the router's web certificate changed while Amberwall was checking it"
	// errRepinStale: a Connect, a Disconnect or a take-over changed the
	// router's connection before the pin could be swapped (§3.5).
	errRepinStale repinError = "the router's connection changed while Amberwall was checking it"
	// errRepinLockTimeout: the re-pin's context ended while it waited for
	// connectMu.
	errRepinLockTimeout repinError = "the router's connection was still being changed when time ran out"
	// errRepinUnfinished: the check concluded nothing. The store could not
	// be read, or the re-pin's context ended.
	errRepinUnfinished repinError = "Amberwall couldn't finish the check"
)

// repinCauses is each cause of an unconfirmed re-pin, in the words of M5c
// §3.3's sentences, as a clause.
var repinCauses = map[trustCause]repinError{
	causeDisagrees:        "the router says it is using a different certificate from the one Amberwall was shown",
	causeHostKeyChanged:   "the router's identity changed completely, as if it was reset or replaced",
	causeAuthRefused:      "the router no longer accepts Amberwall's key",
	causeSSHUnreachable:   "Amberwall couldn't reach the router's secure shell to check",
	causeAnswerUnreadable: "the router's answer couldn't be read",
}

// repinRefused is the re-pin's error for out, a check that did not confirm.
// Every outcome is an error, including one that concluded nothing: the
// re-pin fails closed (M5c §3.7).
func repinRefused(out trustOutcome) error {
	switch out.state {
	case trustUnconfirmed:
		if e, ok := repinCauses[out.cause]; ok {
			return e
		}
	case trustUnreachable:
		return errRepinUnreachable
	case trustMoved:
		return errRepinMoved
	case trustStale:
		return errRepinStale
	}
	return errRepinUnfinished
}

// lockConnect takes connectMu, waiting for it while ctx lasts (M5c §3.7: "It
// waits for connectMu within its context's deadline, instead of TryLock"). It
// is false, with the lock not taken, when ctx ends first.
func (m *routerManager) lockConnect(ctx context.Context) bool {
	if m.connectMu.TryLock() {
		return true
	}
	t := time.NewTicker(connectLockPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			if m.connectMu.TryLock() {
				return true
			}
		}
	}
}

// repinREST is reconcile.ManagerConfig.RepinREST, the re-pin of the audit's
// certificate fix and of its rollback, as the verified check (M5c §3.7).
// want is the certificate the router must name: the fix's new one, or the
// one it replaced once the guard has put the change back. A router that
// presents the pinned certificate needs no re-pin, whatever want is.
// Otherwise the pin moves only when the router's secure shell names want,
// with the fingerprint the router presents both times, as a check confirms
// (§3.2 steps 3 to 7), and then through the same guarded write, swapPin.
// Anything else fails closed and says why: reconcile fails the probe with
// it, and the guard puts the fix back.
//
// It runs inside the apply, so it makes no busy check (§3.2 step 1): the
// apply it would find is its own. It asks the router with connectMu free,
// as every check does, and then waits for the lock within ctx, so a
// background check or a Connect that holds it for a moment does not fail
// the probe. A re-pin that goes through is concluded as a check's
// confirmation is: router_certificate_changed is raised, and an identity
// alarm open about the certificate closes (§3.4).
//
// pinnedBefore is the fingerprint pinned when the fix began, which
// reconcile hands the rollback's re-pin, and "" for the fix's own. A re-pin
// that confirms it puts the router back on a certificate Amberwall trusted
// already (ruling PW-67, the owner's decision): it is recorded as any
// re-pin is, and reported restored, so the engine raises nothing for it
// and retires the alarm the fix's own re-pin raised.
func (m *routerManager) repinREST(ctx context.Context, want, pinnedBefore string) error {
	conn, err := m.load(ctx)
	if err != nil {
		return err
	}
	if !conn.configured {
		return errors.New("no router is connected yet")
	}
	if conn.fromEnv {
		return errRepinFromEnv
	}
	ep := trustEpisode{kind: certificateEpisode, host: conn.host, pinned: conn.restFP}
	first, err := m.fetchPresented(ctx, conn)
	if err != nil {
		return repinRefused(fetchFailed(ctx, ep, err))
	}
	if strings.EqualFold(first, conn.restFP) {
		// The router presents the pinned certificate: the rollback after a
		// re-pin that was refused ends here.
		return nil
	}
	if want == "" {
		return errRepinNoName
	}
	ep.presented = first
	out, vouched := m.vouch(ctx, ep, conn, first)
	if !vouched {
		return repinRefused(out)
	}
	if out.certificate != want {
		return fmt.Errorf("the router says its web service uses the certificate %q, not %q", out.certificate, want)
	}
	if !m.lockConnect(ctx) {
		return errRepinLockTimeout
	}
	defer m.connectMu.Unlock()
	if out = m.swapPin(ctx, ep, first, want); out.state != trustConfirmed {
		return repinRefused(out)
	}
	// A confirmed fingerprint is never "", so the fix's own re-pin, handed
	// "", is never restored.
	out.restored = strings.EqualFold(out.presented, pinnedBefore)
	// Concluded as the worker concludes (consider): after the settings
	// changed, under trustEndMu, so a check that looked at them before has
	// its report queued first (ruling PW-47).
	m.trustEndMu.Lock()
	defer m.trustEndMu.Unlock()
	c := trustConclusion{episode: ep, outcome: out, at: time.Now()}
	m.trustMu.Lock()
	m.trustLast[certificateEpisode] = c
	m.trustMu.Unlock()
	m.concluded(c)
	return nil
}
