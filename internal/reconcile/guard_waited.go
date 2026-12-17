package reconcile

import (
	"context"
	"errors"
	"fmt"

	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// ErrRouterChangedWhileWaiting is what an apply's safe-mode guard returns
// when the apply had to wait for safe mode, and the router, read again once
// safe mode opened, no longer matched the read the change was planned from,
// or could not be read again. Safe mode was released with nothing written.
var ErrRouterChangedWhileWaiting = errors.New("reconcile: the router changed while Amberwall was waiting for safe mode")

// routerChangedWhileWaitingWords is what an apply reports for
// ErrRouterChangedWhileWaiting. Like safeModeHeldWords, it reads on its own,
// after the sentence the push and the screens say for the change's outcome.
const routerChangedWhileWaitingWords = "The router changed while Amberwall was waiting for safe mode, so Amberwall changed nothing. Try again."

// waitedGuard is the safe-mode guard as an apply opens it. While another
// session holds safe mode, openGuard waits, and the router can change in the
// meantime: that session can keep its own changes, or RouterOS can finish
// undoing one that didn't go through. So when a take succeeds after a held
// answer, Open reads the router again and refuses a plan made against a
// router that is no longer there. A guard that was never held reads nothing.
// Everything but Open and Stage is the wrapped guard's own.
type waitedGuard struct {
	Guard
	want     string                                // the hash of the read the plan was made from
	reread   func(context.Context) (string, error) // that read again, as a hash
	held     bool                                  // a take has answered that safe mode is held
	released bool                                  // Open refused the plan; set before safe mode is let go, so a panic in that release still reads as nothing written
}

// checkAfterWaiting wraps g so that an apply that had to wait for safe mode
// reads the router again once it opens, against the read its plan was made
// from, and refuses a plan the router has moved on from.
func checkAfterWaiting(g Guard, c routeros.Client, planned Live) Guard {
	return &waitedGuard{
		Guard: g,
		// The plan's own read again, menus and all, so the two hashes
		// compare.
		want: planned.Hash(),
		reread: func(ctx context.Context) (string, error) {
			live, err := ReadLive(ctx, c, render.Managed())
			if err != nil {
				return "", err
			}
			return live.Hash(), nil
		},
	}
}

// Open opens the wrapped guard. An answer that safe mode is held goes back
// as it came, so openGuard waits and tries again; when a later take succeeds,
// the router is read again before anything is written. A router that changed,
// or could not be read, has safe mode released with nothing written, and the
// apply is refused.
func (g *waitedGuard) Open(ctx context.Context) error {
	err := g.Guard.Open(ctx)
	if errors.Is(err, routeros.ErrSafeModeHeld) {
		g.held = true
	}
	if err != nil || !g.held {
		return err
	}
	hash, err := g.reread(ctx)
	switch {
	case err != nil:
		err = fmt.Errorf("%w: %w", ErrRouterChangedWhileWaiting, err)
	case hash != g.want:
		err = ErrRouterChangedWhileWaiting
	default:
		return nil
	}
	g.released = true
	cerr := g.Commit(ctx)
	if cerr != nil {
		return errors.Join(err, cerr)
	}
	return err
}

// Stage is the wrapped guard's, except after Open refused a plan: safe mode
// was let go with nothing written, so the change never started.
func (g *waitedGuard) Stage() GuardStage {
	if g.released {
		return StageNotOpened
	}
	return g.Guard.Stage()
}
