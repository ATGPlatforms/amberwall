package reconcile

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// changedWhileWaitingWords is what an apply refused after waiting for safe
// mode says, in the push and on the screens, word for word.
const changedWhileWaitingWords = "The router changed while Amberwall was waiting for safe mode, so Amberwall changed nothing. Try again."

// heldGuard is a safe-mode guard whose takes answer in turn, as a router's
// do while another session holds safe mode: each Open returns the next of
// opens, and the last one for good. recordingGuard records every call.
type heldGuard struct {
	recordingGuard
	opens []error
	taken int
}

func (g *heldGuard) Open(context.Context) error {
	g.calls = append(g.calls, "open")
	err := g.opens[min(g.taken, len(g.opens)-1)]
	g.taken++
	return err
}

// TestWaitedGuardChecksTheRouterAgainAfterAHeldAnswer drives the wrapper
// through openGuard, as Apply does, with the waits replaced. Once a take has
// answered held, the take that works reads the router again. The router as
// the plan read it lets the apply go ahead; a changed router, or one that
// can't be read, has safe mode released and the apply refused. A guard never
// held reads nothing. wantWords is what the household is told.
func TestWaitedGuardChecksTheRouterAgainAfterAHeldAnswer(t *testing.T) {
	const heldWords = "The router was still undoing a change that didn't go through, so Amberwall changed nothing. Try again in a few minutes."
	held := fmt.Errorf("reconcile: could not put the router into safe mode: %w", routeros.ErrSafeModeHeld)
	refused := errors.New("reconcile: could not put the router into safe mode: dial +ct: connection refused")
	reset := errors.New("print ip/firewall/filter: connection reset by peer")
	certificate := &routeros.CertificateMismatchError{Pinned: strings.Repeat("a", 64), Presented: strings.Repeat("c", 64)}
	released := errors.New("routeros: safe mode release: EOF")
	cases := []struct {
		name      string
		opens     []error // what each take answers, in turn; the last one repeats
		now       string  // the router's hash read again; the plan's is "reviewed"
		readErr   error   // what the read again fails with
		commitErr error   // what the wrapped guard's release fails with
		wantErr   []error // each must be in Open's error chain; none for an apply that goes ahead
		wantReads int
		wantCalls string // the wrapped guard's
		wantWords string // failureWords of Open's error
	}{
		{name: "held, then open, and the router is as it was", opens: []error{held, nil}, now: "reviewed",
			wantReads: 1, wantCalls: "open,open"},
		{name: "held, then open, and the router has changed", opens: []error{held, nil}, now: "changed",
			wantErr: []error{ErrRouterChangedWhileWaiting}, wantReads: 1, wantCalls: "open,open,commit",
			wantWords: changedWhileWaitingWords},
		{name: "held, then open, and the router can't be read again", opens: []error{held, nil}, readErr: reset,
			wantErr: []error{ErrRouterChangedWhileWaiting, reset}, wantReads: 1, wantCalls: "open,open,commit",
			wantWords: changedWhileWaitingWords},
		{name: "held, then open, and the read again is refused on the certificate pin", opens: []error{held, nil},
			readErr: certificate, wantErr: []error{ErrRouterChangedWhileWaiting, certificate}, wantReads: 1,
			wantCalls: "open,open,commit", wantWords: certificateWords},
		{name: "held, then open, the router has changed, and the release fails", opens: []error{held, nil},
			now: "changed", commitErr: released, wantErr: []error{ErrRouterChangedWhileWaiting, released},
			wantReads: 1, wantCalls: "open,open,commit", wantWords: changedWhileWaitingWords},
		{name: "held, then refused", opens: []error{held, refused}, now: "changed",
			wantErr: []error{refused}, wantCalls: "open,open", wantWords: refused.Error()},
		{name: "held for the whole minute", opens: []error{held}, now: "changed",
			wantErr: []error{routeros.ErrSafeModeHeld}, wantCalls: strings.Repeat("open,", 8) + "open",
			wantWords: heldWords},
		{name: "never held", opens: []error{nil}, now: "changed", wantCalls: "open"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			noHeldWaits(t)
			inner := &heldGuard{recordingGuard: recordingGuard{kind: GuardSafeMode, commitErr: c.commitErr}, opens: c.opens}
			reads := 0
			g := &waitedGuard{Guard: inner, want: "reviewed", reread: func(context.Context) (string, error) {
				reads++
				return c.now, c.readErr
			}}
			err := openGuard(context.Background(), g, func() {})
			for _, want := range c.wantErr {
				if !errors.Is(err, want) {
					t.Errorf("Open = %v, want %v in its chain", err, want)
				}
			}
			if len(c.wantErr) == 0 && err != nil {
				t.Errorf("Open = %v, want the apply to go ahead", err)
			}
			if err != nil {
				if got := failureWords(err); got != c.wantWords {
					t.Errorf("words = %q, want %q", got, c.wantWords)
				}
			}
			if reads != c.wantReads {
				t.Errorf("%d reads again, want %d", reads, c.wantReads)
			}
			if got := strings.Join(inner.calls, ","); got != c.wantCalls {
				t.Errorf("the wrapped guard saw %s, want %s", got, c.wantCalls)
			}
		})
	}
}

// TestWaitedGuardIsTheWrappedGuardButForOpen: Apply asks its guard for its
// kind, its line and its restore time, and to keep or drop the change, and
// the wrapper answers each with the wrapped guard's own. The kind is one the
// wrapper never wraps, so an answer of its own would show.
func TestWaitedGuardIsTheWrappedGuardButForOpen(t *testing.T) {
	at := time.Date(2026, 10, 28, 21, 0, 0, 0, time.UTC)
	released := errors.New("routeros: safe mode release: EOF")
	inner := &recordingGuard{kind: GuardScheduler, restoreAt: at, commitErr: released}
	g := &waitedGuard{Guard: inner, want: "reviewed", reread: func(context.Context) (string, error) {
		t.Error("only Open reads the router again")
		return "", nil
	}}
	ctx := context.Background()
	if err := g.Commit(ctx); !errors.Is(err, released) {
		t.Errorf("Commit = %v, want the wrapped guard's %v", err, released)
	}
	if err := g.Abort(ctx); err != nil {
		t.Errorf("Abort = %v", err)
	}
	if got := strings.Join(inner.calls, ","); got != "commit,abort" {
		t.Errorf("the wrapped guard saw %s, want commit,abort", got)
	}
	if g.Kind() != GuardScheduler || g.Describe() != "test guard" || !g.RestoreAt().Equal(at) {
		t.Errorf("kind %q, line %q, restore at %v; want the wrapped guard's %q, %q, %v",
			g.Kind(), g.Describe(), g.RestoreAt(), GuardScheduler, "test guard", at)
	}
}

// TestWaitedGuardRefusalEndsTheWaitWhenTheReleaseGaveUp drives the real
// safe-mode guard, wrapped as an apply wraps it, through openGuard. A take
// answers held, the next opens on a router that has changed, so the wrapper
// releases safe mode; the release fails, and its confirmation gives up on
// held answers. The refusal carries that held answer in its chain, and still
// ends the wait: no take follows the confirmation's.
func TestWaitedGuardRefusalEndsTheWaitWhenTheReleaseGaveUp(t *testing.T) {
	noHeldWaits(t)
	conn := fakeSafeMode{commitErr: errors.New("routeros: safe mode release: EOF")}
	takes := 0
	inner := newSafeModeGuardWith(func(context.Context) (safeModeConn, error) {
		if takes++; takes == 2 {
			return &conn, nil
		}
		return nil, routeros.ErrSafeModeHeld
	})
	reads := 0
	g := &waitedGuard{Guard: inner, want: "reviewed", reread: func(context.Context) (string, error) {
		reads++
		return "changed", nil
	}}
	err := openGuard(context.Background(), g, func() {})
	if !errors.Is(err, ErrRouterChangedWhileWaiting) || !errors.Is(err, routeros.ErrSafeModeHeld) {
		t.Errorf("openGuard = %v, want the refusal, with the confirmation's held answer in its chain", err)
	}
	if reads != 1 {
		t.Errorf("%d reads again, want 1", reads)
	}
	// The held take, the one that opened, and the confirmation's: one, and
	// one after each wait.
	if want := 2 + 1 + len(safeModeHeldWaits()); takes != want {
		t.Errorf("%d takes, want %d", takes, want)
	}
	if got := strings.Join(conn.calls, ","); got != "commit" {
		t.Errorf("the connection saw %s, want commit", got)
	}
}

// noHeldWaits replaces openGuard's waits for the rest of t, so no test waits
// for safe mode for real.
func noHeldWaits(t *testing.T) {
	t.Helper()
	saved := safeModeHeldSleep
	t.Cleanup(func() { safeModeHeldSleep = saved })
	safeModeHeldSleep = func(context.Context, time.Duration) error { return nil }
}

// heldOnce is a Manager's guard for a test where someone else holds safe
// mode when Amberwall applies: the real safe-mode guard on a fake connection,
// whose first take answers held after running during (what happens on the
// router while Amberwall waits; nil for nothing), and whose later takes open.
// conn records each release.
type heldOnce struct {
	during func()
	takes  int
	conn   fakeSafeMode
}

// guard is the Manager's newGuard seam.
func (h *heldOnce) guard(GuardKind, int64) Guard {
	return newSafeModeGuardWith(func(context.Context) (safeModeConn, error) {
		if h.takes++; h.takes > 1 {
			return &h.conn, nil
		}
		if h.during != nil {
			h.during()
		}
		return nil, routeros.ErrSafeModeHeld
	})
}

// typedInWinbox adds a firewall row to f, as someone at the router would.
func typedInWinbox(f *routeros.Fake) {
	f.Tables["ip/firewall/filter"] = append(f.Tables["ip/firewall/filter"],
		routeros.Object{".id": "*zz", "chain": "forward", "action": "drop", "comment": "typed in winbox"})
}
