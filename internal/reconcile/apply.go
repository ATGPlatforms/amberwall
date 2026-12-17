package reconcile

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"syscall"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/rosprop"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// OpTimeout bounds one operation and ApplyBound the whole apply (spec §4:
// 30 s per op, 10 min per apply). They are vars only so tests can shrink them;
// production never changes them, and SchedulerRestoreDelay is chosen so the
// scheduler guard can never fire inside ApplyBound.
var (
	OpTimeout  = 30 * time.Second
	ApplyBound = 10 * time.Minute
)

// SafeModeHeldWait is how long, in all, Apply waits for a router that still
// holds safe mode, because it is still undoing a change that didn't go
// through (launch-safety spec O2). It sits well inside ApplyBound.
const SafeModeHeldWait = 60 * time.Second

// safeModeHeldWaiting is the one progress message an apply sends when it
// starts to wait for safe mode.
const safeModeHeldWaiting = "Waiting for the router to finish undoing the last change…"

// safeModeHeldWords is what an apply reports when safe mode was still held
// after SafeModeHeldWait.
const safeModeHeldWords = "The router was still undoing a change that didn't go through, so Amberwall changed nothing. Try again in a few minutes."

// safeModeHeldSleep waits d, or until ctx ends, when it returns ctx's error.
// It is a variable so that tests can replace it, and no test waits for real.
var safeModeHeldSleep = func(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// applyNow is the clock an apply measures how long its change has run with,
// to tell a router that restarted during the change from one that did not.
// It is a variable so that tests can move it on with their waits.
var applyNow = time.Now

// Outcome is what is known of the router after a change that did not work:
// whether it was put back, and how Amberwall knows. The screens and the push
// word a failed change by it, and only OutcomePutBack says it was put back.
// A change that worked has none.
type Outcome string

// The outcomes of a change that did not work.
const (
	// OutcomeNotStarted: the guard never opened, so nothing was written.
	OutcomeNotStarted Outcome = "not-started"
	// OutcomePutBack: safe mode put the change back. A new session took safe
	// mode once the change's session was dropped, and the router had been up
	// at least as long as the change had run, so it did not restart.
	OutcomePutBack Outcome = "put-back"
	// OutcomeRestarted: safe mode, and the router restarted during the
	// change, so it may have kept part of it: once a new session could take
	// safe mode, its uptime was shorter than the change had run.
	OutcomeRestarted Outcome = "restarted"
	// OutcomeUnconfirmed: safe mode, and the put-back could not be confirmed:
	// the router still held safe mode after SafeModeHeldWait, or did not say
	// how long it had been up.
	OutcomeUnconfirmed Outcome = "unconfirmed"
	// OutcomeScheduled: the scheduler guard, whose restore puts the change
	// back at Result.RestoreAt.
	OutcomeScheduled Outcome = "scheduled"
	// OutcomeUnprotected: no guard, so the router keeps whatever part of the
	// change went through.
	OutcomeUnprotected Outcome = "unprotected"
	// OutcomeReleaseFailed: the check after the change passed, but keeping
	// the change failed, so RouterOS keeps it or undoes it on its own clock.
	OutcomeReleaseFailed Outcome = "release-failed"
	// OutcomeNothingSent: the plan had no operations, so nothing was sent,
	// and the router failed the check that comes before such a change is
	// recorded (GuardNothingToSend).
	OutcomeNothingSent Outcome = "nothing-sent"
)

// Progress is one SSE "apply" event.
type Progress struct {
	Phase   string `json:"phase"` // started|op|probe|committing|done|reverting|aborted|failed
	Index   int    `json:"index"`
	Total   int    `json:"total"`
	Op      string `json:"op,omitempty"`
	Message string `json:"message,omitempty"`
	// Restored marks the event that ends a list sync: it puts back the last
	// apply's progress, and no change ended with it. Only that event carries
	// it; ApplyState's own Progress never does.
	Restored bool `json:"restored,omitempty"`
	// Outcome, Words, Warnings and RestoreAt are the Result's. Apply's event
	// that ends a change that did not work carries its Outcome, Words and
	// RestoreAt, and the last event of every change, finishApply's, carries
	// all four.
	Outcome   Outcome    `json:"outcome,omitempty"`
	Words     string     `json:"words,omitempty"`
	Warnings  []Warning  `json:"warnings,omitempty"`
	RestoreAt *time.Time `json:"restoreAt,omitempty"`
	// Draft marks every event of an apply of the change waiting for review,
	// StartApply's. A fix from the security check and a pause run while that
	// change waits, and their events carry none: the waiting change's card
	// speaks only of its own apply.
	Draft bool `json:"draft,omitempty"`
}

// Result is the outcome recorded with the version. Every result Apply or
// runApply records that is not OK has an Outcome; a take-over's hold
// records its own result, which has none.
//
// Words is the household sentence failureWords has of its own for the
// error, and is empty when the error keeps its own words. The screens show
// Words in the open, and Error under Technical details when it says
// something else.
//
// RestoreAt is a pointer, not a plain time.Time: encoding/json's omitempty
// does not treat a zero time.Time as empty (it is a struct, not one of the
// types omitempty recognises), so a bare time.Time field would serialise on
// every result, including safe-mode and none, which never have a restore,
// and a change that was kept, which nothing will put back.
type Result struct {
	OK        bool        `json:"ok"`
	Guard     GuardKind   `json:"guard"`
	Ops       []string    `json:"ops"`
	FailedOp  *Op         `json:"failedOp,omitempty"`
	Error     string      `json:"error,omitempty"`
	Words     string      `json:"words,omitempty"`
	Outcome   Outcome     `json:"outcome,omitempty"`
	Probe     ProbeResult `json:"probe"`
	Warnings  []Warning   `json:"warnings,omitempty"`
	RestoreAt *time.Time  `json:"restoreAt,omitempty"`
}

// Warning is one thing a change has to tell the household that did not stop
// it. Words is the household's sentence, which the screens show in the open.
// Detail is the error behind it, when there is one, which they show under
// Technical details.
type Warning struct {
	Words  string `json:"words"`
	Detail string `json:"detail,omitempty"`
}

// errorWarning is the Warning that says words about err. A refusal on one of
// the router's pins adds its household sentence to words and keeps no detail,
// since the refusal's own error carries both fingerprints. Any other error is
// the detail, on one line.
func errorWarning(words string, err error) Warning {
	if mismatch, ok := MismatchWords(err); ok {
		return Warning{Words: words + " " + mismatch}
	}
	return Warning{Words: words, Detail: strings.ReplaceAll(err.Error(), "\n", "; ")}
}

// releaseFailedWords is what a change says when its protection could not be
// let go cleanly: safe mode's Abort failed.
const releaseFailedWords = "Amberwall could not release the change's protection cleanly."

// masked is r as it may be shown: MaskSecrets over its error and over every
// warning's words and detail. GET /api/v1/apply/current serves the published
// Result to every signed-in browser, so no text reaches it unmasked
// (launch-safety spec S5). A plain sentence comes out unchanged. The warnings
// are a new slice, so the caller's own Result is left as it was.
func (r Result) masked() Result {
	r.Error = MaskSecrets(r.Error)
	var warnings []Warning
	for _, w := range r.Warnings {
		warnings = append(warnings, Warning{Words: MaskSecrets(w.Words), Detail: MaskSecrets(w.Detail)})
	}
	r.Warnings = warnings
	return r
}

// Apply executes plan under g, probes, then commits or aborts. A router that
// still holds safe mode is waited for first, as openGuard says (launch-safety
// spec O2).
//
// Each of before runs once the guard is open and before the first write,
// within OpTimeout: it reads what the probe compares with.
//
// A write whose answer is lost (lostAnswer) is not yet an error: the router
// may have made it, so confirmLostWrite asks the router first, and the apply
// goes on when the router holds it. Under safe mode it also asks how long the
// router has been up: a restart ends safe mode, so a router that may have
// restarted meanwhile stops the change (restartedSince).
//
// Failure handling is master §7.7: an operation error skips the remaining
// operations, aborts the guard, and reports the failing operation together with
// RouterOS's own message, verbatim but for the operation's secret values,
// which maskedFailure masks (bench finding 45). All operations are REST, so
// SSH's script error surface is not on this path. A refusal on the certificate
// pin, here or in the guard, or on the host key pin as safe mode opens, is not
// RouterOS's message: failureWords puts it in plain words, and Words carries
// those words on their own. Every result that is not OK, and every event that
// ends one, says what is known of the router afterwards (Outcome).
func Apply(ctx context.Context, c routeros.Client, plan Plan, g Guard,
	probe func(context.Context) ProbeResult, progress func(Progress), before ...func(context.Context)) Result {

	ctx, cancel := context.WithTimeout(ctx, ApplyBound)
	defer cancel()
	total := plan.OpCount()
	res := Result{Guard: g.Kind()}
	emit := func(p Progress) {
		p.Total = total
		if progress != nil {
			progress(p)
		}
	}
	emit(Progress{Phase: "started", Message: g.Describe()})

	if err := openGuard(ctx, g, func() { emit(Progress{Phase: "started", Message: safeModeHeldWaiting}) }); err != nil {
		res.Error = failureWords(err)
		res.Words = failureSentence(err)
		res.Outcome = OutcomeNotStarted
		emit(Progress{Phase: "failed", Message: res.Error, Words: res.Words, Outcome: res.Outcome})
		return res
	}
	began := applyNow()
	// Guard.RestoreAt() is "scheduler guard only; zero otherwise" (guard.go),
	// so every other kind leaves Result.RestoreAt nil rather than a
	// zero-valued pointer.
	if t := g.RestoreAt(); !t.IsZero() {
		res.RestoreAt = &t
	}
	for _, read := range before {
		if read != nil {
			readCtx, readCancel := context.WithTimeout(ctx, OpTimeout)
			read(readCtx)
			readCancel()
		}
	}

	fail := func(op *Op, err error) Result {
		res.Error = maskedFailure(op, failureWords(err))
		res.Words = failureSentence(err)
		res.FailedOp = maskedFailedOp(op)
		// Safe mode puts the change back on the router's own clock, and Abort
		// waits for it, so the screens say so in the meantime. The scheduler
		// guard puts it back only later, when its restore runs, and with no
		// guard there is nothing to put back.
		if g.Kind() == GuardSafeMode {
			emit(Progress{Phase: "reverting", Message: res.Error})
		}
		aerr := g.Abort(ctx)
		if aerr != nil {
			res.Warnings = append(res.Warnings, errorWarning(releaseFailedWords, aerr))
		}
		res.Outcome = guardOutcome(g.Kind())
		if g.Kind() == GuardSafeMode {
			res.Outcome = safeModeOutcome(ctx, c, aerr, began)
		}
		emit(Progress{Phase: "aborted", Message: res.Error, Words: res.Words, Outcome: res.Outcome, RestoreAt: res.RestoreAt})
		return res
	}

	ids := map[string]string{} // ref → .id, for rows created in this apply
	// adopted holds the rows this apply took over in place rather than created
	// — the one confirmed case being recoverDHCPClientCollision, which adopts
	// the router's own DHCP client on the WAN interface with a Set because
	// removing it leaves REST unreachable for over a minute. A remove naming
	// one of them would delete what was just adopted, because adds run before
	// removes (spec §4.2): a re-assert with "also remove anything that was
	// added" ticked carries exactly that pair. Keyed by menu path as well as
	// id, because a RouterOS .id is only unique within its own menu.
	adopted := map[string]bool{}
	for i := range plan.Ops {
		op := plan.Ops[i]
		emit(Progress{Phase: "op", Index: i + 1, Op: op.Line()})
		if op.Kind == OpRemove && adopted[op.Path+"|"+op.ID] {
			// Reported, not dropped: the owner asked for that row to be gone
			// and it is still there, under Amberwall's own tag now.
			res.Warnings = append(res.Warnings, Warning{
				Words: "Amberwall left one setting in place that this change was to remove, because the same " +
					"change had just taken it over.",
				Detail: "one " + op.Menu + " row was taken over rather than removed: this apply had already adopted " +
					"that same row in place, and removing it would have deleted what it had just adopted"})
			continue
		}
		opCtx, opCancel := context.WithTimeout(ctx, OpTimeout)
		err := execOp(opCtx, c, op, ids, adopted)
		opCancel()
		if lostAnswer(err) {
			err = confirmLostWrite(ctx, c, op, err)
			if err == nil && g.Kind() == GuardSafeMode && restartedSince(ctx, c, began) {
				err = errRestartedDuringChange
			}
		}
		if err != nil {
			return fail(&plan.Ops[i], fmt.Errorf("%s: %w", op.Line(), err))
		}
		res.Ops = append(res.Ops, op.Line())
	}

	emit(Progress{Phase: "probe"})
	res.Probe = probe(ctx)
	if !res.Probe.OK {
		err := fmt.Errorf("the router was not healthy after the change: %s", probeFailure(res.Probe))
		if total == 0 {
			// Nothing was sent, so there was no change to be after.
			err = fmt.Errorf("the router was not healthy: %s", probeFailure(res.Probe))
		}
		if refusal := probeRefusal(res.Probe); refusal != nil {
			err = fmt.Errorf("%w: %w", err, refusal)
		}
		return fail(nil, err)
	}
	// A passing probe can still have something worth telling the owner —
	// that must reach the apply's own Result.Warnings, not be dropped just
	// because it did not fail the probe. A probe's warnings are household
	// sentences already.
	for _, w := range res.Probe.Warnings {
		res.Warnings = append(res.Warnings, Warning{Words: w})
	}

	emit(Progress{Phase: "committing"})
	if err := g.Commit(ctx); err != nil {
		if g.Stage() != StageRestoreRemoved {
			// A failed commit degrades into a revert (the safe-mode session
			// closes either way), so report it as a failure rather than a
			// success. The change was made, so of failureWords' sentences only
			// a pin's fits: the confirmation after a release that failed can
			// end with safe mode still held, and that sentence says Amberwall
			// changed nothing.
			res.Error = err.Error()
			if words, ok := MismatchWords(err); ok {
				res.Error, res.Words = words, words
			}
			res.Outcome = OutcomeReleaseFailed
			emit(Progress{Phase: "failed", Message: res.Error, Words: res.Words, Outcome: res.Outcome, RestoreAt: res.RestoreAt})
			return res
		}
		// The scheduler guard had removed its restore's job, so nothing will
		// put the change back: it is kept, and only the restore point is left.
		res.Warnings = append(res.Warnings, restorePointLeft(err.Error()))
	}
	// Nothing will put a kept change back, so it gives no restore time.
	res.RestoreAt = nil
	res.OK = true
	emit(Progress{Phase: "done", Index: total})
	return res
}

// restorePointLeft is the warning for a change the scheduler guard kept
// without deleting its restore point; detail says why. The scheduler guard's
// next Open removes every restore point an earlier apply left.
func restorePointLeft(detail string) Warning {
	return Warning{Words: "The change was kept, but Amberwall could not delete the copy of your router's settings " +
		"it saved before the change. It will try again the next time it saves one.", Detail: detail}
}

// guardOutcome is what a guard's kind alone says of a failed change it has
// let go. Safe mode's put-back is unconfirmed until the router is asked
// (safeModeOutcome).
func guardOutcome(kind GuardKind) Outcome {
	switch kind {
	case GuardSafeMode:
		return OutcomeUnconfirmed
	case GuardScheduler:
		return OutcomeScheduled
	case GuardNothingToSend:
		return OutcomeNothingSent
	}
	return OutcomeUnprotected
}

// safeModeOutcome is what is known of the router once safe mode has let a
// failed change go: aerr is what the guard's Abort returned, and began is when
// the guard opened. A confirmation that gave up leaves the put-back
// unconfirmed. Otherwise the router is asked how long it has been up, on a
// context the apply's own end does not end: up for less time than the change
// has run means it restarted during the change, and a router that does not
// say leaves the put-back unconfirmed.
func safeModeOutcome(ctx context.Context, c routeros.Client, aerr error, began time.Time) Outcome {
	if errors.Is(aerr, errPutBackUnconfirmed) {
		return OutcomeUnconfirmed
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), OpTimeout)
	defer cancel()
	rows, err := c.Print(ctx, "system/resource", &routeros.PrintOptions{PropList: []string{"uptime"}})
	if err != nil || len(rows) == 0 {
		return OutcomeUnconfirmed
	}
	up, ok := parseRouterOSDuration(rows[0]["uptime"])
	switch {
	case !ok:
		return OutcomeUnconfirmed
	case up < applyNow().Sub(began):
		return OutcomeRestarted
	}
	return OutcomePutBack
}

// openGuard opens g. While the router answers that safe mode is still held
// (routeros.ErrSafeModeHeld), it waits and tries again, for at most
// SafeModeHeldWait in all, and calls waiting once, before the first wait.
// Every attempt dials afresh: a failed Open holds nothing. Any other error
// returns at once, and so does the held one when the apply's context ends
// during a wait, or when it comes joined to ErrRouterChangedWhileWaiting: a
// waited guard's refusal, whose release then gave up on held answers. It
// never falls back to the scheduler guard, which takes a backup first and,
// during an unroll, could save a half-undone router.
func openGuard(ctx context.Context, g Guard, waiting func()) error {
	err := g.Open(ctx)
	for i, wait := range safeModeHeldWaits() {
		if !errors.Is(err, routeros.ErrSafeModeHeld) || errors.Is(err, ErrRouterChangedWhileWaiting) {
			break
		}
		if i == 0 {
			waiting()
		}
		if safeModeHeldSleep(ctx, wait) != nil {
			break
		}
		err = g.Open(ctx)
	}
	return err
}

// safeModeHeldWaits is the pause before each new attempt to open safe mode
// while the router still holds it: 2 s, 4 s and 8 s, then 10 s at a time, the
// last cut short so that they add up to SafeModeHeldWait.
func safeModeHeldWaits() []time.Duration {
	var waits []time.Duration
	var total time.Duration
	for next := 2 * time.Second; total < SafeModeHeldWait; next = min(2*next, 10*time.Second) {
		wait := min(next, SafeModeHeldWait-total)
		waits = append(waits, wait)
		total += wait
	}
	return waits
}

// lostAnswer reports whether err is a write's answer lost on its way back:
// the operation's time ran out, or the connection was reset or closed before
// the whole answer came. The router may have made the change all the same.
func lostAnswer(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// unreachable reports whether err is a request that never reached the
// router: Amberwall's computer had no way to it at that moment (its Wi-Fi
// dropped, say, or its network interface went down or lost its address), or
// nothing answered on the router's port. A write that fails so was never
// made, so only confirmLostWrite's re-reads try again.
func unreachable(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENETDOWN) ||
		errors.Is(err, syscall.EADDRNOTAVAIL)
}

// confirmLostWrite asks the router whether it made op, a write whose answer
// was lost (lost, the write's own error). It waits as openGuard waits for
// safe mode, then reads op's menu again and finds the row by op's identity,
// never by its .id. It returns nil when the router already holds the write:
// for an add or a set, the row is there with every value op planned, as the
// differ compares them; for a remove, no row answers to op's identity. Only a
// read whose answer is lost too, or that could not reach the router, is tried
// again, after the next wait. The whole check takes at most three operations'
// time, however long each read takes. A read that fails returns lost joined
// with the read's own error, so a refusal on the router's certificate still
// says so. Anything else returns lost: a wait the apply's end or the check's
// own bound cuts short, a row that doesn't hold the write, the waits running
// out, and at once, with no wait, a write it can't check: a move or a
// command, a menu Amberwall doesn't read, or a value the router never shows
// (a password, a key).
func confirmLostWrite(ctx context.Context, c routeros.Client, op Op, lost error) error {
	m, ok := render.MenuFor(op.Menu)
	if !ok {
		return lost
	}
	switch op.Kind {
	case OpAdd, OpSet, OpRemove:
	default:
		return lost
	}
	for k := range op.Props {
		if m.IsWriteOnly(k) {
			return lost
		}
	}
	// The waits and the reads together stop after three operations' time:
	// 90 seconds, of which the waits take 60.
	ctx, cancel := context.WithTimeout(ctx, 3*OpTimeout)
	defer cancel()
	for _, wait := range safeModeHeldWaits() {
		if safeModeHeldSleep(ctx, wait) != nil {
			return lost
		}
		readCtx, readCancel := context.WithTimeout(ctx, OpTimeout)
		st, err := readMenu(readCtx, c, m)
		readCancel()
		if lostAnswer(err) || unreachable(err) {
			continue
		}
		if err != nil {
			return errors.Join(lost, err)
		}
		var row Row
		found := false
		for _, r := range st.Rows {
			if r.Ref.String() == op.Ref {
				row, found = r, true
				break
			}
		}
		if op.Kind == OpRemove {
			if found {
				return lost
			}
			return nil
		}
		if !found || len(changedProps(m, op.Props, row.Props, nil)) > 0 {
			return lost
		}
		return nil
	}
	return lost
}

// certificateChangedWords is what an apply stopped by the router's
// certificate says, in the push and on the screens, in place of the error's
// own words, which carry both fingerprints, the request's URL and a menu path
// (M5c ruling PW-49). It is two whole sentences, so it reads right after the
// sentence the push and the screens say for the change's outcome.
const certificateChangedWords = "Amberwall was shown a different web certificate from the one it trusts for your router. It will check with the router over its secure connection before sending anything more."

// hostKeyChangedWords is certificateChangedWords' twin for the router's SSH
// host key (M5c ruling PW-65): what safe mode's connection says when the key
// it is shown is not the one pinned. It opens with the identity alarm's title
// and ends on the host-key cause of spec §3.3, and it promises no check over
// the secure connection, since that connection is the one in doubt.
const hostKeyChangedWords = "Amberwall couldn't confirm your router's identity. Its secure connection answered with a different key from the one Amberwall trusts, as if the router was reset or replaced."

// MismatchWords is the household's words for a refusal on one of the router's
// pins anywhere in err's chain: certificateChangedWords for the web
// certificate and hostKeyChangedWords for the SSH host key. ok is false for
// every other error. An apply's result reads them (failureWords), and so does
// the API's answer for an error it would otherwise pass on as it is (M5c
// ruling PW-65).
func MismatchWords(err error) (words string, ok bool) {
	var certificate *routeros.CertificateMismatchError
	if errors.As(err, &certificate) {
		return certificateChangedWords, true
	}
	var hostKey *routeros.HostKeyMismatchError
	if errors.As(err, &hostKey) {
		return hostKeyChangedWords, true
	}
	return "", false
}

// routerErrorText is the words to show for err when it came from the router:
// a refusal on one of the router's pins reads as MismatchWords says, in place
// of its own, which carry both fingerprints, the request's URL and a menu
// path. Every other error keeps its own words.
func routerErrorText(err error) string {
	if words, ok := MismatchWords(err); ok {
		return words
	}
	return err.Error()
}

// failureWords is what a failed apply reports for err: its household
// sentence (failureSentence), or err's own words when it has none.
func failureWords(err error) string {
	if words := failureSentence(err); words != "" {
		return words
	}
	return err.Error()
}

// failureSentence is the household sentence a failed apply has of its own for
// err: safe mode still held after SafeModeHeldWait reads as
// safeModeHeldWords, a refusal on either of the router's pins reads as
// MismatchWords says, and a router that changed while the apply waited for
// safe mode reads as routerChangedWhileWaitingWords. Every other error keeps
// its own words, and has none.
func failureSentence(err error) string {
	if errors.Is(err, routeros.ErrSafeModeHeld) {
		return safeModeHeldWords
	}
	if words, ok := MismatchWords(err); ok {
		return words
	}
	if errors.Is(err, ErrRouterChangedWhileWaiting) {
		return routerChangedWhileWaitingWords
	}
	return ""
}

// maskedFailedOp returns a copy of op with every write-only property's value
// replaced by a fixed placeholder, so Result.FailedOp never carries a
// passphrase/key/password in clear wherever it is later serialised — chiefly
// GET /apply/current, which hands the whole Result back verbatim with no
// audit row (I1, whole-branch review). The mask is applied once, here, at
// construction, rather than left to whichever formatting layer happens to
// read Props next. A copy, not a mutation of op itself: op may point directly
// into the plan's own Ops slice (the loop in Apply below takes &plan.Ops[i]),
// and the applier's own retry/describe paths still need the real value for
// anything that ran before this failure.
func maskedFailedOp(op *Op) *Op {
	if op == nil {
		return nil
	}
	cp := *op
	if len(op.Props) > 0 {
		menu, _ := render.MenuFor(op.Menu)
		cp.Props = make(map[string]string, len(op.Props))
		for k, v := range op.Props {
			if menu.IsWriteOnly(k) {
				v = "***"
			}
			cp.Props[k] = v
		}
	}
	return &cp
}

// maskedFailure is text, the words a failed op's error gave, with the value of
// each of the op's secrets replaced by the placeholder maskedFailedOp uses.
// RouterOS repeats a value it refuses in its own words ("invalid value … for
// …"), and those words become Result.Error, which GET /apply/current serves
// and the apply_failed alarm carries (bench finding 45). Secrets by name, as
// maskProp knows them, rather than every write-only property: two of those
// are yes/no switches, and masking "no" would mask it everywhere in the text.
// op is nil for a failure that is no operation's, such as a failed probe.
func maskedFailure(op *Op, text string) string {
	if op == nil {
		return text
	}
	for k, v := range op.Props {
		if v != "" && secretPropNames[k] {
			text = strings.ReplaceAll(text, v, "***")
		}
	}
	return text
}

// translateForWrite renames every key in props that names a Menu.RESTAlias
// property to the REST name RouterOS actually accepts, mirroring on write
// the same translation live.go's normalizeRow applies on read — both
// directions must agree, or a value written under the canonical (console)
// name and read back translated from the REST-only name never compares
// equal in changedProps, however leniently RouterOS itself happens to treat
// the write. Never mutates props: op.Props may still be read elsewhere (e.g.
// Describe/logging), always under its own canonical names.
func translateForWrite(m render.Menu, props map[string]string) map[string]string {
	if len(m.RESTAlias) == 0 {
		return props
	}
	out := make(map[string]string, len(props))
	for k, v := range props {
		if rest, ok := m.RESTAlias[k]; ok {
			k = rest
		}
		out[k] = v
	}
	return out
}

// dhcpClientAlreadyExists is the exact RouterOS 7.24.1 error text for
// /ip/dhcp-client's own "at most one client per interface" constraint.
const dhcpClientAlreadyExists = "dhcp-client on that interface already exists"

// recoverDHCPClientCollision handles the one RouterOS menu confirmed (Task
// 22 fix round 1) to enforce a hard uniqueness constraint that a from-
// scratch add can walk straight into: CHR creates its own (foreign,
// untagged) DHCP client on the WAN interface within seconds of any fresh
// boot, before Amberwall's own take-over script or a from-scratch converge
// gets a chance to add its differently-identified one, and RouterOS refuses
// the add outright rather than treating it as an update.
//
// Finds the conflicting row and retries the add immediately, in this same
// call — not a separate, earlier tidy-up step with a user-visible gap in
// between: pulling ether1's own DHCP lease and not immediately replacing it
// was confirmed, directly, to leave a real CHR unreachable well past any
// reasonable retry budget (REST's own 55s Client.Timeout, repeatedly).
// Anything other than this one exact, confirmed error passes through
// unchanged — this is a targeted recovery for a specific, understood
// constraint, not a general "retry any add failure".
func recoverDHCPClientCollision(ctx context.Context, c routeros.Client, path string, props map[string]string, addErr error) (string, error) {
	if path != "ip/dhcp-client" || !strings.Contains(addErr.Error(), dhcpClientAlreadyExists) {
		return "", addErr
	}
	iface := props["interface"]
	if iface == "" {
		return "", addErr
	}
	// PropList must name ".id" explicitly - confirmed directly against a
	// real CHR (Task 22 fix round 1): unlike routeros.Fake, RouterOS's own
	// REST API does not include .id in a .proplist-filtered response unless
	// it is asked for by name, the same reason live.go's proplist() always
	// prepends it for every managed menu's read.
	rows, err := c.Print(ctx, path, &routeros.PrintOptions{PropList: []string{".id", "interface"}, Query: []string{"interface=" + iface}})
	if err != nil || len(rows) == 0 {
		return "", addErr
	}
	// Adopt the existing row in place with a Set — same .id, comment now
	// aw:wan:dhcp-client — never remove it and add a fresh one, even
	// back-to-back in this same call: confirmed directly, twice, against a
	// real CHR, that removing an interface's own DHCP-assigned lease leaves
	// the router's REST API unreachable for well over a minute, however
	// quickly a replacement is added afterward — an interface-level
	// disruption, not just the one connection that issued the remove. A Set
	// changes only the dhcp-client's behavioural flags and comment, never
	// the lease itself, so the interface's connectivity is never touched.
	id := rows[0][".id"]
	if id == "" || c.Set(ctx, path, id, props) != nil {
		return "", addErr
	}
	return id, nil
}

// execOp runs one operation, resolving move refs lazily. adopted records the
// rows an add took over in place rather than created (see Apply); it may be
// nil when a caller has no removes to protect.
func execOp(ctx context.Context, c routeros.Client, op Op, ids map[string]string, adopted map[string]bool) error {
	menu, _ := render.MenuFor(op.Menu)
	switch op.Kind {
	case OpAdd:
		props := translateForWrite(menu, op.Props)
		id, err := c.Add(ctx, op.Path, props)
		if err != nil {
			id, err = recoverDHCPClientCollision(ctx, c, op.Path, props, err)
			if err == nil && adopted != nil {
				adopted[op.Path+"|"+id] = true
			}
		}
		if err != nil {
			return err
		}
		ids[op.Menu+"|"+op.Ref] = id
		return nil
	case OpSet:
		props := translateForWrite(menu, op.Props)
		if op.ID == "" && menu.Identity != render.Singleton {
			// A Set the differ deferred behind its menu's dependants
			// (deferLastProps: the bridge's vlan-filtering) names a row that
			// did not exist when the plan was built, so it carries no .id.
			// Resolve it the same way a move does — from what this apply
			// created, falling back to a fresh read — rather than PATCHING
			// path+"/" with an empty id, which RouterOS answers with a 500.
			//
			// The deferred Set is the only empty-id OpSet that reaches an
			// apply, not the only one Diff produces: a projection diff
			// (Options.Projection, spec §5's VersionDiff) emits them too, for
			// a non-addable row the older side never configured. Those exist
			// to be described and never run — no router is in the room for
			// one — so they never arrive here.
			id, err := resolveRef(ctx, c, op.Menu, op.Path, op.Ref, ids)
			if err != nil {
				return err
			}
			op.ID = id
		}
		if menu.Identity == render.Singleton {
			// A genuine "settings"-style singleton menu has no .id at all over
			// REST - confirmed against a real CHR 7.24.1 (Task 22) for
			// /system/identity, /system/clock, /ip/dns, /ipv6/settings and
			// more. Client.Set's ordinary path+"/"+id PATCH has nothing to
			// append there, and PATCHing path+"/" with an empty id fails
			// outright (500 Internal Server Error) instead of being treated as
			// "the router's one row". RouterOS's REST-documented way to change
			// one of these is POST path+"/set" with the properties as the
			// body - mechanically identical to any other menu command, just
			// at the menu's own "set" sub-path.
			_, err := c.Command(ctx, op.Path+"/set", props)
			return err
		}
		return c.Set(ctx, op.Path, op.ID, unsetNotSet(props))
	case OpRemove:
		return c.Remove(ctx, op.Path, op.ID)
	case OpCommand:
		// A menu command, not a row edit: there is no .id to resolve and no
		// RESTAlias to translate, because the arguments are the command's own
		// (/certificate/sign's "number", /certificate/import's "file-name"),
		// not properties of a row. RouterOS answers a command it refuses with
		// an ordinary REST error, so a failure fails the op — and with it the
		// apply — exactly like any other operation. Op.Expect covers the
		// commands that answer 200 and report having done nothing.
		rows, err := c.Command(ctx, op.Path, op.Props)
		if err != nil {
			return err
		}
		return checkExpected(op, rows)
	case OpMove:
		from, err := resolveRef(ctx, c, op.Menu, op.Path, op.Ref, ids)
		if err != nil {
			return err
		}
		before, err := resolveRef(ctx, c, op.Menu, op.Path, op.BeforeRef, ids)
		if err != nil {
			return err
		}
		return c.Move(ctx, op.Path, from, before)
	default:
		return fmt.Errorf("unknown operation %q", op.Kind)
	}
}

// unsetNotSet turns each NotSet property of a set into RouterOS's own unset,
// "!prop": "", inside the same PATCH as the rest (spec §3.6). RouterOS
// validates the end state of the one request, so a clear needs no operation of
// its own. An add has nothing to clear, and a singleton's POST <path>/set has
// no row to unset on, so only execOp's row set calls this.
func unsetNotSet(props map[string]string) map[string]string {
	out := make(map[string]string, len(props))
	for k, v := range props {
		if v == render.NotSet {
			out[rosprop.UnsetKey(k)] = ""
			continue
		}
		out[k] = v
	}
	return out
}

// checkExpected holds a command op's reply to what the op said it would do
// (Op.Expect). A counter that is absent, empty or zero means the command ran
// and achieved nothing, which must fail the operation — and with it the apply
// — rather than being reported as a success on the strength of the status
// code alone.
func checkExpected(op Op, rows []routeros.Object) error {
	for _, key := range op.Expect {
		got := ""
		for _, r := range rows {
			if v, ok := r[key]; ok {
				got = v
			}
		}
		if got == "" || got == "0" {
			return fmt.Errorf("the router reported %s=%q, so it did not do what was asked", key, got)
		}
	}
	return nil
}

// resolveRef turns an identity into the .id RouterOS wants for a move. Rows
// created earlier in this apply are in ids; anything else is re-read now,
// because a plan is built before any row it adds exists.
func resolveRef(ctx context.Context, c routeros.Client, menu, path, ref string, ids map[string]string) (string, error) {
	if id, ok := ids[menu+"|"+ref]; ok {
		return id, nil
	}
	m, ok := render.MenuFor(menu)
	if !ok {
		return "", fmt.Errorf("unmanaged menu %s", menu)
	}
	rows, err := c.Print(ctx, path, &routeros.PrintOptions{PropList: proplist(m), Query: m.ReadQuery})
	if err != nil {
		return "", err
	}
	for _, row := range rows {
		if m.Skipped(row) {
			continue
		}
		if refOfLive(m, row).String() == ref {
			ids[menu+"|"+ref] = row[".id"]
			return row[".id"], nil
		}
	}
	return "", fmt.Errorf("%s is no longer on the router", ref)
}

// errRestartedDuringChange: a write whose answer was lost turned out to be
// held, but the router may have restarted meanwhile, which ends safe mode.
var errRestartedDuringChange = errors.New("the router may have restarted during the change, which ends safe mode")

// restartedSince reports whether the router has been up for less time than
// the change has run, or does not say.
func restartedSince(ctx context.Context, c routeros.Client, began time.Time) bool {
	ctx, cancel := context.WithTimeout(ctx, OpTimeout)
	defer cancel()
	rows, err := c.Print(ctx, "system/resource", &routeros.PrintOptions{PropList: []string{"uptime"}})
	if err != nil || len(rows) == 0 {
		return true
	}
	up, ok := parseRouterOSDuration(rows[0]["uptime"])
	return !ok || up < applyNow().Sub(began)
}
