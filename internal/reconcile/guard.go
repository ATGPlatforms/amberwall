package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// GuardKind names the transaction guard an apply runs under.
type GuardKind string

// Guard kinds.
const (
	GuardSafeMode  GuardKind = "safe-mode"
	GuardScheduler GuardKind = "scheduler"
	GuardNone      GuardKind = "none"
	// GuardNothingToSend is a plan with no operations: a change the router
	// already has, which "Record this change" adds to the change history.
	// Nothing is written, so nothing needs protecting (NothingToSendGuard).
	GuardNothingToSend GuardKind = "nothing-to-send"
)

// MaxSafeModeOps is the hard gate below RouterOS's safe-mode action limit.
// Spike S2 measured the limit as a cliff, not a degradation: 120 REST changes
// inside one safe-mode session, then Abort, left all 120 in place — RouterOS
// had silently left safe mode and reverted nothing. 80 keeps a real margin.
const MaxSafeModeOps = 80

// SchedulerRestoreDelay is when the fallback guard's restore fires. It is the
// 10-minute apply bound plus the 20-second probe plus margin, so it can never
// fire mid-apply (spec §3; deviation §11.9 from master §7.3's 4 minutes). A
// var, not a const, only so a test can shrink it (the same reasoning as
// apply.go's OpTimeout/ApplyBound) — production never changes it.
var SchedulerRestoreDelay = 15 * time.Minute

// guardComment tags the guard's own scheduler object. Like every Amberwall
// object it is found by comment, never by .id.
const guardComment = "aw:guard:restore"

// restorePointPrefix starts the name of every restore point a scheduler
// guard saves: the manager names one restorePointPrefix and its Unix
// stamp, and the router stores it as that name and .backup.
const restorePointPrefix = "aw-pre-"

// restorePointFile matches a restore point's file on the router, and
// nothing else: not the take-over's aw-before-* copy, not an export, and
// not a household's own backup.
var restorePointFile = regexp.MustCompile(`^` + regexp.QuoteMeta(restorePointPrefix) + `[0-9]+\.backup$`)

// ErrTooLarge is returned when a plan exceeds the safe-mode gate and no
// fallback guard is available.
var ErrTooLarge = errors.New("reconcile: too large for a protected apply")

// ErrRestorePending is returned by the scheduler guard's Open when a restore
// armed by an earlier, aborted apply is still on the router. An armed restore
// means the router is about to reboot into its previous configuration on its
// own, so a second apply must not start: doing so would try to arm a second
// scheduler row under the same fixed name and fail, after already saving (and
// orphaning) a fresh backup. Task 13 maps this sentinel to a 409.
var ErrRestorePending = errors.New("reconcile: a restore from an earlier failed change is still pending — the router will reboot into its previous configuration; wait for it, or clear it if you are sure")

// GuardStage is how far a guard has got towards keeping a change. What a
// change that ends early says of the router follows its guard's stage, never
// the guard's kind alone.
type GuardStage string

// Guard stages, in the order a change reaches them.
const (
	// StageNotOpened: the guard has not opened, so nothing was written.
	StageNotOpened GuardStage = ""
	// StageOpened: the guard is open, so the change may be under way, and the
	// guard can still put it back.
	StageOpened GuardStage = "opened"
	// StageKeepingBegun: the check after the change passed and the guard has
	// begun to keep it, so the router may still undo it, or the scheduled
	// restore may still run.
	StageKeepingBegun GuardStage = "keeping begun"
	// StageRestoreRemoved: the scheduler guard has removed its restore's job,
	// so nothing will put the change back, and is removing the restore point.
	StageRestoreRemoved GuardStage = "restore removed"
	// StageKept: the guard has kept the change.
	StageKept GuardStage = "kept"
)

// Guard wraps an apply so a failure undoes it.
type Guard interface {
	Open(ctx context.Context) error
	Commit(ctx context.Context) error
	Abort(ctx context.Context) error
	Kind() GuardKind
	Describe() string // the preview's "how this is protected" line

	// Stage is how far the guard has got towards keeping the change.
	Stage() GuardStage
	// RestoreAt is when the scheduler guard's fallback restore fires, as a
	// real instant on the host's own clock: the router-local restore instant
	// translated back via /system/clock's gmt-offset when Open could read
	// it, or the host's clock at Open plus the delay otherwise (a failed
	// read, or a router that reports no gmt-offset). Scheduler guard only;
	// zero otherwise.
	RestoreAt() time.Time
}

// SchedulerAvailable reports whether the router's device-mode is *confirmed*
// to permit the scheduler fallback guard. It is the one rule both
// SelectGuard's callers and the audit's item fourteen (audit.go's
// auditDeviceMode) use — unified here because they used to disagree
// (m2b.md carry-forward): this function used to ask only whether mode was
// "home", while the audit also failed a device-mode row that explicitly
// reported the scheduler flag itself off. The stricter reading wins for both:
// a router that reports scheduler=no outside "home" mode has lost the safety
// net exactly the way a "home" mode router has, by a different route.
//
// It fails closed (decision 13, 2026-09-11). mode is nil, or carries neither
// key, on a device with no device-mode menu at all (the CHR) and on a read
// that failed — and neither of those says the scheduler is there. Read as
// "available", a plan past MaxSafeModeOps would run behind "Protected by a
// scheduled restore" with nothing behind the words; read as "unconfirmed" it
// refuses, which costs a --force, or a retry once the read succeeds. Only the
// first of those costs a router.
//
// The audit never reaches this with an empty object: auditDeviceMode answers
// "could not check" from its own len(in.Mode) == 0 case first, so item
// fourteen's verdict on a router with no such menu is unchanged.
func SchedulerAvailable(mode routeros.Object) bool {
	if mode["mode"] == "home" {
		return false
	}
	if scheduler, ok := mode["scheduler"]; ok {
		return isTrue(scheduler) // the flag, when the router reports one, is the answer
	}
	// No flag: a mode this router actually reported, and it is not "home", is
	// the only remaining confirmation. Absence of both keys is not one.
	_, ok := mode["mode"]
	return ok
}

// tooLargeMessage is the tail every "too large for a protected apply"
// refusal ends with — SelectGuard's error, the preview's Refused line and
// StartApply's own refusal — so the three cannot drift apart. It says why and
// not only how many: past MaxSafeModeOps the scheduler is the only guard
// left, and this refusal happens exactly when the router has not confirmed it
// has one (decision 13).
func tooLargeMessage(opCount int) string {
	return fmt.Sprintf("%d changes, and the router's scheduler could not be confirmed as a fallback", opCount)
}

// SelectGuard implements spec §4.1: ≤ 80 ops run under safe mode; a larger plan
// falls back to the scheduler when the device-mode permits it; with neither the
// apply is refused unless the caller forces it. Applies are never chunked. A
// plan with no operations sends nothing, so it opens no guard at all
// (GuardNothingToSend): safe mode around it could only fail to be released,
// or fail to confirm a put-back of nothing.
func SelectGuard(opCount int, schedulerAvailable, force bool) (GuardKind, error) {
	switch {
	case opCount == 0:
		return GuardNothingToSend, nil
	case opCount <= MaxSafeModeOps:
		return GuardSafeMode, nil
	case schedulerAvailable:
		return GuardScheduler, nil
	case force:
		return GuardNone, nil
	default:
		return "", fmt.Errorf("%w: %s", ErrTooLarge, tooLargeMessage(opCount))
	}
}

// ── safe mode ──────────────────────────────────────────────────────────────

// safeModeConn is the seam the guard is built on so its own logic is unit
// testable; the real implementation drives routeros.SafeModeSession, which the
// CHR integration test exercises against live RouterOS.
type safeModeConn interface {
	Commit(ctx context.Context) error
	Abort() error
	Close() error
}

type sshSafeMode struct {
	s    *routeros.SSH
	sess *routeros.SafeModeSession
}

func (x sshSafeMode) Commit(ctx context.Context) error {
	err := x.sess.Commit(ctx)
	_ = x.s.Close()
	return err
}

func (x sshSafeMode) Abort() error {
	err := x.sess.Abort()
	_ = x.s.Close()
	return err
}

func (x sshSafeMode) Close() error { return x.s.Close() }

type safeModeGuard struct {
	open  func(ctx context.Context) (safeModeConn, error)
	conn  safeModeConn
	stage GuardStage
}

// NewSafeModeGuard opens safe mode on a dedicated SSH connection. The session
// logs in as "<user>+ct" (RouterOS's plain-terminal suffix): a plain-user PTY
// hangs on 7.24.1's terminal capability queries — confirmed on both CHR and the
// bench (spikes S9, S2). RouterOS 7.25 ignores the suffix and asks them anyway,
// so the session answers them, and it sends its Ctrl-X only after a prompt.
func NewSafeModeGuard(dial func(context.Context) (*routeros.SSH, error)) Guard {
	return newSafeModeGuardWith(func(ctx context.Context) (safeModeConn, error) {
		s, err := dial(ctx)
		if err != nil {
			return nil, err
		}
		sess, err := s.SafeMode(ctx)
		if err != nil {
			_ = s.Close()
			return nil, err
		}
		return sshSafeMode{s: s, sess: sess}, nil
	})
}

func newSafeModeGuardWith(open func(ctx context.Context) (safeModeConn, error)) Guard {
	return &safeModeGuard{open: open}
}

func (g *safeModeGuard) Open(ctx context.Context) error {
	conn, err := g.open(ctx)
	if err != nil {
		return fmt.Errorf("reconcile: could not put the router into safe mode: %w", err)
	}
	g.conn = conn
	g.stage = StageOpened
	return nil
}

// Commit leaves safe mode, which keeps the change. A release that fails has
// closed the session all the same, and RouterOS then keeps or undoes the
// change on its own clock, so Commit waits for it to finish before it returns
// the release's error, joined with the confirmation's if that gave up.
func (g *safeModeGuard) Commit(ctx context.Context) error {
	if g.conn == nil {
		return nil
	}
	conn := g.conn
	g.conn = nil
	g.stage = StageKeepingBegun
	err := conn.Commit(ctx)
	if err == nil {
		g.stage = StageKept
		return nil
	}
	if cerr := g.confirmPutBack(ctx); cerr != nil {
		return errors.Join(err, cerr)
	}
	return err
}

// Abort drops the connection without leaving safe mode, so RouterOS reverts
// every change made from any session while it was open. It returns only once
// the router has finished, with the drop's error joined with the
// confirmation's, so a confirmation that gave up is never hidden behind a drop
// that failed.
func (g *safeModeGuard) Abort(ctx context.Context) error {
	if g.conn == nil {
		return nil
	}
	conn := g.conn
	g.conn = nil
	err := conn.Abort()
	return errors.Join(err, g.confirmPutBack(ctx))
}

// errPutBackUnconfirmed is the confirmation giving up: after SafeModeHeldWait
// the router still had not let a new session take safe mode, so whether it had
// put the change back is not known.
var errPutBackUnconfirmed = errors.New("the router had not finished putting the change back after a minute")

// safeModeConfirmTry is how long the confirmation allows its last take, after
// SafeModeHeldWait of waiting. A take dials, waits for the console's prompt
// and asks for safe mode: about a second, and RouterOS 7.25's slowest prompt
// about ten.
const safeModeConfirmTry = 30 * time.Second

// confirmPutBack waits until the router has put the change back, and returns
// the error that stopped it, if any. Dropping or closing the session only
// starts RouterOS's undo: it runs on the router's own clock, and a new session
// can take safe mode only once it has finished, so the confirmation takes safe
// mode and releases it at once. A change that cut the router's secure shell is
// undone before the shell answers again, so any refusal is tried again too,
// never faster than the wait for a router that still holds safe mode: a take
// every 50 ms slowed an undo from under a second to seven. An apply that ran
// out of time is the one that most needs the confirmation, so its context
// ending does not stop it.
func (g *safeModeGuard) confirmPutBack(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), SafeModeHeldWait+safeModeConfirmTry)
	defer cancel()
	conn, err := g.open(ctx)
	for _, wait := range safeModeHeldWaits() {
		if err == nil || safeModeHeldSleep(ctx, wait) != nil {
			break
		}
		conn, err = g.open(ctx)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errPutBackUnconfirmed, err)
	}
	return conn.Commit(ctx)
}

func (g *safeModeGuard) Kind() GuardKind { return GuardSafeMode }

func (g *safeModeGuard) Describe() string {
	return "Protected by safe mode — if anything goes wrong, the router undoes every change by itself."
}

func (g *safeModeGuard) RestoreAt() time.Time { return time.Time{} }

func (g *safeModeGuard) Stage() GuardStage { return g.stage }

// ── scheduler restore ──────────────────────────────────────────────────────

type schedulerGuard struct {
	c          routeros.Client
	backupName string
	now        func() time.Time
	restoreAt  time.Time
	stage      GuardStage
}

// NewSchedulerGuard saves a binary backup and arms a one-shot scheduler that
// loads it back (which reboots the router) if the apply is not committed. It is
// pure REST: no SSH is involved, so it keeps working when the safe-mode PTY is
// not available (device-mode, or a plan too large for safe mode). Open reads
// the router's own clock to compute when that one-shot fires, since RouterOS
// interprets start-date/start-time in its own clock, never the host's; a
// failed read logs a warning and falls back to the host's clock instead. now
// is that fallback, and is otherwise only the seam a test shrinks the delay
// through — production always passes time.Now.
func NewSchedulerGuard(c routeros.Client, backupName string, now func() time.Time) Guard {
	if now == nil {
		now = time.Now
	}
	return &schedulerGuard{c: c, backupName: backupName, now: now}
}

// rosDate renders a RouterOS start-date, e.g. "sep/03/2026".
func rosDate(t time.Time) string { return strings.ToLower(t.Format("Jan/02/2006")) }

// routerClock is /system/clock's own idea of "now" — fix round 2: RouterOS
// interprets a scheduler's start-date/start-time in this clock, never in UTC
// or the host's, so the restore must be armed against it, not against
// schedulerGuard.now. The CHR CI runner was UTC while the rig's rendered
// clock was Europe/London, so a schedule computed from the host's clock
// landed an hour in the past on the router and never fired (GitHub run
// 33881230902).
type routerClock struct {
	// wall is the router's reported date and time, attached to no real
	// location (time.UTC only so a time.Duration can be added and the
	// result reformatted with rosDate/Format("15:04:05") without any
	// location-conversion happening) — it is not itself a real instant.
	wall time.Time
	// offset is how far east of UTC the router's clock runs, letting a point
	// on wall be translated to a real instant; valid only when hasOffset,
	// since not every RouterOS version is known to report one.
	offset    time.Duration
	hasOffset bool
	zone      string // time-zone-name, if RouterOS reported one; "" otherwise
}

// routerClockDateLayouts are the two /system/clock date formats seen across
// RouterOS 7.x: newer builds print ISO (confirmed against a real CHR 7.24.1,
// e.g. "2026-09-04"); older ones print rosDate's own format (e.g.
// "sep/04/2026"). Both are tried, in this order.
var routerClockDateLayouts = []string{"2006-01-02", "Jan/02/2006"}

func parseRouterClockDate(s string) (time.Time, error) {
	for _, layout := range routerClockDateLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("routeros: unrecognised /system/clock date %q", s)
}

// parseGMTOffset parses /system/clock's gmt-offset, which RouterOS 7.x has
// been seen to report in two shapes: a signed "hh:mm" clock offset (confirmed
// against a real CHR 7.24.1, e.g. "+00:00") and a plain count of seconds east
// of UTC (e.g. "3600"). ok is false when s is empty or neither shape parses,
// which the caller treats the same as gmt-offset being absent altogether.
func parseGMTOffset(s string) (time.Duration, bool) {
	if secs, err := strconv.Atoi(s); err == nil {
		return time.Duration(secs) * time.Second, true
	}
	sign := time.Duration(1)
	rest := s
	switch {
	case strings.HasPrefix(s, "+"):
		rest = s[1:]
	case strings.HasPrefix(s, "-"):
		sign, rest = -1, s[1:]
	}
	hh, mm, found := strings.Cut(rest, ":")
	if !found {
		return 0, false
	}
	h, err1 := strconv.Atoi(hh)
	m, err2 := strconv.Atoi(mm)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return sign * (time.Duration(h)*time.Hour + time.Duration(m)*time.Minute), true
}

// readRouterClock reads /system/clock. A menu this basic missing entirely, or
// answering with a date or time readRouterClock cannot parse, is reported as
// an error; the caller's response to that is to fall back to the host's
// clock, not to refuse to open the guard.
func readRouterClock(ctx context.Context, c routeros.Client) (routerClock, error) {
	rows, err := c.Print(ctx, "system/clock", nil)
	if err != nil {
		return routerClock{}, err
	}
	if len(rows) == 0 {
		return routerClock{}, errors.New("routeros: /system/clock returned no row")
	}
	row := rows[0]
	d, err := parseRouterClockDate(row["date"])
	if err != nil {
		return routerClock{}, err
	}
	tm, err := time.Parse("15:04:05", row["time"])
	if err != nil {
		return routerClock{}, fmt.Errorf("routeros: unrecognised /system/clock time %q", row["time"])
	}
	rc := routerClock{
		wall: time.Date(d.Year(), d.Month(), d.Day(), tm.Hour(), tm.Minute(), tm.Second(), 0, time.UTC),
		zone: row["time-zone-name"],
	}
	rc.offset, rc.hasOffset = parseGMTOffset(row["gmt-offset"])
	return rc, nil
}

// RestorePending reports whether an earlier apply's scheduler-guard restore
// is still armed on the router. It is guard-agnostic and exported so
// StartApply can check it before a guard is even chosen: a retry that now
// fits comfortably under the safe-mode gate would otherwise select safe
// mode — which never looks at the scheduler at all — commit, and then be
// silently reverted the moment that old restore fires (fix round 1, item 1).
// A menu the router does not answer for at all reads as "nothing pending",
// since /system/scheduler is a core menu that is only ever genuinely absent
// from a Fake a test never seeded, and reading an absent menu as "a restore
// is armed" would block every apply on a router that has none. That is the
// opposite of the rule deviceModeOf now follows (decision 13), and the two
// are not in tension: an unreadable device-mode takes a safety net away,
// while an unreadable scheduler menu would invent a danger. Each fails
// towards the safer answer, and the safer answer is not the same one.
func RestorePending(ctx context.Context, c routeros.Client) (bool, error) {
	rows, err := c.Print(ctx, "system/scheduler", &routeros.PrintOptions{
		PropList: []string{".id", "comment"}, Query: []string{"comment=" + guardComment}})
	if err != nil {
		if routeros.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	return len(rows) > 0, nil
}

func (g *schedulerGuard) Open(ctx context.Context) error {
	// An armed restore from an earlier, aborted apply means the router is
	// already going to reboot on its own; starting a second apply on top of
	// that would try to arm a second scheduler row under the same fixed name
	// (and fail, after already orphaning a fresh backup) — so this is checked
	// before anything else, and before any backup is taken. StartApply's own
	// preflight already calls RestorePending before a guard is even picked;
	// this stays as belt and braces for any other path that opens this guard.
	pending, err := RestorePending(ctx, g.c)
	if err != nil {
		return err
	}
	if pending {
		return ErrRestorePending
	}
	g.removeLeftoverRestorePoints(ctx)
	// The restore point is the router's whole configuration, with every
	// password and key in it, so it is locked with a password of its own, as
	// the take-over locks its copy (takeover/snapshot.go). RC-15 read a
	// household's settings straight out of a backup saved with none. The
	// scheduler row's on-event is the only place the password is kept.
	pw, err := routeros.GeneratePassword()
	if err != nil {
		return fmt.Errorf("reconcile: could not make the restore point's password: %w", err)
	}
	if _, err := g.c.Command(ctx, "system/backup/save", map[string]string{"name": g.backupName, "password": pw}); err != nil {
		return fmt.Errorf("reconcile: could not save a restore point: %w", err)
	}

	// The restore must be armed against the router's own clock (read fresh,
	// here), not the host's — see routerClock's doc for why. hostNow remains
	// what the restore is armed against, and what RestoreAt() reports,
	// whenever the read below fails or the router does not report a
	// gmt-offset to translate its own reading back with: the guard must
	// still open either way, since the apply's safety depends on it.
	hostNow := g.now()
	armAt := hostNow.Add(SchedulerRestoreDelay)
	g.restoreAt = armAt
	if rc, err := readRouterClock(ctx, g.c); err != nil {
		slog.Warn("reconcile: could not read the router's clock; arming the scheduler restore in the host's clock instead",
			"err", err)
	} else {
		armAt = rc.wall.Add(SchedulerRestoreDelay)
		if rc.hasOffset {
			g.restoreAt = armAt.Add(-rc.offset).In(hostNow.Location())
		}
		slog.Debug("reconcile: arming the scheduler restore against the router's own clock",
			"zone", rc.zone, "hasOffset", rc.hasOffset)
	}

	if _, err := g.c.Add(ctx, "system/scheduler", map[string]string{
		"name":       "aw-restore",
		"comment":    guardComment,
		"start-date": rosDate(armAt),
		"start-time": armAt.Format("15:04:05"),
		"interval":   "0s",
		// The password the restore point was saved with, quoted as
		// routeros.Quote quotes any value spliced into a console command. The
		// argument is never optional: RouterOS 7.24.1 refuses
		// /system/backup/load outright without one — "missing value(s) of
		// argument(s) password" — and the scheduled event then fires
		// (run-count increments) but nothing is restored and the router never
		// reboots (Task 22, on a real CHR). This row is the only place the
		// password is kept, and it goes when Commit runs or when the restore
		// fires: the configuration the router reboots into predates it.
		"on-event": "/system/backup load name=" + g.backupName + " password=" + routeros.Quote(pw),
	}); err != nil {
		g.cleanupOrphanedBackup(ctx)
		g.restoreAt = time.Time{}
		return fmt.Errorf("reconcile: could not arm the restore point: %w", err)
	}
	g.stage = StageOpened
	return nil
}

// removeLeftoverRestorePoints removes every restore point an earlier apply
// left on the router. A restore that fires loads its backup and reboots, and
// the file stays behind, since Commit never runs; a Commit that failed half
// way leaves one too. Open calls this only once it knows no restore is
// armed, so no scheduler row is waiting to load any of these files, and
// before it saves its own, so it never removes that one. It is best effort:
// the next Open tries again, so neither a failed read nor a failed remove
// stops the apply. It logs a file's name, never anything in it.
func (g *schedulerGuard) removeLeftoverRestorePoints(ctx context.Context) {
	files, err := g.c.Print(ctx, "file", &routeros.PrintOptions{PropList: []string{".id", "name"}})
	if err != nil {
		slog.Warn("reconcile: could not list the router's files to remove the restore points earlier applies left behind",
			"err", err)
		return
	}
	for _, f := range files {
		if !restorePointFile.MatchString(f["name"]) {
			continue
		}
		if err := g.c.Remove(ctx, "file", f[".id"]); err != nil {
			slog.Warn("reconcile: could not remove a restore point an earlier apply left behind",
				"file", f["name"], "err", err)
		}
	}
}

// cleanupOrphanedBackup best-effort removes the backup Open just saved when
// arming the restore scheduler afterward fails, so a failed Open does not
// leave a backup behind with nothing pointing at it. Its own error is
// deliberately swallowed: the caller's real error is the Add failure that
// triggered this, and a REST hiccup while tidying up must not mask that.
func (g *schedulerGuard) cleanupOrphanedBackup(ctx context.Context) {
	files, err := g.c.Print(ctx, "file", &routeros.PrintOptions{
		PropList: []string{".id", "name"}, Query: []string{"name=" + g.backupName + ".backup"}})
	if err != nil {
		return
	}
	for _, f := range files {
		_ = g.c.Remove(ctx, "file", f[".id"])
	}
}

// Commit disarms the restore and removes the backup file. Once the restore's
// job is gone, nothing will put the change back, even when the file then
// can't be removed (StageRestoreRemoved).
func (g *schedulerGuard) Commit(ctx context.Context) error {
	g.stage = StageKeepingBegun
	rows, err := g.c.Print(ctx, "system/scheduler", &routeros.PrintOptions{
		PropList: []string{".id", "comment"}, Query: []string{"comment=" + guardComment}})
	if err != nil {
		return err
	}
	for _, row := range rows {
		if err := g.c.Remove(ctx, "system/scheduler", row[".id"]); err != nil {
			return err
		}
	}
	g.stage = StageRestoreRemoved
	files, err := g.c.Print(ctx, "file", &routeros.PrintOptions{
		PropList: []string{".id", "name"}, Query: []string{"name=" + g.backupName + ".backup"}})
	if err != nil {
		return err
	}
	for _, f := range files {
		if err := g.c.Remove(ctx, "file", f[".id"]); err != nil {
			return err
		}
	}
	g.stage = StageKept
	return nil
}

// Abort deliberately leaves the scheduler armed: it is the recovery path, and
// it must work even when REST has stopped answering — which is the situation
// an abort exists for. The caller surfaces RestoreAt so the user is told when
// the router will restore itself.
func (g *schedulerGuard) Abort(context.Context) error { return nil }

func (g *schedulerGuard) Kind() GuardKind { return GuardScheduler }

func (g *schedulerGuard) Describe() string {
	return "Protected by a scheduled restore — if the change does not work, the router reboots back to its saved configuration."
}

func (g *schedulerGuard) RestoreAt() time.Time { return g.restoreAt }

func (g *schedulerGuard) Stage() GuardStage { return g.stage }

// ── none ───────────────────────────────────────────────────────────────────

type noGuard struct{ stage GuardStage }

// NoGuard runs an apply with no protection at all. It is reachable only via an
// explicit force on a plan too large for safe mode with no scheduler available,
// and the predictor runs in strict mode alongside it (spec §4.1).
func NoGuard() Guard { return &noGuard{} }

func (g *noGuard) Open(context.Context) error {
	g.stage = StageOpened
	return nil
}

func (g *noGuard) Commit(context.Context) error {
	g.stage = StageKept
	return nil
}

func (*noGuard) Abort(context.Context) error { return nil }
func (*noGuard) Kind() GuardKind             { return GuardNone }
func (*noGuard) Describe() string {
	return "Not protected — only with force: if it goes wrong, the router will not undo it for you."
}
func (*noGuard) RestoreAt() time.Time { return time.Time{} }
func (g *noGuard) Stage() GuardStage  { return g.stage }

// ── nothing to send ────────────────────────────────────────────────────────

type nothingToSendGuard struct{ stage GuardStage }

// NothingToSendGuard runs an apply whose plan has no operations. It opens
// nothing on the router and has nothing to put back, so Open leaves it at
// StageNotOpened: a change that ends before it is kept wrote nothing, and a
// panic there reads as a change that never started. Only Commit moves it, to
// StageKept.
func NothingToSendGuard() Guard { return &nothingToSendGuard{} }

func (*nothingToSendGuard) Open(context.Context) error { return nil }

func (g *nothingToSendGuard) Commit(context.Context) error {
	g.stage = StageKept
	return nil
}

func (*nothingToSendGuard) Abort(context.Context) error { return nil }
func (*nothingToSendGuard) Kind() GuardKind             { return GuardNothingToSend }
func (*nothingToSendGuard) Describe() string {
	return "Amberwall checks that your router is healthy, then adds the change to the change history."
}
func (*nothingToSendGuard) RestoreAt() time.Time { return time.Time{} }
func (g *nothingToSendGuard) Stage() GuardStage  { return g.stage }
