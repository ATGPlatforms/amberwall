package takeover

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/hardware"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// Config wires the job's collaborators. The dialers are functions so a test
// can point them at a fake router and so a reconnect after the reset builds a
// fresh connection rather than reusing a dead one.
type Config struct {
	Store   *store.Store
	Manager *reconcile.Manager // versions, audit, the apply lock
	// DialSSH and DialREST open a connection to the router being taken over.
	// It is not the server's own managed router: until step 8 hands the
	// credentials over, Amberwall has no session to it at all.
	DialSSH  func(ctx context.Context, cfg routeros.SSHConfig) (*routeros.SSH, error)
	DialREST func(cfg routeros.RESTConfig) (routeros.Client, error)
	// RESTFingerprint learns the router's current REST certificate. The reset
	// regenerates it (confirmed on all four bench applies), so step 5 always
	// learns it fresh rather than comparing it against a pin that cannot
	// match, and step 8 pins what it learned. It is a seam of its own because
	// routeros.Client cannot answer it: only the concrete REST client can, and
	// the pin has to be known before the client that uses it is built. New
	// defaults it to DefaultRESTFingerprint.
	RESTFingerprint func(ctx context.Context, host string) (string, error)
	// Resolve is step 6's name lookup, through the router from this host —
	// reconcile.ResolveThroughRouter by default, and the same seam its probe
	// uses. New defaults it; the job decides per take-over whether the check
	// can mean anything at all (see dnsCheckFor).
	Resolve func(ctx context.Context, addr, name string) error
	// Audit is step 9's hardening check, returning the one line the wizard
	// shows for it. It is a seam rather than a direct call so this package
	// stays buildable and testable before reconcile.Manager.Audit exists;
	// nil skips the step, which is what a build without it does.
	Audit func(ctx context.Context) (string, error)
	// Reconnect re-opens the server's own router session once step 8 has
	// written the new credentials into settings.
	Reconnect func(ctx context.Context) error
	// Pause and Resume gate the collectors while the router is being reset,
	// exactly as they do around an apply (master §4.5).
	Pause, Resume func()
	Now           func() time.Time
	// HostIP is Amberwall's own address *as the router sees it* — not the
	// local end of the connection, which is a bridge address behind Docker's
	// NAT. New defaults it to DefaultHostAddress.
	HostIP func(ctx context.Context, s *routeros.SSH, user string) (string, error)
	// LastSyslogAt is the syslog receiver's last-received time, for step 6's
	// "the router is talking to us" check.
	LastSyslogAt func() time.Time
	SyslogPort   int
	// SyslogTarget is where the router sends its log when that is not
	// Amberwall's own address, as reconcile.ManagerConfig.SyslogTarget is:
	// the take-over's script and the security check after it must agree.
	SyslogTarget string
}

// StartRequest is POST /takeover: where the router is and how to sign in to
// it. Password is the one the user read off the label or set themselves; it is
// never stored (see Job.admin).
type StartRequest struct {
	Host     string `json:"host"`
	User     string `json:"user"`
	Password string `json:"password"`
}

// Status is the whole job as the wizard sees it — GET /takeover's body, and
// what every mutating call hands back so a client needs no second request.
type Status struct {
	// ID is the take-over row, 0 when there is no job: what lets a tab tell
	// progress for the job it started or resumed from another tab's (P11).
	ID             int64          `json:"id"`
	Active         bool           `json:"active"`
	State          State          `json:"state"`
	Step           Step           `json:"step"`
	StartedAt      time.Time      `json:"startedAt"`
	Facts          *Preflight     `json:"facts,omitempty"`
	Intent         string         `json:"intent,omitempty"` // YAML; passphrases masked
	Error          string         `json:"error,omitempty"`
	Classification Classification `json:"classification,omitempty"`
	Messages       []Progress     `json:"messages"`
	NeedsPassword  bool           `json:"needsPassword"` // see needsPassword
	// Restore is the first screen's offer to restore the settings Amberwall
	// kept when it last disconnected, present only while that choice is open
	// (spec §3.9, restoreOffer). Problems lists, in place, what doesn't fit
	// this router in the settings the household has chosen, restored ones
	// among them; PutIntent and Review refuse the same problems (statusOf).
	// Warnings lists, placed the same way, what the household should know
	// about those settings before the reset, which nothing refuses: the
	// renumber warning (launch-safety spec T1, renumberWarnings).
	Restore  *RestoreOffer `json:"restore,omitempty"`
	Problems []Problem     `json:"problems,omitempty"`
	Warnings []Problem     `json:"warnings,omitempty"`
	// FactsOutOfDate is set when this job's look at the router predates the
	// hardware part (Any MikroTik spec D5): every step it could still take
	// refuses with ErrFactsOutOfDate, and the wizard's Check again stops the
	// set-up and returns to sign-in.
	FactsOutOfDate bool `json:"factsOutOfDate,omitempty"`
	// Untested says this job's router is a model Amberwall has not been
	// tested on (Any MikroTik spec D3): the first screen warns and asks for
	// the tick, and Review and Confirm refuse until it is set.
	Untested bool `json:"untested,omitempty"`
	// BackupLocked is set on a finished take-over whose before-Amberwall
	// copy, the one left on the router, is locked with a password Amberwall
	// keeps, so the done step says so (launch-safety spec T12). A take-over
	// from before T12 left its copy unlocked, and there is no password to
	// print (see Status).
	BackupLocked bool `json:"backupLocked,omitempty"`
	// RouterCleared says this set-up's progress list shows the router has
	// been cleared, by this attempt or an earlier one (routerCleared). Abandon
	// refuses such a set-up, so the wizard shows a line saying so where Stop
	// this set-up would be.
	RouterCleared bool `json:"routerCleared,omitempty"`
	// CutOff says the reset cuts this set-up's computer off from the router
	// by design: it was on the Wi-Fi the reset replaces, the settings move
	// its network off its address, or another router on the internet cable
	// uses the same range as the main network (P7). An unreachable ending's
	// error is then the household's sentence (cutOffMessage).
	CutOff bool `json:"cutOff,omitempty"`
}

// Job is the take-over state machine. At most one is active at a time, which
// the takeover_active partial index enforces in the database rather than here.
type Job struct {
	cfg    Config
	events chan reconcile.Event

	// opMu serialises the operations that write to the router. Every exported
	// method that uploads a file, issues a reset or loads a backup takes it
	// for its whole run — Review here, and Confirm and Recover as they
	// arrive. So does a review's expiry, which takes the set-up file off
	// (expiry.go): its timer, and Status when it finds an expired review. So
	// do PutIntent, Abandon and RestoreSaved: they write the same row those
	// operations read and write back, and a row written beside their guard
	// is how a household's saved settings are lost (owner's list 1, Codex
	// finding 2 on PR #2). Start takes none: a second active row is refused
	// by the takeover_active index, and the only row it writes over is a
	// blocked preflight's, which nothing has reached the router for.
	//
	// Reading the job row and checking its state is not enough on its own:
	// two calls can both pass that check, both send their own script, and
	// then both write the row, leaving the last row written describing a
	// script the router is not holding. The guard belongs here rather than in
	// the API because the job, not the HTTP handler, is what knows the router
	// has one file store.
	//
	// It is never held while j.mu is: j.mu guards this struct's own fields for
	// the moment it takes to read or append one, and nothing under it waits.
	// It is not reentrant either, so a method that holds it must not call one
	// that takes it — Review takes it, so an operation that wants to run a
	// review as one of its own steps has to do that outside the lock.
	opMu sync.Mutex

	mu sync.Mutex
	// admin holds the router's admin credentials for the job's lifetime only.
	// They are never written to the database: a server restart mid-job resumes
	// the step it reached but asks for the password again if the step needs it
	// (design §4, Persistence). Discarded when the job completes.
	admin routeros.SSHConfig
	// dialed records every address dialAt opened a connection to, in order.
	// It is read only by a test, and only ever grows within one job's
	// lifetime — one entry per connection, plus one per probe of a router
	// that has not come back yet.
	dialed []string
	// release lets the apply lock go and records how the take-over ended
	// (reconcile.Manager.HoldApply). It is held here rather than in run's own
	// frame because finish releases it on every terminal path, including the
	// one where a resumed job (Task 13) finds nothing left to do.
	release func(reconcile.Result)
	// ending is the step the job ended on: persisted by lastStep, and held
	// here for finish to emit once the job's final row is written.
	ending *Progress

	// expiry is the timer that expires the review Review last passed
	// (launch-safety spec T3), nil when no review is waiting. A Confirm, a
	// new Review and an Abandon stop it; one that fires anyway finds the job
	// moved on and does nothing (expireIfStill).
	expiry *time.Timer

	// resolve and wifiOn are step 6's two inputs that cannot be read off the
	// router: whether a name lookup through it can mean anything from here, and
	// the /interface/wifi rows the rendered settings leave on the air
	// (reconcile.ProbeSpec.WifiInterfaces). Rows the settings switch off, and
	// every row on a radio they switch off, are not among them: check 6
	// requires each one, and an empty list means there is no Wi-Fi to check.
	// run sets both from the job's own document before verify runs, and nothing
	// else reads them, so they need no lock of their own.
	resolve func(ctx context.Context, addr, name string) error
	wifiOn  []string
	// testSSH is where the tests stash the fake router they wired this job
	// against. It is typed any on purpose: internal/routeros/sshtest imports
	// testing, so naming its type here would drag the testing package — and
	// its flags — into the production binary. Nothing outside a _test.go file
	// ever reads it.
	testSSH any
	// emitted is called with every event as it is emitted, in the goroutine
	// that emits it and before that goroutine's next line. It is how a test
	// asks what a browser that re-read on an event was told at that instant:
	// a reader of Events() gets there whenever its own goroutine does, by
	// which time the job may have written its row again. Only a _test.go
	// file sets it, and only while nothing that emits is running.
	emitted func(reconcile.Event)
}

// New builds a Job. It performs no I/O.
func New(cfg Config) *Job {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.HostIP == nil {
		cfg.HostIP = DefaultHostAddress
	}
	if cfg.RESTFingerprint == nil {
		cfg.RESTFingerprint = DefaultRESTFingerprint
	}
	if cfg.Resolve == nil {
		cfg.Resolve = reconcile.ResolveThroughRouter
	}
	if cfg.SyslogPort == 0 {
		cfg.SyslogPort = 514
	}
	return &Job{cfg: cfg, events: make(chan reconcile.Event, 64)}
}

// Events carries reconcile.Event{Name: "takeover", Data: Progress}, the same
// shape reconcile.Manager emits, so serve fans it into the API hub with the
// identical goroutine (plan decision P7).
func (j *Job) Events() <-chan reconcile.Event { return j.events }

// emit publishes an event, dropping it when nobody is listening — exactly
// reconcile.Manager.emit's contract. Dropping is safe here precisely because
// every step is persisted first: the SSE stream is a convenience, and
// Status is the source of truth a reconnecting browser reads.
func (j *Job) emit(ev reconcile.Event) {
	if j.emitted != nil {
		j.emitted(ev)
	}
	select {
	case j.events <- ev:
	default:
	}
}

// step records one step's outcome: persisted first, then emitted. Persisting
// first is the whole design — a browser that never reconnects must still be
// able to find out what happened. The step a job ends on goes through
// lastStep instead.
func (j *Job) step(ctx context.Context, job *store.TakeoverJob, s Step, status, message string) error {
	p, err := j.persistStep(ctx, job, s, status, message)
	if err != nil {
		return err
	}
	j.emit(reconcile.Event{Name: "takeover", Data: p})
	return nil
}

// lastStep records the step a job ends on. It is persisted exactly as step
// persists one, but emitted by finish, once the job's final row is written
// and the password the user typed is gone. The wizard re-reads the job on
// this event and on nothing after it, so emitting it any earlier would let
// that read find a take-over that worked still "running", or a failed one
// still holding the password its recovery screen has to ask for — and nothing
// would prompt the wizard to look again.
//
// So every caller is one that finish follows: fail and failAfterReset end the
// job, the audit is the last of the nine steps, and awaitRestore ends a
// restore. A later lastStep replaces an earlier one, so the step emitted is
// the one the job really ended on.
func (j *Job) lastStep(ctx context.Context, job *store.TakeoverJob, s Step, status, message string) error {
	p, err := j.persistStep(ctx, job, s, status, message)
	if err != nil {
		return err
	}
	j.mu.Lock()
	j.ending = &p
	j.mu.Unlock()
	return nil
}

// persistStep is the half of a step that writes: the row and the message
// the wizard's list is replayed from, as one transaction. It hands back the
// progress to emit.
func (j *Job) persistStep(ctx context.Context, job *store.TakeoverJob, s Step, status, message string) (Progress, error) {
	job.Step = string(s)
	job.UpdatedAt = j.cfg.Now()
	if status == "failed" {
		job.Error = message
	}
	// The message the wizard replays goes into the row in the same write as
	// the row itself (docs spec §6.4): two writes let a reader see a job that
	// has ended still "running" in its last message — PR #14's flake. The job
	// exists before its first step (Start creates it), so its ID is never
	// zero here, and the marshalled message names the job the row is written
	// to. Into the row, not into this process's memory
	// (P11): a daemon restarted mid-take-over has to answer GET /takeover
	// with the progress the job has already made, because that job is still
	// findable and still recoverable, and an empty list in front of a "Put
	// back what you had" button says nothing.
	p := Progress{JobID: job.ID, Step: s, Status: status, Message: message,
		Classification: Classification(job.Classification)}
	raw, err := json.Marshal(p)
	if err != nil {
		return Progress{}, err
	}
	saved, messages, err := j.cfg.Store.Takeover.PutWithMessage(ctx, *job, raw)
	if err != nil {
		return Progress{}, err
	}
	*job = saved
	job.Messages = messages
	return p, nil
}

// dialAt opens one SSH connection, recording where it went. Every connection
// the job makes goes through here, so what a test reads back is the whole
// story and not the part somebody remembered to record.
func (j *Job) dialAt(ctx context.Context, cfg routeros.SSHConfig) (*routeros.SSH, error) {
	j.mu.Lock()
	j.dialed = append(j.dialed, cfg.Host)
	j.mu.Unlock()
	return j.cfg.DialSSH(ctx, cfg)
}

// signIn is the credentials this job signs in to the router with, and whether
// it holds any at all.
//
// Before the reset they are the admin credentials the user typed — the only
// ones that exist. After a failed take-over a retry puts the sealed service
// credentials here instead (armForRetry), because on a router the script
// part-configured they are the ones that still work: the same script sets an
// admin password only Amberwall knows and disables the user on the way past.
// A process that restarted after Try again holds neither: the row keeps the
// set the router still takes as its previous set, and dialAdmin signs in with
// that.
// So "held" means a password or a key, not a password.
func (j *Job) signIn() (routeros.SSHConfig, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.admin, j.admin.Password != "" || len(j.admin.PrivateKey) > 0
}

// needsPassword reports whether the wizard must ask for the router's admin
// password again before this job can go anywhere — the one flag the wizard's
// password fields are drawn from: the network and review steps' while the
// job is unfinished, the failure screen's once it has failed.
//
// While the job is unfinished the answer is about what it does next
// (beforeTheReset). A service key counts — a retry that armed one has no
// password and needs none — and so does a set the row keeps as the previous
// one, which dialAdmin signs in with after a restart.
// Once the job has failed it is about the buttons beside the field, and it
// mirrors exactly what each of them would do. "Put back what you had" always
// needs it — only the password the restored configuration has can confirm the
// restore took (see restore). "Try again" needs it wherever the sealed service
// credentials are not the ones that still sign in, which is precisely what
// retryUsesServiceCredentials decides for armForRetry. Anything else — a
// take-over that worked, a job restored or abandoned — would be asking for a
// password for a screen with no buttons on it.
func (j *Job) needsPassword(job store.TakeoverJob) bool {
	cfg, held := j.signIn()
	if !State(job.State).finished() {
		return !held && job.Previous.Empty() && beforeTheReset(job)
	}
	if State(job.State) != StateFailed {
		return false
	}
	if typed := cfg.Password != "" && cfg.User != serviceUser; typed {
		return false
	}
	return restorable(job) || !retryUsesServiceCredentials(&job)
}

// dialHeld opens a connection with whatever credentials the job signs in
// with (see signIn).
//
// Reauthenticate asks it alone, because it proves a password the user has
// just typed, and the previous set a row keeps is not one.
//
// A job that outlived the process that started it has no password to dial
// with, and cannot get one from the database because it was never written
// there (spec §4, Persistence). That is ErrNeedPassword rather than a failed
// connection: the wizard asks for it again and the step runs.
//
// A login the router refuses is dropped here, at the one place every admin
// dial goes through. Keeping it would be worse than useless: signIn counts any
// password as a login held, so Status would go on reporting that nothing more
// is needed while the job cannot sign in to anything — and the wizard would
// hide the field the user has to retype the password into. A dial that failed
// for any other reason says nothing about the credentials (an unreachable
// router is not a wrong password) and leaves them exactly as they were.
func (j *Job) dialHeld(ctx context.Context) (*routeros.SSH, error) {
	cfg, ok := j.signIn()
	if !ok {
		return nil, ErrNeedPassword
	}
	s, err := j.dialAt(ctx, cfg)
	if authRefused(err) {
		j.mu.Lock()
		j.admin = routeros.SSHConfig{}
		j.mu.Unlock()
	}
	return s, err
}

// dialAdmin opens the session the steps before the reset sign in with. It is
// dialHeld where that works, and where the job holds no login the row's
// previous set is asked instead: a process that restarted after Try again has
// no password, and no memory of the set the router still takes.
//
// Every address refusing the previous set is a router that has left it
// behind: the set goes, from the row too, and the wizard is asked for the
// admin password again. A router that answered none of them has said nothing
// about the set, so it stays.
func (j *Job) dialAdmin(ctx context.Context, job *store.TakeoverJob) (*routeros.SSH, error) {
	s, err := j.dialHeld(ctx)
	if job.Previous.Empty() || (!errors.Is(err, ErrNeedPassword) && !authRefused(err)) {
		return s, err
	}
	hosts := j.previousHosts(job)
	back, _, refused := j.dialAfterReset(ctx, hosts, job.Previous)
	switch {
	case back != nil:
		return back, nil
	case refused:
		if err := j.cfg.Store.Takeover.ForgetPrevious(ctx, job.ID); err != nil {
			return nil, err
		}
		dropPrevious(job)
		return nil, ErrNeedPassword
	}
	return nil, fmt.Errorf("takeover: the router is not answering at %s", strings.Join(hosts, ", "))
}

// latest returns the job this server should answer about: the active one, or
// else the most recently started one whatever became of it.
//
// The fallback is a query rather than something this process remembers,
// because the case it exists for is a take-over that failed — and the daemon
// may well have been restarted since, which is one of the ways a take-over
// fails. "Put back what you had" and "Try again" are offered from that job's
// own status, so it has to be findable from a cold start.
//
// An active job always wins: the database allows only one, so when there is
// one it is unambiguously the job in progress, and Latest could only agree
// with Active anyway unless the clock went backwards.
func (j *Job) latest(ctx context.Context) (store.TakeoverJob, bool, error) {
	job, ok, err := j.cfg.Store.Takeover.Active(ctx)
	if err != nil || ok {
		return job, ok, err
	}
	return j.cfg.Store.Takeover.Latest(ctx)
}

// current returns the job the wizard should answer about: latest's job, unless
// a Disconnect or a Close (P3) closed it. A closed job is no set-up at all — a
// Disconnect forgets the router it was for, and a Close puts away a set-up
// that failed or was put back — so the wizard opens on the sign-in form rather
// than the last set-up's ending. An unfinished job is never closed
// (CloseFinished writes only rows that have ended, and a write that opens a
// row again clears the mark), so what latest found is answered as it is.
// Snapshot and expireStale keep latest: a closed job's "before Amberwall" copy
// stays downloadable, and expireStale stands down only an unfinished review,
// which neither a Disconnect nor a Close closes.
func (j *Job) current(ctx context.Context) (store.TakeoverJob, bool, error) {
	job, ok, err := j.latest(ctx)
	if err != nil || !ok {
		return job, ok, err
	}
	if job.Closed {
		return store.TakeoverJob{}, false, nil
	}
	return job, ok, nil
}

// Status is GET /takeover: the catch-up endpoint for a client that
// reconnected, which after a reset is every client. It never fails for want of
// a job — "nothing is in progress" is a perfectly good answer with a 200.
//
// It writes in one case only: a review that has expired, which it stands down
// the way the review's timer would have (launch-safety spec T3).
func (j *Job) Status(ctx context.Context) (Status, error) {
	job, ok, err := j.current(ctx)
	if err != nil {
		return Status{}, err
	}
	if !ok {
		return Status{Messages: []Progress{}}, nil
	}
	// A review older than ReviewExpiry that no timer stood down, such as one
	// a process that has since restarted passed, is stood down here, under
	// opMu (expireStale).
	if j.reviewExpired(job) {
		if job, ok, err = j.expireStale(ctx); err != nil {
			return Status{}, err
		}
		if !ok {
			return Status{Messages: []Progress{}}, nil
		}
	}
	st := j.statusOf(job)
	// The first screen's offer, on a reload of it too (spec §3.9).
	st.Restore = j.restoreOffer(ctx, job)
	// And the done step's word on the copy left on the router, read where the
	// offer is: a job ends in its own goroutine, and the wizard reads this
	// answer once it has (launch-safety spec T12).
	st.BackupLocked = j.backupLocked(ctx, job)
	return st, nil
}

// statusOf is the job row as the wizard sees it. Every Status leaves this
// package through here, so the masking is here too rather than in the one
// entry point that happens to be called GET: a Status is a thing handed to a
// browser, and no caller should have to remember which of them is safe.
// carrySecretsForward is the other half — it puts a stored secret back when a
// browser sends the placeholder it was shown. offeredStatus is the single,
// named exception, and says why on itself.
//
// It returns no error on purpose: its callers are already returning a status
// alongside a failure of their own (ErrNeedPassword, say), and a second error
// here would have nowhere to go. A row that cannot be decoded is a corrupt
// database, not a user-visible condition, so it is logged and left out.
func (j *Job) statusOf(job store.TakeoverJob) Status {
	// The AND of three terms (Any MikroTik spec D3): a board Amberwall has
	// not been tested on, a look nothing blocks and nothing dates. The
	// blocker and out-of-date terms keep the tick off a gate's screen — a
	// tick box beside "your RouterOS is too old" would offer Continue into a
	// gate.
	untested := false
	if pf, ok := preflightOf(&job); ok && pf.Board != "" && pf.Blocker == "" && !staleFacts(job) && !hardware.Tested(pf.Board) {
		untested = true
	}
	msgs := messagesOf(&job)
	st := Status{
		ID:             job.ID,
		Active:         !State(job.State).finished(),
		State:          State(job.State),
		Step:           Step(job.Step),
		StartedAt:      job.StartedAt,
		Error:          job.Error,
		Classification: Classification(job.Classification),
		Messages:       msgs,
		NeedsPassword:  j.needsPassword(job),
		FactsOutOfDate: staleFacts(job),
		Untested:       untested,
		RouterCleared:  routerCleared(msgs),
	}
	// A property of the job's facts and settings, not of how it ended, so
	// every state carries it; the wizard reads it on an unreachable ending.
	_, st.CutOff = cutOffMessage(&job)
	if pf, ok := preflightOf(&job); ok {
		if untested {
			// The found card's warning, computed here and never stored: like the
			// label, it follows the tested list as it is when shown (spec D3).
			pf.Warnings = append(pf.Warnings, "Amberwall hasn't been tested on the "+pf.Board+
				". If setting it up fails, Amberwall offers to put back the settings the router has now. If that fails too, the router's reset button returns it to MikroTik's own settings.")
		}
		st.Facts = &pf
	}
	// Failing closed: a document that cannot be parsed cannot be masked
	// either, and a half-masked one is worse than none, so an unreadable row
	// shows nothing at all rather than risking a secret.
	if len(job.Intent) > 0 {
		doc, err := intent.Load(job.Intent)
		if err != nil {
			slog.Error("a take-over job's stored configuration could not be read", "job", job.ID, "err", err)
		} else {
			// What doesn't fit this router, in the settings the household has
			// chosen, restored ones among them (spec §3.9). Listed before the
			// masking: the placeholder is eight bullets, which the Wi-Fi
			// password rule refuses.
			if State(job.State) == StateConfigured {
				st.Problems = problemsOf(routerProblems(doc, &job))
			}
			// In every state, Start's offer among them: Defaults may have
			// fallen back from the range the router has (launch-safety spec
			// T1).
			st.Warnings = append(renumberWarnings(doc, &job), portMoveWarnings(doc, &job)...)
			maskSecrets(doc)
			if y, err := doc.YAML(); err != nil {
				slog.Error("a take-over job's stored configuration could not be read", "job", job.ID, "err", err)
			} else {
				st.Intent = string(y)
			}
		}
	}
	return st
}

// offeredStatus is statusOf with the offered configuration left in clear. It
// has exactly one caller, Start, and exists because spec §5 step 2 says the
// generated Wi-Fi passwords "are readable words and digits, shown in clear on
// this step only": they were made for the user in that very call, and the user
// has to be able to read them to accept them or type something else.
//
// What makes that safe is a property of Start rather than of this function:
// the document Start returns was built by intent.Defaults moments earlier, in
// the same call, or is empty because a blocker stopped it — so nothing a
// previous call stored, and nothing the user has already been shown once, can
// come back out through here. Every other read goes through statusOf and is
// masked, which is why a browser that reloads at step 2 sees placeholders and
// types a new password instead of recovering the old one.
func (j *Job) offeredStatus(job store.TakeoverJob) Status {
	st := j.statusOf(job)
	if len(job.Intent) == 0 {
		return st
	}
	doc, err := intent.Load(job.Intent)
	if err != nil {
		return st // statusOf has logged it and left the field empty; that is the safe side
	}
	y, err := doc.YAML()
	if err != nil {
		slog.Error("the offered take-over configuration could not be shown", "job", job.ID, "err", err)
		return st
	}
	st.Intent = string(y)
	return st
}

// preflightOf is what step 1 learned about this router, read back out of the
// job row. A row whose facts cannot be decoded is a corrupt database rather
// than a user-visible condition, so it is logged and reads as absent — the
// callers all have a weaker answer they can give without it.
func preflightOf(job *store.TakeoverJob) (Preflight, bool) {
	if len(job.Facts) == 0 {
		return Preflight{}, false
	}
	var pf Preflight
	if err := json.Unmarshal(job.Facts, &pf); err != nil {
		slog.Error("a take-over job's stored facts could not be read", "job", job.ID, "err", err)
		return Preflight{}, false
	}
	return pf, true
}

// messagesOf is the progress list read back out of the job row (P11). It never
// returns nil — the API hands the array to a browser that maps over it — and a
// list that cannot be decoded is logged and reads as empty, exactly as
// preflightOf treats unreadable facts.
func messagesOf(job *store.TakeoverJob) []Progress {
	out := []Progress{}
	if len(job.Messages) == 0 {
		return out
	}
	if err := json.Unmarshal(job.Messages, &out); err != nil {
		slog.Error("a take-over job's progress list could not be read", "job", job.ID, "err", err)
		return []Progress{}
	}
	return out
}

// maskText is the placeholder reconcile.MaskSecrets writes, so a secret looks
// the same wherever Amberwall shows one.
const maskText = "••••••••"

// maskSecrets replaces every secret in a document with maskText.
//
// It masks by field, before any text is assembled, for the same reason
// reconcile's maskProp does rather than reconcile.MaskSecrets: that helper
// masks RouterOS's own `key=value` free text, and an intent document is YAML,
// where nothing matches — a passphrase would go back to the browser in clear.
func maskSecrets(doc *intent.Document) {
	for i := range doc.Wifi.SSIDs {
		if doc.Wifi.SSIDs[i].Passphrase != "" {
			doc.Wifi.SSIDs[i].Passphrase = maskText
		}
	}
	if doc.VPN.WireGuard.PrivateKey != "" {
		doc.VPN.WireGuard.PrivateKey = maskText
	}
	if doc.WAN.PPPoE != nil && doc.WAN.PPPoE.Password != "" {
		doc.WAN.PPPoE.Password = maskText
	}
}

// PutIntent stores the configuration the user edited in the wizard's forms.
// It checks first (the door's fit, then the rules): settings that break a
// rule, or that this router cannot carry, must be refused here, on a router
// nothing has touched yet, rather than after the reset has wiped it.
func (j *Job) PutIntent(ctx context.Context, user, intentYAML string) (Status, error) {
	// opMu from the read to the last write, like every other writer of this
	// row (the lock's own comment): a save beside the guard is how a
	// household's settings are lost (owner's list 1, Codex finding 2).
	j.opMu.Lock()
	defer j.opMu.Unlock()
	job, ok, err := j.cfg.Store.Takeover.Active(ctx)
	if err != nil {
		return Status{}, err
	}
	if !ok {
		return Status{}, ErrNoJob
	}
	// Editable up to the point the reset goes out: a user who reads the
	// preview and wants a different SSID may go back and change it.
	switch State(job.State) {
	case StatePreflight, StateConfigured, StateReviewed:
	default:
		return Status{}, ErrWrongState
	}
	if staleFacts(job) {
		return Status{}, ErrFactsOutOfDate
	}
	pf, _ := preflightOf(&job)
	// A job whose preflight has a blocker goes no further (review R7): the
	// first screen's refusal stands until the look at the router passes
	// again, so an API client cannot give a refused router settings.
	if pf.Blocker != "" {
		return Status{}, ErrWrongState
	}
	// The door (Any MikroTik spec D1): the document is fitted against the
	// part this job's look at the router read, so settings saved for another
	// router are refused here, the fit's problem ahead of the rules'. A job
	// whose facts carry no part (a corrupt row) is left to the rules alone,
	// exactly as a look that named no model was.
	var doc *intent.Document
	var fit []intent.Problem
	if len(pf.Hardware.Ports) > 0 {
		doc, fit, err = loadFor(intentYAML, pf.Hardware)
	} else {
		doc, err = loadIntent(intentYAML)
	}
	if err != nil {
		return Status{}, err
	}
	if err := carrySecretsForward(doc, job.Intent); err != nil {
		return Status{}, err
	}
	// A main network moved off Amberwall's computer releases the address
	// reserved for it (launch-safety spec T4), which the rules would refuse.
	releaseHostReservation(doc)
	problems := fit
	problems = append(problems, routerProblems(doc, &job)...)
	if len(problems) > 0 {
		return Status{}, refuse(problems)
	}
	raw, err := doc.CanonicalJSON()
	if err != nil {
		return Status{}, err
	}
	job.Intent = raw
	// The gateway is the address the wizard reconnects to once the router has
	// reset itself into this configuration, so an edited subnet moves it.
	job.Gateway = mainGateway(doc)
	job.State = string(StateConfigured)
	job.User = user
	job.UpdatedAt = j.cfg.Now()
	saved, err := j.cfg.Store.Takeover.Put(ctx, job)
	if err != nil {
		return Status{}, err
	}
	return j.statusOf(saved), nil
}

// AcceptUntested records the household's tick: they understand this model
// is untested and want the set-up anyway (Any MikroTik spec D3). The tick
// belongs before the review: a reviewed job answers ErrWrongState, as does
// one whose preflight has a blocker — the first screen's refusal stands
// until the look at the router passes again. On a tested board it changes
// nothing and answers the Status: no consent nobody was asked for. Calling
// it twice is harmless. It takes opMu like every writer of this row, and
// refuses a job whose look predates the upgrade (staleFacts) exactly as the
// steps do.
func (j *Job) AcceptUntested(ctx context.Context, user string) (Status, error) {
	j.opMu.Lock()
	defer j.opMu.Unlock()
	job, ok, err := j.cfg.Store.Takeover.Active(ctx)
	if err != nil {
		return Status{}, err
	}
	if !ok {
		return Status{}, ErrNoJob
	}
	switch State(job.State) {
	case StatePreflight, StateConfigured:
	default:
		return Status{}, ErrWrongState
	}
	if staleFacts(job) {
		return Status{}, ErrFactsOutOfDate
	}
	pf, _ := preflightOf(&job)
	if pf.Blocker != "" {
		return Status{}, ErrWrongState
	}
	if !hardware.Tested(pf.Board) && !pf.UntestedAccepted {
		pf.UntestedAccepted = true
		if job.Facts, err = json.Marshal(pf); err != nil {
			return Status{}, err
		}
		job.User = user
		job.UpdatedAt = j.cfg.Now()
		if job, err = j.cfg.Store.Takeover.Put(ctx, job); err != nil {
			return Status{}, err
		}
	}
	return j.statusOf(job), nil
}

// Abandon ends a set-up the user decided against. Nothing on the router has
// been *changed* before the reset, so there is nothing to undo — only the
// record to close, the password to forget, and the take-over script to take
// off the device.
//
// The script is the one thing a stopped set-up really does leave behind.
// Review uploads it to dry-run it, and it holds the generated admin password,
// the service user's password, every Wi-Fi passphrase and the WireGuard
// private key in clear text; the user who stops here goes on using this
// router, and step 7 — which is where a take-over that ran removes it — is
// never going to happen for this job. So it is removed here, best effort and
// bounded by one ProbeTimeout: a router that cannot be reached, or a job that
// no longer holds a password to reach it with, is logged and the set-up still
// ends. The removal runs after the row is written for exactly that reason.
//
// From the reset onwards it is refused. There is nothing to abandon by then:
// the router has been cleared, and closing the record would leave a
// half-configured device with no version, no credentials and no way back —
// while the job goroutine carried on writing to the row anyway. The recoveries
// for a set-up that has gone wrong are "Put back what you had" and "Try
// again", and both are offered from the job once it has finished.
//
// So is a set-up whose router an earlier attempt already cleared
// (routerCleared). "Try again" stands the job back up as configured, then
// reviewed, but the router is still the one that attempt left. The sign-in
// the retry armed in memory is the way in to it now, the credentials Review
// sealed are the ones it will answer to once the reset runs, the copy of the
// old settings is locked with the password the row keeps, and "Put back what
// you had" is offered from this job alone. Abandoning would throw all of that
// away.
func (j *Job) Abandon(ctx context.Context, user string) error {
	// opMu from the read to the last write, script removal included, exactly
	// as the review's expiry takes it (owner's list 1).
	j.opMu.Lock()
	defer j.opMu.Unlock()
	job, ok, err := j.cfg.Store.Takeover.Active(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNoJob
	}
	if State(job.State) == StateRunning || routerCleared(messagesOf(&job)) {
		return ErrWrongState
	}
	job.State = string(StateAbandoned)
	job.User = user
	// The generated credentials go with it. Nothing was ever sent to the
	// router, so they are valid for nothing and no recovery will want them —
	// which is the whole test for keeping them (see keepsCredentials). A
	// review that is not going to be confirmed must not leave a password for
	// a router that never heard it sitting in the database.
	job.Creds = store.TakeoverCreds{}
	dropPrevious(&job)
	if err := j.step(ctx, &job, Step(job.Step), "skipped", "you stopped this set-up"); err != nil {
		return err
	}
	// A review this set-up passed has nothing left to expire, and its file
	// comes off below (launch-safety spec T3).
	j.stopExpiry()
	// After the row, before the password goes: this needs the credentials the
	// user typed, and the set-up is already abandoned whatever comes of it.
	// A job stopped at the preflight never had a script uploaded, and the
	// [find name=…] this issues matches nothing on such a router — one dial
	// is the whole cost of not having to guess which reviews got as far as
	// the upload.
	j.removeScriptBestEffort(ctx, &job)
	j.mu.Lock()
	j.admin = routeros.SSHConfig{}
	j.mu.Unlock()
	return nil
}

// fail records a step's failure, names what it left on the router and ends the
// job. Every failure arm from the reset onwards goes through here, so the row
// a browser reads back always carries both halves of the answer: what went
// wrong, and what can be done about it (spec §4's classification table).
//
// The message is masked for the same reason reviewFailed masks its own: it
// quotes the router's words back, takeover_jobs.error is a plain column, and
// the API hands it straight to the browser.
func (j *Job) fail(ctx context.Context, job *store.TakeoverJob, s Step, class Classification, cause error) {
	job.Classification = string(class)
	job.State = string(StateFailed)
	_ = j.lastStep(ctx, job, s, "failed", reconcile.MaskSecrets(cause.Error()))
}

// finish is the last thing every run does, however it ended: it writes the
// job's final row, discards the credentials the job no longer needs, emits the
// step the job ended on, and lets the apply lock go with the outcome to
// record.
//
// The admin password is the one the user typed: it was never written down, so
// dropping the field is the whole of it, and a recovery that needs it asks for
// it again (spec §4, and the recover route's own password field).
//
// The row is written before the lock is released, not after: serve's shutdown
// waits on the same ApplyFinished callback the release fires, so releasing
// first would let a SIGTERM close the store out from under this write.
//
// The step the job ended on is emitted after the row, because the wizard
// re-reads the job on that event and never again (see lastStep), and before
// the lock goes, like everything else the job does.
func (j *Job) finish(ctx context.Context, job *store.TakeoverJob) {
	j.mu.Lock()
	release, ending := j.release, j.ending
	j.release, j.admin, j.ending = nil, routeros.SSHConfig{}, nil
	j.mu.Unlock()
	if !keepsCredentials(job) {
		backup := job.Creds.BackupPassword
		job.Creds = store.TakeoverCreds{}
		dropPrevious(job)
		if keepsBackupPassword(job) {
			job.Creds.BackupPassword = backup
		}
	}
	job.UpdatedAt = j.cfg.Now()
	if _, err := j.cfg.Store.Takeover.Put(ctx, *job); err != nil {
		slog.Error("could not record how the set-up ended", "job", job.ID, "err", err)
	}
	if ending != nil {
		j.emit(reconcile.Event{Name: "takeover", Data: *ending})
	}
	if release != nil {
		release(reconcile.Result{OK: State(job.State) == StateDone, Error: job.Error})
	}
}

// keepsCredentials reports whether a finished job's sealed credentials are
// still the only ones that can sign in to the router (spec §4, Persistence, as
// amended by this task's review).
//
// They go once they are safely in settings — a job reaches "done" only after
// step 8 has recorded them — or once they can no longer matter: a restored or
// abandoned job, and a job that failed before the reset was issued
// ("nothing-changed"), all leave a router running the configuration it had
// before Amberwall, which these credentials were never valid for.
//
// Everything else keeps them, and that is the whole point of the rule. A
// take-over that failed after the reset may have left a router whose script
// ran far enough to create the service user and set the new admin password —
// verification failing does not mean neither exists — and both "Put back what
// you had" and "Try again" have to sign in to that router. Clearing the row
// there would destroy the only copy of either, on the one path where they are
// most needed.
func keepsCredentials(job *store.TakeoverJob) bool {
	if State(job.State) != StateFailed {
		return false
	}
	// And once step 8 has run they are in settings, whatever the
	// classification says. A job carries a version id only after
	// RecordTakeover returned, which is after the credentials and every
	// setting were written; a failure past that point — the audit, or a panic
	// recovered on the way out — is classified from the router's state and
	// can well come back "partial". Keeping the sealed copy there would leave
	// a live router password in a second place for no recovery that needs it.
	if job.VersionID != 0 {
		return false
	}
	return Classification(job.Classification) != ClassNothingChanged
}

// keepsBackupPassword reports whether a finished job keeps the password its
// before-Amberwall copy was saved with, when keepsCredentials drops the rest
// (launch-safety spec T12). A job that failed before step 8 keeps it, whatever
// the classification: "Try again" reuses the copy, its Review carries the
// password over (render.go), and its step 8 keeps it in settings. A refused
// reset ("nothing-changed") drops the router's credentials and is still one
// "Try again" away from that. Every other ending needs it no longer: from
// step 8 on it is in settings, and a restored job's copy has been put back.
func keepsBackupPassword(job *store.TakeoverJob) bool {
	return State(job.State) == StateFailed && job.VersionID == 0
}

// carrySecretsForward replaces every secret in doc that is still the mask
// placeholder with the value already stored, matching SSIDs by key.
//
// It is the other half of maskSecrets. The wizard's forms are filled from
// whatever GET /takeover returned, and after a reload — the ordinary case,
// since the reset drops the browser's network — that document carries
// placeholders rather than passphrases. Writing those through would hand the
// router eight bullet characters as its Wi-Fi password.
//
// A placeholder with nothing behind it is therefore refused rather than
// stored: the mask is 24 bytes, so it satisfies every length rule
// intent.Validate has and would sail through to the router as a real
// password. That happens whenever the form carries a secret this job has
// never held — a Wi-Fi network added in "more settings", a document pasted
// from another install — and the only honest answer is to ask for it again.
// Anything the user actually typed differs from the placeholder and replaces
// the stored value as usual.
func carrySecretsForward(doc *intent.Document, storedIntent []byte) error {
	var stored *intent.Document
	if len(storedIntent) > 0 {
		var err error
		if stored, err = intent.Load(storedIntent); err != nil {
			// Not fatal in itself: every placeholder below then has nothing
			// behind it and is refused one by one, naming what to retype.
			slog.Error("the stored take-over configuration could not be read, so its secrets cannot be kept", "err", err)
		}
	}
	was := map[string]string{}
	if stored != nil {
		for _, s := range stored.Wifi.SSIDs {
			was[s.Key] = s.Passphrase
		}
	}
	for i, s := range doc.Wifi.SSIDs {
		if s.Passphrase != maskText {
			continue
		}
		if was[s.Key] == "" {
			name := s.Name
			if name == "" {
				name = s.Key
			}
			return fmt.Errorf("%w: type the Wi-Fi password for %q again", ErrInvalidIntent, name)
		}
		doc.Wifi.SSIDs[i].Passphrase = was[s.Key]
	}
	if doc.VPN.WireGuard.PrivateKey == maskText {
		if stored == nil || stored.VPN.WireGuard.PrivateKey == "" {
			return fmt.Errorf("%w: send the router's remote-access key again", ErrInvalidIntent)
		}
		doc.VPN.WireGuard.PrivateKey = stored.VPN.WireGuard.PrivateKey
	}
	if doc.WAN.PPPoE != nil && doc.WAN.PPPoE.Password == maskText {
		if stored == nil || stored.WAN.PPPoE == nil || stored.WAN.PPPoE.Password == "" {
			return fmt.Errorf("%w: type your broadband password again", ErrInvalidIntent)
		}
		doc.WAN.PPPoE.Password = stored.WAN.PPPoE.Password
	}
	return nil
}

// loadIntent parses a document, wrapping a failure in ErrInvalidIntent so the
// API answers it with a 400 that names what was wrong rather than the 502 an
// unwrapped error would get. The rules come after the secrets are carried
// forward (PutIntent), and refuse with every problem (checkAgainstRouter).
func loadIntent(intentYAML string) (*intent.Document, error) {
	doc, err := intent.Load([]byte(intentYAML))
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidIntent, err.Error())
	}
	return doc, nil
}

// loadFor is loadIntent over LoadFor: it fits the document against the
// router's part and hands back the fit's problems for the caller to refuse
// with, ahead of the rules'.
func loadFor(intentYAML string, hw intent.Hardware) (*intent.Document, []intent.Problem, error) {
	doc, problems, err := intent.LoadFor([]byte(intentYAML), hw)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %s", ErrInvalidIntent, err.Error())
	}
	return doc, problems, nil
}

// refuse is the wizard's refusal of a configuration: every problem, in the
// order checkAgainstRouter found them, behind ErrInvalidIntent, in the same
// shape as reconcile's writers (spec §2.4). The API answers it with the first
// problem's sentence and every problem's path.
func refuse(problems []intent.Problem) error {
	return fmt.Errorf("%w: %w", ErrInvalidIntent, &intent.Refusal{Problems: problems})
}

// mainGateway is the router's own address on the main network. Validate
// guarantees exactly one network of kind "main", so the loop always finds it;
// the empty fallback is for a document that never went through Validate.
func mainGateway(doc *intent.Document) string {
	for _, n := range doc.Networks {
		if n.Kind == "main" {
			return n.Gateway
		}
	}
	return ""
}
