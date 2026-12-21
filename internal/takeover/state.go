package takeover

import (
	"errors"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// Step is one of design §4's nine steps. The value is what the database, the
// API and the SSE stream all carry; Label is what a person reads.
type Step string

// The nine steps, in the order they run.
const (
	StepPreflight Step = "preflight"
	StepSnapshot  Step = "snapshot"
	StepRender    Step = "render"
	StepReset     Step = "reset"
	StepWait      Step = "wait"
	StepVerify    Step = "verify"
	StepCleanup   Step = "cleanup"
	StepRecord    Step = "record"
	StepAudit     Step = "audit"
)

// Steps is the fixed order the wizard walks, and the order its progress list
// is drawn in. Nothing in the daemon iterates it — each step names itself as
// it runs — but it is the canonical list, and the test that proves every step
// has a plain-words Label reads it, so a tenth step added without one fails
// there rather than reaching a browser as a raw enum.
var Steps = []Step{StepPreflight, StepSnapshot, StepRender, StepReset, StepWait,
	StepVerify, StepCleanup, StepRecord, StepAudit}

// State is where the job as a whole has got to. It is coarser than Step: a
// job sits in "running" for six of the nine steps.
type State string

// The eight states a job can be in; the last four end it.
const (
	StatePreflight  State = "preflight"  // step 1 done; the wizard is editing the intent
	StateConfigured State = "configured" // an intent has been PUT
	StateReviewed   State = "reviewed"   // snapshot + dry-run passed; awaiting the typed phrase
	StateRunning    State = "running"    // from the reset onwards
	StateDone       State = "done"
	StateFailed     State = "failed"
	StateRestored   State = "restored"
	StateAbandoned  State = "abandoned"
)

// Classification is what a failure left behind on the router (spec §4). It is
// the difference between "nothing happened, try again" and "the router is
// sitting on factory defaults and needs a hand".
type Classification string

// The five outcomes spec §4 tabulates, each with its own recovery, the
// take-over's refusal, and a router that ran the whole script before anything
// checked it.
const (
	ClassNothingChanged  Classification = "nothing-changed"
	ClassPartial         Classification = "partial"
	ClassFactoryDefaults Classification = "factory-defaults"
	ClassUnreachable     Classification = "unreachable"
	ClassRestored        Classification = "restored"
	// ClassNotVouched: the router's own shell named a certificate other than
	// the one the handshake showed, so the service password never went out
	// (M5c spec §3.8, ruling PW-50). classify never gives it: the job is
	// failed with it where the refusal happens, its sentence is the
	// household's own, and its only way on is "Try again".
	ClassNotVouched Classification = "not-vouched"
	// ClassUnchecked: the router ran every line of the script, and a step
	// after the reset stopped before Amberwall had checked it (launch-safety
	// spec T1). classify gives it no sentence of its own, so the job keeps
	// the words of what stopped it. Its way on is "Finish setting up".
	ClassUnchecked Classification = "unchecked"
)

// Command strings and the file names they carry are package variables so a
// test can change one without a build tag; production never does (plan
// decision P18). The timings steps 5 and 6 wait out belong here too.
var (
	// ScriptName is the rendered take-over script: uploaded before the
	// dry-run, named again by run-after-reset, and removed in step 7.
	ScriptName = "aw-takeover.rsc"
	// SSHPublicKeyName is the file the rendered script's /user/ssh-keys
	// import line reads. That import *consumes* the file (spike S2/S3,
	// confirmed twice), so it is uploaded afresh on every Review rather than
	// assumed to still be there.
	SSHPublicKeyName = "amberwall.pub"
	// CertName is the self-signed certificate the rendered script signs and
	// puts on www-ssl. It matches render.Params' own default and
	// routeros.BootstrapOptions', so a taken-over router and a bootstrapped
	// one carry the same certificate name.
	CertName = routeros.DefaultCertName
	// DryRunSuccessText is the one line RouterOS prints when the import
	// dry-run found nothing wrong, and the only thing that decides whether
	// the dry-run passed: the menu prints its refusals to stdout with a zero
	// exit status, so the status alone reads as success (spike S3).
	DryRunSuccessText = "No syntax errors found in the import file"
	// ConfirmPhrase is what the user types to arm the reset (plan decision
	// P17). Review hands it back so the wizard asks for exactly what Confirm
	// will accept.
	ConfirmPhrase = "take over"
	// ResetCommand is step 4, exactly. no-defaults=yes leaves RouterOS's own
	// starter configuration off — the rendered script is the configuration —
	// keep-users=no takes the label password with it, and run-after-reset is
	// what makes the script run at all: files in the router's file store
	// survive the reset, which is the whole mechanism (spike S3).
	ResetCommand = "/system reset-configuration no-defaults=yes skip-backup=yes keep-users=no run-after-reset=aw-takeover.rsc"
	// BackupLoadCommand puts the "before Amberwall" copy back: the copy's
	// name, then its password quoted with routeros.Quote (launch-safety spec
	// T12). The password argument is mandatory even for a backup saved
	// without one, as a job from before T12 has: RouterOS refuses the command
	// outright without it ("missing value(s) of argument(s) password" —
	// the sixth rig-found fix), so such a job passes
	// routeros.Quote(""), which is "". The router reboots as it takes, so the
	// connection dropping is what success looks like from here.
	BackupLoadCommand = `/system/backup load name=%s password=%s`
	// ReconnectWait is how long step 5 waits for the router to come back. The
	// bench measured boot-to-REST at about 62 s; five minutes covers a slow
	// boot and a long run-after-reset without leaving a job waiting all day
	// for a router that is never coming back.
	ReconnectWait = 5 * time.Minute
	// RestoreWait is how long Put back waits for the router to come back from
	// the backup load as itself. It is separate from ReconnectWait because a
	// backup load reboots slower than the take-over's reset: on bench 2 an ax3
	// took at least 3m24s to answer SSH after one (S9-2), and an ax3 has taken
	// 7m32s to come back from a reset to its defaults. A wait that runs out
	// costs only time. One that ends too soon reports a router that was put
	// back as one that wasn't. It is a variable so tests can shrink it, as
	// ReconnectWait is.
	RestoreWait = 10 * time.Minute
	// ProbeInterval is the gap between two probes of a router that has not
	// answered yet, and between two of check 3's reads of an internet address
	// that has not come up yet.
	ProbeInterval = 5 * time.Second
	// ProbeTimeout bounds one probe. A booting router accepts a TCP
	// connection before it will speak SSH or TLS on it — observed on CHR
	// under QEMU — and a probe that waited out the whole reconnect window on
	// one such connection would never see the router that came back at 62 s.
	// Ten seconds is long enough for a slow handshake on a device that is
	// busy applying a configuration, and short enough to leave the window
	// dozens of attempts.
	ProbeTimeout = 10 * time.Second
	// QuestionTimeout bounds the certificate question inside one probe (M5c
	// spec §3.8), as the trust check bounds its own (§3.2 step 4).
	// ProbeTimeout's 10 s usually ends a stalled question first; this bound
	// guards against a raised ProbeTimeout.
	QuestionTimeout = 15 * time.Second
	// WANAddressWait is how long step 6's check 3 waits for the internet
	// address, reading again every ProbeInterval until one appears: a PPPoE
	// session or a slow DHCP lease can come up after the router's REST
	// answers (launch-safety spec T5). 60 s is the spec's default, for every
	// kind of connection; the bench measures how long a PPPoE session takes
	// (RC-27).
	WANAddressWait = 60 * time.Second
)

// ReviewExpiry is how long a review that passed can still be confirmed,
// counted from the UpdatedAt the job was written with when it became reviewed
// (launch-safety spec T3). Its set-up file waits on the router meanwhile,
// holding every password the script sets. A review nobody confirms in that
// time is stood back down to configured and its file comes off; the next
// Review uploads a fresh one.
const ReviewExpiry = 30 * time.Minute

// ReviewResult is what steps 2 and 3 have to show for themselves: the
// dry-run's own output, the script that produced it, the name the "before
// Amberwall" copy was saved under on the router, the phrase the user must
// type to go on, and what the household should know before typing it.
//
// The dry-run's output is handed back rather than summarised because a clean
// dry-run is necessary but not sufficient, and the wizard says so: spike S3
// saw a wrong-length WireGuard key and a hyphenated logging-action name both
// pass a clean verbose dry-run and then fail for real, mid-run-after-reset.
// It is masked as thoroughly as the script is, because verbose=yes echoes
// every line it read and those lines *are* the script.
type ReviewResult struct {
	DryRun string `json:"dryRun"` // masked
	Script string `json:"script"` // masked
	Backup string `json:"routerBackup"`
	Phrase string `json:"phrase"` // always ConfirmPhrase
	// Warnings is each of the settings' warnings, in the words statusOf
	// places beside a field (launch-safety spec T1), for the web to show
	// above the phrase. None of them refuses the review.
	Warnings []string `json:"warnings,omitempty"`
}

// renderedCreds is what Review generates: the service user's password, the
// admin password the script sets after the key import, and the server's own
// ed25519 key pair. It is an alias rather than a second copy of the same four
// fields because the one place they live is the sealed job row — Review writes
// them straight into it and step 8 moves them into settings (spec §4,
// Persistence). The alias exists only so this package's code reads as its own.
// Its fifth field, BackupPassword, is the snapshot's rather than Review's:
// Review carries it over from the set it replaces (launch-safety spec T12).
type renderedCreds = store.TakeoverCreds

// Progress is one step's outcome, persisted in the job's log and published on
// the SSE stream. JobID is the take-over row it belongs to (P11): one stream
// serves the whole daemon, so an event has to say which job it is about — a
// second browser tab that starts a fresh set-up publishes on the same stream,
// and the first tab must not draw the second tab's steps as its own.
type Progress struct {
	JobID          int64          `json:"jobId"`
	Step           Step           `json:"step"`
	Status         string         `json:"status"` // "running" | "ok" | "failed" | "skipped"
	Message        string         `json:"message,omitempty"`
	Classification Classification `json:"classification,omitempty"`
}

// Sentinel errors the API maps to status codes: 400 for something the request
// itself got wrong, 404 for "there is nothing to act on", 409 for state the
// request cannot satisfy right now.
var (
	ErrJobActive = errors.New("takeover: a set-up is already in progress")
	ErrNoJob     = errors.New("takeover: there is no set-up in progress")
	// ErrJobChanged refuses a request for a set-up that is no longer the
	// current one, because the page that sent it was out of date. Close,
	// Recover and Snapshot name the set-up they act on (the review of #17,
	// A2), and a request for any other is refused before anything is done.
	// The API answers 409 with its own sentence and the code job-changed.
	ErrJobChanged   = errors.New("takeover: that set-up is no longer the current one")
	ErrWrongState   = errors.New("takeover: that step cannot run yet")
	ErrWrongPhrase  = errors.New("takeover: type the confirmation phrase exactly")
	ErrNeedPassword = errors.New("takeover: the router's admin password is needed again")
	// ErrInvalidIntent is a configuration the wizard sent that Amberwall will
	// not store: it does not parse, it fails validation, or it still carries a
	// masked secret there is no stored value to put back in its place. All
	// three are the request's own mistake, so the API answers 400 and shows
	// the wrapped message — which names what to fix. It mirrors
	// reconcile.ErrInvalidIntent, including the wrapping shape.
	ErrInvalidIntent = errors.New("takeover: that configuration cannot be used")
	// ErrUnknownAction is a recovery the wizard asked for by a name this
	// package does not have. Only restore, retry, check and finish exist —
	// nothing here reboots the router unasked (design decision D4) — and a
	// name that is not one of them is the request's own mistake, so the API
	// answers 400 rather than the 502 an unmapped error would get.
	ErrUnknownAction = errors.New("takeover: that is not something this can do")
	// ErrNoBackup refuses "Put back what you had" on a job that never got as
	// far as keeping a copy: step 2 failed, or never ran. There is nothing to
	// load, and 409 says so — the request is fine, the job cannot satisfy it.
	ErrNoBackup = errors.New("takeover: there is no copy to put back — nothing had been saved when this stopped")
	// ErrWifiNotAcknowledged refuses Confirm for a job whose computer is on
	// the router's Wi-Fi when the confirm step's box was not ticked
	// (launch-safety spec T7). Nothing has changed on the router; the API
	// answers 409 with its own sentence and the code wifi-not-acknowledged.
	// After Confirm's own look, the row holds what that look read (G2).
	ErrWifiNotAcknowledged = errors.New("takeover: the computer running Amberwall is on the router's Wi-Fi, and the box saying it will be reconnected was not ticked")
	// ErrNoAdminPassword refuses Start for a router whose admin password is
	// empty (Any MikroTik spec D3): such a router got past Start and no
	// further. Nothing is dialled. The API answers 400 with its own sentence
	// and the code no-admin-password.
	ErrNoAdminPassword = errors.New("takeover: the router's admin password is needed, and this router has none")
	// ErrNoRouterAddress refuses Start for an empty router address, or one
	// of spaces only, before the password is looked at. Nothing is dialled.
	// The API answers 400 with its own sentence and the code
	// no-router-address.
	ErrNoRouterAddress = errors.New("takeover: the router's address is needed")
	// ErrReviewExpired refuses Confirm for a review older than ReviewExpiry
	// (launch-safety spec T3), whether its timer has stood the job down
	// already or Confirm is the first to find it expired. Nothing is armed,
	// held or sent; the API answers 409 with its own sentence and the code
	// review-expired, and the confirm step offers Check it again.
	ErrReviewExpired = errors.New("takeover: this review has expired; review the settings again")
	// ErrUntestedNotAccepted refuses Review and Confirm for a job whose
	// router is a model Amberwall has not been tested on, until the first
	// screen's box is ticked (Any MikroTik spec D3). Server-enforced: another
	// tab or an API client cannot skip it. The API answers 409 with its own
	// sentence and the code untested-not-accepted.
	ErrUntestedNotAccepted = errors.New("takeover: this router is a model Amberwall hasn't been tested on, and the box saying it may be set up anyway was not ticked")
	// ErrNotAnsweringYet refuses Try again for a job holding two sets when
	// the router answers to neither: only the router could say which one it
	// takes, so both are kept and nothing is written or armed. The API
	// answers 409 with its own sentence and the code router-not-answering.
	ErrNotAnsweringYet = errors.New("takeover: the router is not answering yet, so which sign-in it takes cannot be told")
)

// finished reports whether a state ends the job.
func (s State) finished() bool {
	switch s {
	case StateDone, StateFailed, StateRestored, StateAbandoned:
		return true
	}
	return false
}

// stepNeedsPassword reports whether a job *found at this step after a
// restart* still needs the admin password the user typed. Its only two
// callers are Status and (from Task 13) Resume, and both are asking about a
// job that may have outlived the process that started it.
//
// Only the steps before the reset need it. Spec §4 says "steps 1-4" of the
// forward path, and that is right about the forward path — Confirm issues the
// reset as admin — but a job that reaches Confirm was started by Review in the
// same process, which still holds the password. A job *resumed* at StepReset
// is past that: the reset has gone out, and everything after it signs in as
// the service user with the credentials Review sealed into the job row.
func stepNeedsPassword(s Step) bool {
	switch s {
	case StepPreflight, StepSnapshot, StepRender:
		return true
	default:
		return false
	}
}

// beforeTheReset reports whether the next thing this job does signs in with
// the admin credentials the user typed — which is the whole question both
// needsPassword and resumable are asking, from opposite sides.
//
// Every state but running is: the wizard is holding the job, and the two calls
// it can make from there both sign in as admin (Review renders and dry-runs
// over that session, and the reset Confirm arms is issued on it). That
// includes the states a row lands in when something *else* put it there — a
// retry's claim stands a failed job back up as "configured" and leaves the
// step where the failure was (claimForRetry), so the step alone would say this
// job was past the reset when the only thing it can do next is a review.
//
// A running job is past it: everything from the reset onwards signs in as the
// service user with the credentials Review sealed into the row. The step is
// still consulted for the one shape that contradicts the state — a row that
// says running at a step before the reset, which is what a process that died
// mid-write leaves behind.
func beforeTheReset(job store.TakeoverJob) bool {
	return State(job.State) != StateRunning || stepNeedsPassword(Step(job.Step))
}

// routerCleared reports whether this job's progress list shows the router has
// been cleared, by this attempt or an earlier one (A1). It asks the list
// because a retry leaves the list alone: claimForRetry stands a failed job
// back up as configured and clears the classification and the error that
// said how it ended, but every step the earlier attempt wrote is still there.
//
// Three kinds of entry say so. The reset's "ok", written as the command went
// out. And any step after the reset, because a resumed job never writes the
// reset's "ok" (D4) and goes straight on to the wait. And an entry classified
// anything but nothing-changed: every entry carries the job's classification
// as it was when the entry was written (persistStep), and a job carries any
// other only once a failure from the reset onwards named it. A job stopped at
// the reset step itself is among those: named by asking the router
// (failAfterReset), or partial because its row could not be read after a
// restart (run).
func routerCleared(msgs []Progress) bool {
	for _, p := range msgs {
		switch p.Step {
		case StepWait, StepVerify, StepCleanup, StepRecord, StepAudit:
			return true
		case StepReset:
			if p.Status == "ok" {
				return true
			}
		}
		if p.Classification != "" && p.Classification != ClassNothingChanged {
			return true
		}
	}
	return false
}

// stepLabels are the plain words the wizard shows. They live here rather than
// in the web so the API, the CLI and the SSE stream all say the same thing.
var stepLabels = map[Step]string{
	StepPreflight: "Looking at your router",
	StepSnapshot:  "Keeping a copy of what you have now",
	StepRender:    "Preparing the new configuration",
	StepReset:     "Clearing the router",
	StepWait:      "Waiting for the router to come back",
	StepVerify:    "Checking everything works",
	StepCleanup:   "Tidying up",
	StepRecord:    "Saving this as change 1",
	StepAudit:     "Checking the router is secure",
}

// Label is the step in plain words. An unknown step has none, rather than a
// made-up one.
func (s Step) Label() string { return stepLabels[s] }
