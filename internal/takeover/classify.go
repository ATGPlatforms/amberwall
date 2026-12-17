package takeover

import (
	"context"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// stockIdentity is what RouterOS calls a router with no configuration on it.
// The rendered script's first step creates the service user, and step 4 sets
// an identity of its own (M5c spec §2.6, render/system.go). So a device still
// answering to this name is one the script never reached only if it has no
// service user either, which is what looksLikeFactoryDefaults checks.
const stockIdentity = "MikroTik"

// The reads the classifier makes. All of them are prints: nothing here changes
// a single setting on a router that is already in trouble.
const (
	// scriptLogCommand and criticalLogCommand are the two places a failed
	// take-over script's own words end up, and which one it is depends on how
	// the script was run.
	//
	// An /import issued from an SSH session logs under "script". A
	// run-after-reset abort — the only one that matters here — is logged under
	// system,error,critical instead, and not under "script" at all. Confirmed
	// on the CHR rig against RouterOS 7.24.1 (Task 14): a script that stopped
	// at line 23 left seven entries under system,error,critical and *nothing*
	// under "script", so asking only for "script" found nothing, and the
	// wizard showed "the router did not answer at ... within 5m0s" instead of
	// the line the router had refused. Both are asked for now.
	scriptLogCommand   = `/log print where topics~"script"`
	criticalLogCommand = `/log print where topics~"critical"`
	userListCommand    = "/user print"
	identityCommand    = "/system/identity/print"
	// adminCommand reads the router's own admin user, which the script's last
	// line disables (golden :175). The preflight makes the same read before
	// the reset. Terse output writes a disabled user's X in the flag column
	// (RC-1, captured on the CHR rig against RouterOS 7.24.1).
	adminCommand = `/user print terse where name="admin"`
)

// classify names what the take-over left on the router, in the order spec §4's
// table gives, and hands back the sentence the wizard shows for it. Each row is
// a strictly weaker statement than the one above, so the order is the whole
// algorithm.
//
// The sentence is empty when the router itself could say nothing the caller
// does not already know: a step that failed by name ("addresses are being
// handed out") is a better answer than anything a silent log could offer, so
// its caller keeps its own. Only where the router really does know more — its
// script log, the fact that it is sitting on factory defaults, the fact that it
// never came back — does this speak.
//
// Its one write is taking the set-up file off a router it has signed in to
// (launch-safety spec T3). Removing a file that is already gone changes
// nothing, so "Check again" can still run it as often as the user presses the
// button.
//
// It makes one pass rather than waiting the reconnect window out a second time.
// Step 5 has already spent ReconnectWait asking whether the router is there,
// and asking again would double how long a failed take-over takes to say what
// went wrong; a router that comes back later is what "Check again" is for.
func (j *Job) classify(ctx context.Context, job *store.TakeoverJob, waited time.Duration) (Classification, string) {
	// Row 1: the reset was never issued, so the router is exactly as the user
	// left it and nothing is asked of it. The caller's own error is the whole
	// story, and dialling a router nothing has touched could only produce a
	// worse one.
	switch Step(job.Step) {
	case StepPreflight, StepSnapshot, StepRender:
		return ClassNothingChanged, ""
	}
	// And once named, it stays named. A job already called nothing-changed is
	// one whose reset was refused outright — the console answered back and the
	// router carried on running what it always had (spike S3's shape) — and no
	// later look at that router can make the reset have happened after all.
	// Without this, "Check again" on such a job would go and question a device
	// nothing was ever sent to, and report whatever that produced: no
	// credentials left to dial with reads as unreachable, and a router that
	// never had Amberwall's key refuses it and reads as factory defaults.
	if Classification(job.Classification) == ClassNothingChanged {
		return ClassNothingChanged, ""
	}
	s, previous, refused := j.dialEitherSet(ctx, job)
	if s == nil {
		// Row 4 as a real network shows it: the router is there and talking
		// SSH, it just will not accept Amberwall's key, at any address it was
		// looked for at. The script never created the user the key belongs
		// to.
		if refused {
			return ClassFactoryDefaults, factoryDefaultsMessage(job)
		}
		// Row 5 for a computer the reset cut off from the router by design:
		// it was on the router's Wi-Fi, which the reset replaced, or the
		// settings moved its network off its address. The router may be fine
		// and only out of its reach, so the sentence says what to do next.
		if msg, ok := cutOffMessage(job); ok {
			return ClassUnreachable, msg
		}
		// Row 5, said in terms of what this call actually did: step 5 spends
		// the whole reconnect window on the question and can say so, and
		// "Check again" makes one dial and cannot.
		if waited > 0 {
			return ClassUnreachable, "The router did not come back within " + waited.String() + "."
		}
		return ClassUnreachable, "The router is still not answering."
	}
	defer func() { _ = s.Close() }()
	// Rows 3 and 4 both start here: Amberwall's key signed in, so the router
	// is up and the question is only how far the script got. What tells them
	// apart is the router's own state: a partial run can leave the service
	// user with the key and a broken network, and the user that exists is the
	// evidence that the script ran.
	if j.looksLikeFactoryDefaults(ctx, s) {
		return ClassFactoryDefaults, factoryDefaultsMessage(job)
	}
	// Row 3. The failing line is the difference between telling the user which
	// line of their configuration the router refused and telling them
	// "something went wrong".
	line := j.scriptFailure(ctx, s)
	// The set-up file comes off here, on this row and the two below it, once
	// the log has been read (launch-safety spec T3). It holds every password
	// the script sets, and nothing needs it now: the log names the refused
	// line by its number, "Try again" uploads a new file, and "Finish setting
	// up" never runs one. "Check again" comes through here too, so a router
	// that comes back later loses the file then.
	j.removeScript(ctx, s)
	class, msg := ClassPartial, ""
	if line != "" {
		msg = "The router stopped part-way through: " + line
	} else if j.everyLineRan(ctx, job, s) {
		// No line was refused, and the script's last line, which disables
		// admin, ran. RouterOS stops at the first line it refuses, so the
		// router ran every line, and what stopped the job was a step after
		// the reset that checks it. No sentence of its own: the job keeps
		// the words of what stopped it.
		class = ClassUnchecked
	}
	// Only the previous set signed in, so this attempt's reset never took:
	// the router is as the attempt before left it, and what its log says is
	// about that attempt.
	if previous {
		msg = "The router didn't restart this time, so it is still as the last attempt left it."
		if line != "" {
			msg += " That attempt stopped part-way through: " + line
		}
	}
	return class, msg
}

// failAfterReset ends a job that failed from the reset onwards: it asks the
// router what it left behind, names it, and shows whichever sentence says more
// — the router's own, when it has one, or the caller's, which named the step
// or the check that failed.
//
// Every failure arm past the reset goes through here rather than through fail,
// so no arm has to decide for itself what state the router is in, and the two
// arms before the reset keep fail's fixed nothing-changed on a router no
// attempt has cleared; on a router an earlier attempt cleared they come here
// too.
func (j *Job) failAfterReset(ctx context.Context, job *store.TakeoverJob, s Step, cause error) {
	// Only the wait step spent the reconnect window; every other arm got here
	// from a router that had already answered.
	waited := time.Duration(0)
	if s == StepWait {
		waited = ReconnectWait
	}
	class, detail := j.classify(ctx, job, waited)
	if detail == "" {
		detail = cause.Error()
	}
	job.Classification = string(class)
	job.State = string(StateFailed)
	// Masked here rather than at each arm, for the reason fail masks its own:
	// this text quotes the router back — its script log at that — and
	// takeover_jobs.error is a plain column the API hands straight to a
	// browser.
	_ = j.lastStep(ctx, job, s, "failed", reconcile.MaskSecrets(detail))
}

// factoryDefaultsMessage is row 4's sentence. The copy of what the user had is
// the point of it: the reset does not remove files, so the backup step 2 saved
// is still sitting in the router's file store and is the way back, whatever
// else went wrong.
func factoryDefaultsMessage(job *store.TakeoverJob) string {
	msg := "The router was cleared but the new configuration never ran."
	if job.RouterBackup != "" {
		msg += " Your old settings are still on the router as " + job.RouterBackup + "."
	}
	return msg
}

// scriptFailure is the failing line from the router's own log, or "" when the
// log does not say (failingLine).
func (j *Job) scriptFailure(ctx context.Context, s *routeros.SSH) string {
	return failingLine(scriptLog(ctx, s))
}

// scriptLog is the router's log under the two topics a failed take-over
// script's own words end up in, read once for every question asked of it.
func scriptLog(ctx context.Context, s *routeros.SSH) string {
	// ExecRaw, not Exec: this output is a dump, and a log of errors trips
	// every marker Exec scans for — the words being the whole point of reading
	// it. A menu that will not answer contributes nothing rather than losing
	// the other one's answer.
	//
	// Bounded per read (probeRead), like every other read after the reset: the
	// router being diagnosed here is by definition one that has just gone
	// wrong, and a log dump that never arrives must cost this diagnosis one
	// ProbeTimeout rather than the goroutine.
	out := ""
	for _, cmd := range []string{scriptLogCommand, criticalLogCommand} {
		part, err := probeRead(ctx, s, cmd)
		if err != nil {
			continue
		}
		out += part + "\n"
	}
	return out
}

// failingLine is the failing line in out, the log scriptLog read, or "" when
// the log does not say. RouterOS records a run-after-reset abort as a header
// and then whatever it actually refused, and the refusal is what the user
// needs to read: it names the menu and the line number. Two shapes have been
// seen, and this reads either.
//
// The bench's (spike S3, at line 134 of 165) put the refusal behind the
// script engine's own word:
//
//	... system,error,critical error while running run-after-reset script:
//	... system,error,critical failure: invalid private key (/interface/wireguard/add; line 134)
//
// The CHR rig's (Task 14, RouterOS 7.24.1) has no such word — the menu's own
// validation message is logged verbatim, wrapped over several entries:
//
//	... system,error,critical error while running run-after-reset script:   progress: |
//	... system,error,critical invalid value for argument interface:
//	... system,error,critical     input does not match any value of interface (/interface/bridge/port/add (interface); line 23)
//
// So "failure:" is looked for first, then any line carrying RouterOS's
// "; line <n>" citation, and the header is the last fallback for a router that
// logged one without the other. Anything more clever would be guessing at a
// third shape nobody has seen.
func failingLine(out string) string {
	header, cited := "", ""
	// TrimSpace takes the carriage return with it: RouterOS wraps long log
	// lines and ends each with CR LF, and a line kept with its own \r would go
	// into the job row and out to the browser exactly as it arrived.
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.Contains(line, "failure:"):
			return line
		// Before the header, so a router that puts the citation on the header
		// line itself is read for the more useful of the two.
		case cited == "" && strings.Contains(line, "; line "):
			cited = line
		case header == "" && strings.Contains(line, "run-after-reset"):
			header = line
		}
	}
	if cited != "" {
		// Cut at the router's own closing parenthesis. RouterOS 7.24.1 renders
		// every internal line break of a multi-line log message as a literal
		// "r" before the CRLF — confirmed byte by byte on the CHR rig, where
		// `/log print` produced `… line 23)` `r` `\r` `\n` — so the line as
		// read ends in a stray character that would go straight into the
		// wizard's copy. Nothing useful ever follows the citation, so ending
		// there is both the fix and the tidier answer.
		if end := strings.LastIndex(cited, ")"); end >= 0 {
			cited = cited[:end+1]
		}
		return cited
	}
	return header
}

// ranHeader reports whether out, the log scriptLog read, carries RouterOS's
// own header for a run-after-reset script it stopped. Both shapes failingLine
// reads start with it, and the log is per boot, so a header in it is this
// script's.
func ranHeader(out string) bool {
	return strings.Contains(out, "error while running run-after-reset script:")
}

// scriptStopped reports whether the router stopped its take-over script
// before the end, and the line it refused when its log names one, chosen as
// scriptFailure chooses it. Step 6 asks it on the session Amberwall's key has
// just signed in with: a router that stops late, after the line that switches
// its web service on, answers every other question the take-over asks.
//
// The admin row decides when it can. The script's last line switches admin
// off, so for a job whose preflight found admin on (everyLineRan's signal), a
// row that reads now is the whole answer. Otherwise the log decides, by
// RouterOS's header for a stopped script: a bare "failure:" is not enough,
// because RouterOS logs other critical lines too. The log is read at most
// once, and not at all for a router whose admin says every line ran.
func (j *Job) scriptStopped(ctx context.Context, job *store.TakeoverJob, s *routeros.SSH) (stopped bool, line string) {
	if pf, ok := preflightOf(job); ok && !pf.AdminOffBefore {
		if disabled, found := adminDisabled(ctx, s); found {
			if disabled {
				return false, ""
			}
			return true, failingLine(scriptLog(ctx, s))
		}
	}
	out := scriptLog(ctx, s)
	if !ranHeader(out) {
		return false, ""
	}
	return true, failingLine(out)
}

// looksLikeFactoryDefaults reports whether the router shows no trace of the
// configuration Amberwall rendered: no amberwall user, and the identity
// RouterOS gives a router with nothing on it.
//
// The user is the stronger of the two signals — the rendered script creates it
// (render/system.go) and a run that got anywhere at all leaves it behind — and
// the identity is what separates "the script never ran" from "the router will
// not say who its users are". A router that answers neither question is called
// partial, which is the safer of the two: it is the row that offers both
// recoveries rather than one.
func (j *Job) looksLikeFactoryDefaults(ctx context.Context, s *routeros.SSH) bool {
	out, err := probeRead(ctx, s, userListCommand)
	if err != nil || strings.Contains(out, serviceUser) {
		return false
	}
	return identityOf(ctx, s) == stockIdentity
}

// identityOf is the name the router answers to, or "" when it will not say.
// RouterOS prints one "name: <identity>" line for this menu.
//
// A router that will not say includes one that says nothing at all: the read
// is bounded by ProbeTimeout, so a device answering TCP and no more costs one
// timeout and reads as "" rather than stranding its caller. Every caller
// treats "" as "not the identity I was looking for", which is the fail-closed
// answer on both paths that ask — restoreConfirmed refuses to confirm, and
// looksLikeFactoryDefaults refuses to call it factory-defaults.
func identityOf(ctx context.Context, s *routeros.SSH) string {
	out, err := probeRead(ctx, s, identityCommand)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(out, "\n") {
		if _, name, ok := strings.Cut(line, "name:"); ok {
			return strings.TrimSpace(name)
		}
	}
	return ""
}

// everyLineRan reports whether a router Amberwall's key has signed in to ran
// the whole script: its admin user reads disabled now, and the preflight
// found admin on. A disabled admin proves nothing on a router whose admin was
// already off, missing or unreadable before the reset
// (Preflight.AdminOffBefore), or for a job whose preflight facts cannot be
// read, so those jobs stay partial. Step 6 trusts the same signal the other
// way round (scriptStopped), so a router this calls unchecked has passed that
// check.
func (j *Job) everyLineRan(ctx context.Context, job *store.TakeoverJob, s *routeros.SSH) bool {
	pf, ok := preflightOf(job)
	if !ok || pf.AdminOffBefore {
		return false
	}
	disabled, _ := adminDisabled(ctx, s)
	return disabled
}

// adminDisabled reads the router's own admin user and reports whether it is
// switched off. found is false when the router will not answer, or lists no
// user by that name, and disabled is then false too: a row that can't be
// read counts as not disabled (launch-safety spec T1).
//
// The row is found by its name rather than taken as the only one, so a
// router that ignored the where clause and listed every user is still read
// right.
func adminDisabled(ctx context.Context, s *routeros.SSH) (disabled, found bool) {
	out, err := probeRead(ctx, s, adminCommand)
	if err != nil {
		return false, false
	}
	for _, row := range routeros.ParseTerse(out) {
		if row["name"] == "admin" {
			return strings.Contains(row[routeros.TerseFlags], "X"), true
		}
	}
	return false, false
}

// dialAfterReset opens one SSH connection after the reset, with the service
// key at each of hosts in turn, and says which host signed in. Nothing here
// retries: step 5 has already waited the reconnect window, and each attempt
// is bounded by ProbeTimeout so a half-awake router cannot hold the whole
// diagnosis open.
//
// refused reports the one failure that is not a failure to reach the router:
// every host answered and rejected the key. A router the reset cleared and
// the script never touched looks exactly like that from here, and it is a
// completely different thing to tell the user than "nothing answered". One
// host that refused and one that said nothing is not that: the one that said
// nothing may be the router, still coming up (launch-safety spec T1).
func (j *Job) dialAfterReset(ctx context.Context, hosts []string, creds store.TakeoverCreds) (*routeros.SSH, string, bool) {
	logins := recoveryLogins(hosts, creds)
	refusals := 0
	for _, cfg := range logins {
		one, cancel := context.WithTimeout(ctx, ProbeTimeout)
		s, err := j.dialAt(one, cfg)
		cancel()
		if err == nil {
			return s, cfg.Host, false
		}
		if authRefused(err) {
			refusals++
		}
	}
	return nil, "", len(logins) > 0 && refusals == len(logins)
}

// dialEitherSet opens one session after the reset with whichever set the
// router takes: this attempt's set first, then the previous set at the
// addresses it is looked for at. A session with this attempt's set means the
// previous set is no longer needed, so it goes. A session with the previous
// set means this attempt's reset never took, so that set becomes the job's
// own, with the copy's password kept, and the previous set goes with it. A
// previous set every address refuses has signed in nowhere and goes too; one
// that met no answer stays, because a router that says nothing has said
// nothing about it.
func (j *Job) dialEitherSet(ctx context.Context, job *store.TakeoverJob) (s *routeros.SSH, previous, refused bool) {
	s, _, refused = j.dialAfterReset(ctx, j.targets(job), job.Creds)
	if s != nil {
		dropPrevious(job)
		return s, false, false
	}
	if job.Previous.Empty() {
		return nil, false, refused
	}
	backup := job.Creds.BackupPassword
	s, _, refusedPrevious := j.dialAfterReset(ctx, j.previousHosts(job), job.Previous)
	if s != nil {
		job.Creds = job.Previous
		job.Creds.BackupPassword = backup
		dropPrevious(job)
		return s, true, false
	}
	if refusedPrevious {
		dropPrevious(job)
	}
	return nil, false, refused && refusedPrevious
}

// recoveryLogins are the sign-ins dialAfterReset tries: the service user by
// key, once at each of hosts, and nothing else (launch-safety spec T1,
// decision DS1). Whatever answers at one of those addresses after the reset
// has not yet shown that it is the router. An address where the key works
// needs no password, and one where it does not is owed none. The service
// password still reaches the router, but over REST and only once the key's
// own session has vouched for the certificate (connect, ruling PW-50).
//
// The host key is deliberately not pinned on any of them. The reset
// regenerates it (confirmed on all four bench applies), so there is nothing
// left to compare against; step 8 is where a fingerprint gets pinned, and a
// take-over that failed never reached it.
func recoveryLogins(hosts []string, creds store.TakeoverCreds) []routeros.SSHConfig {
	if creds.SSHPrivateKeyPEM == "" {
		return nil
	}
	out := make([]routeros.SSHConfig, 0, len(hosts))
	for _, host := range hosts {
		out = append(out, routeros.SSHConfig{Host: host, User: serviceUser,
			PrivateKey: []byte(creds.SSHPrivateKeyPEM)})
	}
	return out
}

// authRefused reports whether a dial got as far as being told no.
//
// It reads the message because that is the only handle golang.org/x/crypto/ssh
// offers: its authentication failures are plain fmt.Errorf values with no type
// or sentinel to match on. Being wrong either way costs a classification row,
// never a router: this decides which of two failure screens the wizard shows,
// and both of them offer "Check again".
func authRefused(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "unable to authenticate") ||
		strings.Contains(msg, "no supported methods remain")
}
