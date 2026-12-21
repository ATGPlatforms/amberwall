package takeover

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"

	xssh "golang.org/x/crypto/ssh"

	"github.com/ATGPlatforms/amberwall/internal/hardware"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/render/cacerts"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// generateCreds makes the two passwords and the one key pair a take-over
// needs, every time Review runs. Nothing is reused between attempts: the
// previous script is still sitting in the router's file store with the
// previous values in it, so a retry that reused them would be handing the same
// secrets to a device that has already leaked them once.
//
// The key pair is generated exactly the way cmd/amberwalld's
// defaultBootstrapRouter generates its own — ed25519, MarshalPrivateKey for
// the PEM the safe-mode guard later dials with, MarshalAuthorizedKey for the
// public half the rendered script imports — and its comment is normalised to
// routeros.SSHKeyComment so a later bootstrap replaces this key rather than
// adding another beside it (plan decision P11).
func generateCreds() (renderedCreds, error) {
	service, err := routeros.GeneratePassword()
	if err != nil {
		return renderedCreds{}, err
	}
	admin, err := routeros.GeneratePassword()
	if err != nil {
		return renderedCreds{}, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return renderedCreds{}, err
	}
	block, err := xssh.MarshalPrivateKey(priv, "amberwall")
	if err != nil {
		return renderedCreds{}, err
	}
	sshPub, err := xssh.NewPublicKey(pub)
	if err != nil {
		return renderedCreds{}, err
	}
	return renderedCreds{
		ServicePassword:  service,
		AdminPassword:    admin,
		SSHPrivateKeyPEM: string(pem.EncodeToMemory(block)),
		SSHPublicKey:     routeros.NormalizeKeyComment(string(xssh.MarshalAuthorizedKey(sshPub))),
	}, nil
}

// renderFor renders the job's intent with the freshly generated credentials.
// The service password becomes the amberwall user's. The admin password is
// set on admin straight after the service user's key (render's
// adminPassword), so admin is without a password only while the script
// adds the service user and its key, and the line that ends every render
// switches admin off (render's adminDisable). After that the password
// matters only if someone switches admin back on, and then the account's
// password is one Amberwall generated and keeps (M2b design decision D6)
// rather than the one printed on the label, which anyone with physical
// access already has.
func (j *Job) renderFor(job *store.TakeoverJob, creds renderedCreds) (*intent.Document, *render.ResourceSet, string, error) {
	doc, err := intent.Load(job.Intent)
	if err != nil {
		return nil, nil, "", err
	}
	set, err := render.Render(doc, j.inputsFor(job).Params(creds.ServicePassword, creds.AdminPassword))
	if err != nil {
		return nil, nil, "", err
	}
	return doc, set, set.Script(render.Header(doc)), nil
}

// inputsFor is everything a take-over renders with except the two passwords.
// renderFor renders with it and record stores it on version 1 (M5b spec
// §6.1), so the version's inputs are the ones its set was rendered with.
func (j *Job) inputsFor(job *store.TakeoverJob) render.Inputs {
	return render.Inputs{HostIP: job.HostIP, SyslogTarget: j.cfg.SyslogTarget, SyslogPort: j.cfg.SyslogPort,
		SSHPublicKeyFile: SSHPublicKeyName, CertName: CertName}
}

// Review runs steps 2 and 3: the "before Amberwall" copy, then render, upload
// and dry-run. Nothing here changes the router's configuration, and nothing
// reaches the router at all until the settings pass checkAgainstRouter.
//
// It does leave files, though, and what a user who stops at the review screen
// leaves is worth naming exactly. The backup stays, deliberately: it is what
// "Put back what you had" loads. Four files are written in all — the backup,
// the clear-text export the snapshot takes and removes again at step 2,
// amberwall.pub (consumed by the /user/ssh-keys import the script runs), and
// aw-cacerts.pem (read by /certificate import, which removes it from flash —
// measured on RouterOS 7.24.1, bench 2026-09-18; not a secret). The take-over
// script is the fifth and the only one that matters: it carries the generated
// passwords, every Wi-Fi passphrase and the WireGuard private key in clear
// text, so every path that ends a set-up takes it off: step 7 when the
// take-over worked; removeScript on a confirmed restore, on Abandon, on a
// review that failed from its upload on, on a review nobody confirmed in
// ReviewExpiry (expireReview), and on a take-over whose reset never went out;
// and classify, once it has signed in to a router a failed take-over left
// behind (launch-safety spec T3).
//
// It is re-runnable: the wizard lets a user go back from the review screen and
// change something, and running it again renders the edit, uploads it and
// dry-runs it afresh. The one thing it never does twice is the snapshot.
//
// Two of them may not run at once, though, and opMu is what stops that: both
// would upload a script and both would seal a set of credentials, and the last
// row written need not describe the script the router was left holding. An
// overlapping call waits its turn and then runs an ordinary review from
// whatever state it finds — which is exactly what a user pressing the button
// twice means by it.
//
// password is the router's admin password, typed again, and is optional: it is
// there for a job that outlived the process that started it, because every
// step this runs signs in as admin and that password was never written down
// (spec §4, Persistence). It is armed for this call and the rest of the job's
// life, exactly as Start armed the first one — never stored, never audited,
// never in a Status. An empty one leaves whatever the job already holds, which
// is the ordinary case and also what a retry's own service key needs.
func (j *Job) Review(ctx context.Context, user, password string) (ReviewResult, error) {
	j.opMu.Lock()
	defer j.opMu.Unlock()
	job, ok, err := j.cfg.Store.Takeover.Active(ctx)
	if err != nil {
		return ReviewResult{}, err
	}
	if !ok || len(job.Intent) == 0 {
		return ReviewResult{}, ErrNoJob
	}
	// Only up to the point the reset goes out. Past it the sealed credentials
	// are the ones the running job signs in with, and regenerating them here
	// would lock it out of the router it is halfway through configuring.
	switch State(job.State) {
	case StatePreflight, StateConfigured, StateReviewed:
	default:
		return ReviewResult{}, ErrWrongState
	}
	if staleFacts(job) {
		return ReviewResult{}, ErrFactsOutOfDate
	}
	// The same door (review R7): a look that ended on a blocker is not one
	// to review, whatever row a job carried it to.
	if pf, _ := preflightOf(&job); pf.Blocker != "" {
		return ReviewResult{}, ErrWrongState
	}
	// The tick (Any MikroTik spec D3): an untested board's job reaches
	// nothing until the first screen's box is ticked — server-enforced, so
	// another tab or an API client cannot skip it either.
	if pf, ok := preflightOf(&job); ok && pf.Board != "" && !hardware.Tested(pf.Board) && !pf.UntestedAccepted {
		return ReviewResult{}, ErrUntestedNotAccepted
	}
	if password != "" {
		// The same two columns the recover route's password is aimed at: the
		// address the wizard signed in to and the login name it used, both
		// kept precisely so this works in a process that never ran the wizard.
		j.rearm(&job, password)
	}
	// The settings are checked again, before anything reaches the router
	// (spec §2.6): the ones Start offered have never been checked at all, and
	// a job saved before this version checked them has never met the strict
	// tier or this router's own ports. A refusal is a failed review like any
	// other, so a reviewed job stands back down and cannot be confirmed.
	doc, err := intent.Load(job.Intent)
	if err != nil {
		return ReviewResult{}, j.reviewFailed(ctx, &job, StepRender, err)
	}
	if err := checkAgainstRouter(doc, &job); err != nil {
		return ReviewResult{}, j.reviewFailed(ctx, &job, StepRender, err)
	}
	s, err := j.dialAdmin(ctx, &job)
	if err != nil {
		return ReviewResult{}, err
	}
	defer func() { _ = s.Close() }()
	// Where Amberwall's computer is now, on this session (launch-safety spec
	// T7). The step below writes the row, the facts with it. Review carries
	// on with what the preflight read when a read fails, or with what this
	// look read, less the port, when only the port read fails (B2). Either
	// way the failure is logged (C7), and the facts say the look failed, so
	// Confirm looks again (G1).
	_ = rereadHost(ctx, s, &job)
	// The second look can find what sign-in could not, such as a lease that
	// arrived since in a range the networks use (P7, bench 2). It is checked
	// before anything reaches the router, and the refreshed facts are written
	// with the failure.
	if err := checkAgainstRouter(doc, &job); err != nil {
		return ReviewResult{}, j.reviewFailed(ctx, &job, StepRender, err)
	}
	job.User = user

	if err := j.step(ctx, &job, StepSnapshot, "running", ""); err != nil {
		return ReviewResult{}, err
	}
	if err := j.snapshot(ctx, s, &job); err != nil {
		return ReviewResult{}, j.reviewFailed(ctx, &job, StepSnapshot, err)
	}
	if err := j.step(ctx, &job, StepSnapshot, "ok", "kept a copy as "+job.RouterBackup); err != nil {
		return ReviewResult{}, err
	}

	if err := j.step(ctx, &job, StepRender, "running", ""); err != nil {
		return ReviewResult{}, err
	}
	creds, err := generateCreds()
	if err != nil {
		return ReviewResult{}, j.reviewFailed(ctx, &job, StepRender, err)
	}
	doc, set, script, err := j.renderFor(&job, creds)
	if err != nil {
		return ReviewResult{}, j.reviewFailed(ctx, &job, StepRender, err)
	}
	// The public key goes up now, with the CA bundle and the script, because
	// the script imports it after the reset and files survive the reset. The
	// dry-run below does not need it: a dry-run checks that the router can
	// read the script and runs none of it (Spike 4, RouterOS 7.24.1), so a
	// value the router refuses shows only once the script runs for real.
	if err := s.Upload(ctx, SSHPublicKeyName, []byte(creds.SSHPublicKey+"\n")); err != nil {
		return ReviewResult{}, j.reviewFailed(ctx, &job, StepRender,
			fmt.Errorf("takeover: uploading Amberwall's own key failed: %w", err))
	}
	// The CA bundle goes up before the reset because files survive it, and the
	// rendered script's certificate section imports this exact name (P3).
	if err := s.Upload(ctx, cacerts.FileName, cacerts.Bundle()); err != nil {
		return ReviewResult{}, j.reviewFailed(ctx, &job, StepRender,
			fmt.Errorf("takeover: uploading the certificate bundle failed: %w", err))
	}
	if err := s.Upload(ctx, ScriptName, []byte(script)); err != nil {
		return ReviewResult{}, j.reviewFailedAfterUpload(ctx, &job, s,
			fmt.Errorf("takeover: uploading the new configuration failed: %w", err))
	}
	// ExecRaw, not Exec: this output legitimately contains the very words the
	// script-error marker scan looks for, and the success-text check below is
	// what decides (Phase 0's spike made the same call).
	raw, err := s.ExecRaw(ctx, "/import file-name="+ScriptName+" verbose=yes dry-run")
	// verbose=yes is what echoes back every line the import read, which is
	// the whole point of showing this output — and means it carries the
	// rendered script's own passwords with it. Masked here, so the copy the
	// wizard reads gets the same treatment as the script itself below;
	// reviewFailed masks the failure arms, which quote the same text.
	out := reconcile.MaskSecrets(raw)
	if err != nil {
		return ReviewResult{}, j.reviewFailedAfterUpload(ctx, &job, s, err)
	}
	if !strings.Contains(out, DryRunSuccessText) {
		// The router's own words, not the exit status: this menu prints its
		// refusals with a zero status (spike S3).
		return ReviewResult{}, j.reviewFailedAfterUpload(ctx, &job, s, fmt.Errorf(
			"takeover: the router did not accept the new configuration: %s", strings.TrimSpace(out)))
	}
	if job.Rendered, err = json.Marshal(set); err != nil {
		return ReviewResult{}, j.reviewFailedAfterUpload(ctx, &job, s, err)
	}
	job.Gateway = mainGateway(doc)
	job.State = string(StateReviewed)
	// A review that succeeded is the answer to whatever the last one said went
	// wrong. Leaving the message and its classification behind would put a
	// failure banner on a review screen that just passed, and offer "Try
	// again" for something that already worked.
	job.Error, job.Classification = "", ""
	// The credentials go into the job row, sealed, before Review returns. They
	// are Amberwall's own secrets and are treated exactly like router.password
	// (spec §4, Persistence): a server restarted between the reset and step 8
	// must still be able to sign in as the service user and finish, rather
	// than declare a healthy router "partial" because its own generated
	// secrets only ever lived in one process's memory.
	//
	// A second Review after an edit overwrites this set rather than adding to
	// it: the credentials that matter are the ones in the script now on the
	// router, and the previous ones are already burnt.
	//
	// All but the backup's password (launch-safety spec T12). That one is the
	// snapshot's, from step 2 of this Review or of the first: a second Review
	// keeps the copy the first one saved, and the copy is locked with it.
	creds.BackupPassword = job.Creds.BackupPassword
	job.Creds = creds
	// What the dry-run showed, and no more: the router can read the script,
	// which is not the same as accepting every line of it (Spike 4).
	if err := j.step(ctx, &job, StepRender, "ok", "the router can read the new configuration"); err != nil {
		return ReviewResult{}, err
	}
	// The review expires ReviewExpiry from the moment the row said reviewed,
	// and this timer replaces an earlier review's (launch-safety spec T3).
	j.armExpiry(job)
	// The renumber warning, in the words statusOf places beside the subnet
	// (launch-safety spec T1), and the port-move warning beside it, in the
	// words statusOf places beside the internet port (Any MikroTik spec D2).
	// Neither refuses anything.
	var warnings []string
	for _, w := range renumberWarnings(doc, &job) {
		warnings = append(warnings, w.Message)
	}
	for _, w := range portMoveWarnings(doc, &job) {
		warnings = append(warnings, w.Message)
	}
	// No has-not-been-tested line here: the review step shows the found
	// card's warnings again, that one among them (statusOf), so Review adds
	// none of its own.
	return ReviewResult{
		DryRun: out, Script: reconcile.MaskSecrets(script),
		Backup: job.RouterBackup, Phrase: ConfirmPhrase, Warnings: warnings,
	}, nil
}

// reviewFailed records a step 2 or 3 failure and hands it back to its caller,
// so every failure arm of Review is one line.
//
// The classification is always nothing-changed: the reset has not been issued,
// so whatever went wrong, the router is exactly as the user left it and "Try
// again" is the whole recovery. The job stays active and in the state it was
// in — the wizard can edit and review again — and the message is the router's
// own, which is what the user needs to read.
//
// Masked, though, and in one place rather than at each arm: the messages that
// reach here quote the router's own output back (routeros.SSH.ExecRaw puts it
// in its error), and at this step that output is the rendered script echoed by
// the verbose dry-run. It is persisted in takeover_jobs.error, which is a
// plain column, and handed to the browser by the API — so a secret in it would
// be a secret in two places at once.
//
// A job that was already reviewed is stood back down to configured. The second
// review may have got far enough to replace the first one's script in the
// router's file store before it failed, or to take it off again
// (reviewFailedAfterUpload), and the credentials sealed in the row are the
// *previous* one's — so a Confirm from here would reset the router into a
// script whose service password, whose key and whose admin password Amberwall
// does not have, or into no script at all. Going back to configured is what
// makes Confirm refuse until a review has passed cleanly and the two agree
// again.
func (j *Job) reviewFailed(ctx context.Context, job *store.TakeoverJob, s Step, cause error) error {
	err := &maskedError{msg: reconcile.MaskSecrets(cause.Error()), cause: cause}
	job.Classification = string(ClassNothingChanged)
	if State(job.State) == StateReviewed {
		job.State = string(StateConfigured)
		// The first review's timer goes with it: there is no review left
		// to expire (launch-safety spec T3).
		j.stopExpiry()
	}
	_ = j.step(ctx, job, s, "failed", err.Error())
	return err
}

// reviewFailedAfterUpload is reviewFailed for a failure from the script's
// upload on: the upload's own, the dry-run's, and the one that records what
// was rendered. By then the router may hold the new script, or the part of it
// a transfer that broke off left behind, with the passwords it sets, so the
// file comes off first, over the review's own session (launch-safety spec
// T3). Before the upload there is no file of this review's to take off.
func (j *Job) reviewFailedAfterUpload(ctx context.Context, job *store.TakeoverJob, s *routeros.SSH, cause error) error {
	j.removeScript(ctx, s)
	return j.reviewFailed(ctx, job, StepRender, cause)
}

// maskedError reads as its masked message and still unwraps to what caused it,
// so masking costs nothing at an errors.Is or errors.As.
type maskedError struct {
	msg   string
	cause error
}

func (e *maskedError) Error() string { return e.msg }
func (e *maskedError) Unwrap() error { return e.cause }
