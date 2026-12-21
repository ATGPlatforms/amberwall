package takeover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render/cacerts"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func TestReviewSavesTheBeforeCopyAndDryRunsClean(t *testing.T) {
	ctx := context.Background()
	j, srv, ran, res := reviewedJobParts(t, nil)
	if !strings.Contains(res.DryRun, DryRunSuccessText) {
		t.Fatalf("dry run = %q", res.DryRun)
	}
	if res.Phrase != ConfirmPhrase {
		t.Errorf("phrase = %q, want %q", res.Phrase, ConfirmPhrase)
	}
	if !strings.HasPrefix(res.Backup, "aw-before-") {
		t.Errorf("router backup name = %q", res.Backup)
	}
	// Both snapshot halves come back to the host and are stored encrypted.
	snap, ok, err := j.cfg.Store.Takeover.Snapshot(ctx, mustActive(t, j).ID)
	if err != nil || !ok {
		t.Fatalf("snapshot = %v %v", ok, err)
	}
	if !strings.Contains(snap.Export, "old-secret") {
		t.Errorf("export = %q, want the router's own show-sensitive export", snap.Export)
	}
	if len(snap.Backup) == 0 {
		t.Error("the binary backup must be downloaded too")
	}
	if snap.RouterBackup != res.Backup {
		t.Errorf("router backup name = %q vs %q", snap.RouterBackup, res.Backup)
	}
	// The backup stays on the router — it is what "Put back what you had"
	// loads, and it has to survive the reset.
	if _, ok := srv.File(res.Backup + ".backup"); !ok {
		t.Error("the backup must be left on the router by name")
	}
	// The export does not: it is clear text with every secret in it.
	if _, ok := srv.File(res.Backup + ".rsc"); ok {
		t.Error("the clear-text export must be removed from the router")
	}
	if !slices.Contains(ran(), `/file remove [find name="`+res.Backup+`.rsc"]`) {
		t.Errorf("the export must go by an explicit /file remove: %v", ran())
	}
	// The script is uploaded, and the script's secrets are masked in what the
	// wizard is shown.
	if _, ok := srv.File(ScriptName); !ok {
		t.Errorf("%s was not uploaded", ScriptName)
	}
	// The service user's public key goes up too. /user/ssh-keys import
	// consumes its source file, so the reset wipes it and the rendered import
	// line would abort the script without this (spike S2/S3).
	pub, ok := srv.File(SSHPublicKeyName)
	if !ok {
		t.Fatalf("%s was not uploaded — the rendered import line would abort the take-over script", SSHPublicKeyName)
	}
	if !strings.HasPrefix(string(pub), "ssh-ed25519 ") {
		t.Errorf("public key = %q, want an ed25519 authorized-keys line", pub)
	}
	if !strings.HasSuffix(strings.TrimSpace(string(pub)), " "+routeros.SSHKeyComment) {
		t.Errorf("public key = %q, want it to carry the fixed %q comment so the next bootstrap replaces it (P11)",
			pub, routeros.SSHKeyComment)
	}
	if _, ok := srv.File(cacerts.FileName); !ok {
		t.Error("the CA bundle must be uploaded before the reset — files survive it, and the script imports it")
	}
	// The credentials Review generated are sealed into the job row, not held
	// in memory: a server restarted between the reset and step 8 has to be
	// able to sign in as the service user and finish (spec §4, Persistence).
	job := mustActive(t, j)
	if job.Creds.SSHPrivateKeyPEM == "" || job.Creds.ServicePassword == "" || job.Creds.AdminPassword == "" {
		// Never %+v here: that prints all three.
		t.Fatal("all three generated credentials must be sealed into the job row")
	}
	if !strings.HasSuffix(strings.TrimSpace(job.Creds.SSHPublicKey), " "+routeros.SSHKeyComment) {
		t.Errorf("the sealed public key must be the one uploaded: %q", job.Creds.SSHPublicKey)
	}
	if strings.TrimSpace(string(pub)) != strings.TrimSpace(job.Creds.SSHPublicKey) {
		t.Errorf("the uploaded key %q is not the sealed one %q", pub, job.Creds.SSHPublicKey)
	}
	// Sealed, though: nothing readable in the database.
	dump, err := j.cfg.Store.RawDumpForTest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dump, job.Creds.ServicePassword) || strings.Contains(dump, "PRIVATE KEY") {
		t.Fatal("the generated credentials must be encrypted at rest, like router.password")
	}
	if strings.Contains(res.Script, `passphrase="`) || strings.Contains(res.Script, `password="`) {
		t.Error("the script shown to the wizard must be masked")
	}
	if strings.Contains(res.Script, job.Creds.ServicePassword) || strings.Contains(res.Script, job.Creds.AdminPassword) {
		t.Error("the script shown to the wizard still carries a generated password in clear")
	}
	// And so is the dry-run's own output: verbose=yes echoes every line it
	// ran, which is the script, which is where the passwords are.
	if strings.Contains(res.DryRun, job.Creds.ServicePassword) || strings.Contains(res.DryRun, job.Creds.AdminPassword) {
		t.Error("the dry-run output shown to the wizard still carries a generated password in clear")
	}
	if strings.Contains(res.DryRun, `password="`) {
		t.Error("the dry-run output shown to the wizard must be masked")
	}
	if st, _ := j.Status(ctx); st.State != StateReviewed {
		t.Errorf("state = %q, want reviewed", st.State)
	}
}

func TestReviewRefusesWhenTheDryRunDoesNotSaySoItself(t *testing.T) {
	ctx := context.Background()
	srv, _ := routerConsole(t)
	// RouterOS prints its refusal and still exits 0 (spike S3): exit status
	// alone reads as success, so the text is what decides. Everything else
	// answers normally, so the only thing that can stop this review is the
	// dry-run's own words.
	inner := srv.Exec
	var refuse atomic.Bool
	refuse.Store(true)
	srv.Exec = func(cmd string) (string, int) {
		if refuse.Load() && strings.HasPrefix(cmd, "/import ") {
			// It echoes the script it read before refusing, so the refusal
			// carries the rendered passwords with it.
			script, _ := srv.File(ScriptName)
			return string(script) + "dry-run parameter cannot be used in non-verbose mode\n", 0
		}
		return inner(cmd)
	}
	j, st := testJob(t, ax3Fake(), srv)
	startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if _, err := j.Review(ctx, "ajay", ""); err == nil {
		t.Fatal("a dry-run that did not confirm success must stop the wizard")
	}
	status, _ := j.Status(ctx)
	if status.State == StateReviewed {
		t.Error("a failed dry-run must not leave the job ready to confirm")
	}
	if status.Classification != ClassNothingChanged {
		t.Errorf("classification = %q, want nothing-changed: the reset was never issued", status.Classification)
	}
	if mustActive(t, j).Creds.ServicePassword != "" {
		t.Error("a review the router refused must not seal credentials nothing will ever use")
	}
	// The refusal is shown and written down, so it has to be masked: the job
	// row's error column is not sealed, and the API hands the same text on.
	if strings.Contains(status.Error, `password="`) {
		t.Error("the refusal shown to the wizard must be masked")
	}
	dump, err := st.RawDumpForTest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dump, `password="`) {
		t.Error("a refused dry-run wrote the rendered script's passwords into a plain column")
	}
	// Fixing whatever the router objected to and reviewing again clears it:
	// a screen that just passed must not still be showing the last failure.
	refuse.Store(false)
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatal(err)
	}
	status, _ = j.Status(ctx)
	if status.State != StateReviewed || status.Error != "" || status.Classification != "" {
		t.Errorf("after a second, clean review: state %q, error %q, classification %q",
			status.State, status.Error, status.Classification)
	}
}

func TestADryRunThatFailsOutrightNeverQuotesASecret(t *testing.T) {
	// A dry-run that fails at the transport, rather than being refused, comes
	// back as RouterOS's own error — and that error carries the output with
	// it, which at this step is the script being echoed line by line. The
	// message is persisted in takeover_jobs.error, a plain column, and handed
	// straight to the browser.
	ctx := context.Background()
	srv, _ := routerConsole(t)
	inner := srv.Exec
	srv.Exec = func(cmd string) (string, int) {
		if strings.HasPrefix(cmd, "/import ") {
			script, _ := srv.File(ScriptName)
			return string(script) + "failure: cannot read the file\n", 1
		}
		return inner(cmd)
	}
	j, st := testJob(t, ax3Fake(), srv)
	startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	_, err := j.Review(ctx, "ajay", "")
	if err == nil {
		t.Fatal("a dry-run the router could not run must stop the wizard")
	}
	if strings.Contains(err.Error(), `password="`) {
		t.Error("the error handed back to the API still quotes the rendered script's passwords")
	}
	status, _ := j.Status(ctx)
	if strings.Contains(status.Error, `password="`) {
		t.Error("the error shown to the wizard still quotes the rendered script's passwords")
	}
	dump, dumpErr := st.RawDumpForTest(ctx)
	if dumpErr != nil {
		t.Fatal(dumpErr)
	}
	if strings.Contains(dump, `password="`) {
		t.Error("a failed dry-run wrote the rendered script's passwords into a plain column")
	}
}

func TestReviewUsesTheExactImportCommand(t *testing.T) {
	// The argument order is load-bearing and was found the hard way on the
	// bench: file-name= first, then verbose=yes, then the bare dry-run word
	// (spike S3).
	_, _, ran, _ := reviewedJobParts(t, nil)
	want := "/import file-name=aw-takeover.rsc verbose=yes dry-run"
	if !slices.Contains(ran(), want) {
		t.Fatalf("commands = %v, want exactly %q", ran(), want)
	}
}

func TestReviewNeedsAnIntentAndAPreflight(t *testing.T) {
	ctx := context.Background()
	srv, _ := routerConsole(t)
	j, _ := testJob(t, ax3Fake(), srv)
	if _, err := j.Review(ctx, "ajay", ""); !errors.Is(err, ErrNoJob) {
		t.Fatalf("review with no job = %v", err)
	}
}

func TestReviewRefusesOnceTheResetHasGoneOut(t *testing.T) {
	// A second review of a job past the reset would regenerate the very
	// credentials the running job signs in with, and hand the router a script
	// it will never import.
	ctx := context.Background()
	j, _, _ := reviewedJob(t)
	job := mustActive(t, j)
	job.State = string(StateRunning)
	if _, err := j.cfg.Store.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Review(ctx, "ajay", ""); !errors.Is(err, ErrWrongState) {
		t.Fatalf("review after the reset = %v, want ErrWrongState", err)
	}
	if mustActive(t, j).Creds != job.Creds {
		t.Error("a refused review must leave the sealed credentials alone")
	}
}

func TestReviewThatFailsTheSecondTimeStandsTheJobBackDown(t *testing.T) {
	// The first review left script A on the router with credentials A sealed
	// beside it. A second review uploads script B and then fails: the router
	// is now holding a script this job has no credentials for, so it must not
	// stay one typed phrase away from a reset. It goes back to configured,
	// which is the state Confirm refuses.
	ctx := context.Background()
	j, srv, _, _ := reviewedJobParts(t, nil)
	first := mustActive(t, j)
	if State(first.State) != StateReviewed {
		t.Fatalf("state after a clean review = %q", first.State)
	}
	inner := srv.Exec
	srv.Exec = func(cmd string) (string, int) {
		if strings.HasPrefix(cmd, "/import ") {
			return "dry-run parameter cannot be used in non-verbose mode\n", 0
		}
		return inner(cmd)
	}
	if _, err := j.Review(ctx, "ajay", ""); err == nil {
		t.Fatal("the second dry-run must stop the wizard")
	}
	job := mustActive(t, j)
	if State(job.State) != StateConfigured {
		t.Errorf("state = %q, want configured: the router holds a script this job has no credentials for", job.State)
	}
	if job.Creds != first.Creds {
		t.Error("a failed review must leave the sealed credentials it could not replace")
	}
	if Classification(job.Classification) != ClassNothingChanged {
		t.Errorf("classification = %q, want nothing-changed: the reset was never issued", job.Classification)
	}
}

// TestReviewThatFailsUploadingTheCertificateBundleStandsTheJobBackDown is
// review-round-1's Important finding, made concrete: the CA-bundle upload
// sits between the SSH-key upload and the script upload, and a second review
// (edit, then review again) has already let the key upload succeed —
// overwriting the router's amberwall.pub with a fresh, unsealed key pair —
// before the bundle upload fails. That must be demoted to configured exactly
// like a failure at either neighbour, or a later Confirm would reset the
// router into the *previous* review's still-resident script, whose
// /user/ssh-keys import picks up the new unsealed key while job.Creds still
// holds the old, sealed one: Amberwall would lose SSH to the router it just
// took over (ruling R13's demotion exists for exactly this).
func TestReviewThatFailsUploadingTheCertificateBundleStandsTheJobBackDown(t *testing.T) {
	ctx := context.Background()
	j, srv, _, _ := reviewedJobParts(t, nil)
	first := mustActive(t, j)
	if State(first.State) != StateReviewed {
		t.Fatalf("state after a clean review = %q", first.State)
	}
	// Shaped like the router's own refusal text, so the assertions below
	// prove the masking pipeline actually ran rather than merely finding
	// nothing in an ordinary I/O error worth masking.
	const secretShaped = `password="if-you-can-read-this-masking-broke"`
	srv.SCPError = "refused: " + secretShaped
	srv.SCPRefuseFile = cacerts.FileName
	_, err := j.Review(ctx, "ajay", "")
	if err == nil {
		t.Fatal("a refused certificate-bundle upload must stop the wizard")
	}
	if strings.Contains(err.Error(), secretShaped) {
		t.Errorf("the error handed back to the API must be masked: %q", err.Error())
	}
	job := mustActive(t, j)
	if State(job.State) != StateConfigured {
		t.Errorf("state = %q, want configured: the router holds a key this job's sealed credentials no longer describe", job.State)
	}
	if job.Creds != first.Creds {
		t.Error("a failed review must leave the sealed credentials it could not replace")
	}
	if Classification(job.Classification) != ClassNothingChanged {
		t.Errorf("classification = %q, want nothing-changed: the reset was never issued", job.Classification)
	}
	status, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(status.Error, secretShaped) {
		t.Errorf("the error shown to the wizard must be masked: %q", status.Error)
	}
	if last := status.Messages[len(status.Messages)-1]; last.Step != StepRender || last.Status != "failed" {
		t.Errorf("last step = %+v, want render failed", last)
	}
	// The key upload immediately before this one really did succeed and
	// really did overwrite the router's file with a new, unsealed key — that
	// mismatch against the still-sealed job.Creds is the whole hazard.
	pub, ok := srv.File(SSHPublicKeyName)
	if !ok {
		t.Fatal("the key upload must have run and left a file behind")
	}
	if strings.TrimSpace(string(pub)) == strings.TrimSpace(job.Creds.SSHPublicKey) {
		t.Error("the uploaded key must be the new, unsealed one, not the sealed credentials' own")
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); !errors.Is(err, ErrWrongState) {
		t.Fatalf("confirm after a review left standing down = %v, want ErrWrongState", err)
	}
}

func TestReviewsThatOverlapLeaveTheRouterAndTheJobAgreeing(t *testing.T) {
	// Two clicks on Review, or a retry beside a first attempt still running.
	// Both upload a script and both seal a set of credentials, so without the
	// job's own lock the row can end up describing one script while the router
	// holds the other — and after the reset nothing could sign in.
	ctx := context.Background()
	j, srv, ran, _ := reviewedJobParts(t, nil)
	// Hold the first of the two dry-runs open across the window the guard
	// exists for: the gap between one review uploading its key and sealing the
	// credentials that go with it. It ends as soon as something overwrites the
	// key — which is the overtaking this test is about — and otherwise at the
	// deadline, which is what happens when the reviews are properly serialised
	// and there is nothing to wait for.
	inner := srv.Exec
	var stalled atomic.Bool
	srv.Exec = func(cmd string) (string, int) {
		if strings.HasPrefix(cmd, "/import ") && !stalled.Swap(true) {
			mine, _ := srv.File(SSHPublicKeyName)
			for deadline := time.Now().Add(500 * time.Millisecond); time.Now().Before(deadline); {
				if now, _ := srv.File(SSHPublicKeyName); !bytes.Equal(now, mine) {
					break
				}
				time.Sleep(2 * time.Millisecond)
			}
		}
		return inner(cmd)
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := j.Review(ctx, "ajay", ""); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	creds := mustActive(t, j).Creds
	pub, ok := srv.File(SSHPublicKeyName)
	if !ok {
		t.Fatalf("%s is not on the router at all", SSHPublicKeyName)
	}
	if strings.TrimSpace(string(pub)) != strings.TrimSpace(creds.SSHPublicKey) {
		t.Errorf("the key on the router is %q, but the job row is holding %q — after the reset neither would open the door",
			pub, creds.SSHPublicKey)
	}
	script, ok := srv.File(ScriptName)
	if !ok {
		t.Fatalf("%s is not on the router at all", ScriptName)
	}
	if !strings.Contains(string(script), creds.SSHPublicKey) &&
		!strings.Contains(string(script), SSHPublicKeyName) {
		t.Error("the script on the router does not name the key file it imports")
	}
	// And still exactly one "before Amberwall" copy: the router is no longer
	// in the state the first one describes.
	var saves int
	for _, cmd := range ran() {
		if strings.HasPrefix(cmd, "/system backup save") {
			saves++
		}
	}
	if saves != 1 {
		t.Errorf("%d backups saved on the router, want the one taken before Amberwall touched it", saves)
	}
	snap, ok, err := j.cfg.Store.Takeover.Snapshot(ctx, mustActive(t, j).ID)
	if err != nil || !ok {
		t.Fatalf("snapshot = %v %v", ok, err)
	}
	if snap.RouterBackup != mustActive(t, j).RouterBackup {
		t.Errorf("the stored snapshot names %q, the job names %q", snap.RouterBackup, mustActive(t, j).RouterBackup)
	}
}

func TestReviewCanBeRunAgainAfterAnEdit(t *testing.T) {
	// The wizard lets a user go back from Review to change something. A second
	// review must not take a second "before" copy: the router is no longer in
	// the state the first one describes, and overwriting it would destroy the
	// only way back.
	ctx := context.Background()
	j, _, first := reviewedJob(t)
	firstCreds := mustActive(t, j).Creds
	// Status masks passphrases, so the edit goes through the *stored* intent —
	// which is what the wizard re-sends from its own unmasked copy.
	doc, err := intent.Load(mustActive(t, j).Intent)
	if err != nil {
		t.Fatal(err)
	}
	doc.Wifi.SSIDs[0].Name = "The Smiths"
	y, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.PutIntent(ctx, "ajay", string(y)); err != nil {
		t.Fatal(err)
	}
	second, err := j.Review(ctx, "ajay", "")
	if err != nil {
		t.Fatal(err)
	}
	if second.Backup != first.Backup {
		t.Errorf("a second review took a second before-copy: %q then %q", first.Backup, second.Backup)
	}
	if !strings.Contains(second.Script, "The Smiths") {
		t.Error("the second review must render the edited intent")
	}
	// A fresh key pair and fresh passwords every time: the previous script is
	// still on the router with the previous ones in it. The sealed set is
	// overwritten, never appended to.
	if _, ok := mustSSHTest(t, j).File(SSHPublicKeyName); !ok {
		t.Error("the public key must be re-uploaded on every review")
	}
	if again := mustActive(t, j).Creds; again == firstCreds {
		t.Error("a second review must seal a fresh set, not the one the first review already wrote")
	}
	// All but the backup's password (launch-safety spec T12): the copy is the
	// one the first review saved, and it is locked with that one.
	if _, saved := savedBackup(t, mustSSHTest(t, j)); mustActive(t, j).Creds.BackupPassword != saved {
		t.Error("a second review must keep the password the copy it keeps was saved with")
	}
}

func TestTheSealedKeyPairSignsInAsTheServiceUser(t *testing.T) {
	// The private half is only worth sealing if it opens the door: after the
	// reset every later step signs in as the service user with this key, and
	// cmd/amberwalld's dialSSH reads it straight out of settings.
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	creds := mustActive(t, j).Creds
	s, err := routeros.DialSSH(ctx, routeros.SSHConfig{
		Host: srv.Addr, User: "amberwall", PrivateKey: []byte(creds.SSHPrivateKeyPEM),
		HostKeyFingerprint: srv.HostKeyFingerprint})
	if err != nil {
		t.Fatalf("the sealed key could not sign in: %v", err)
	}
	defer func() { _ = s.Close() }()
	if _, err := s.Exec(ctx, "/system/identity/print"); err != nil {
		t.Fatal(err)
	}
	// The key offered is the public half that went up as amberwall.pub, minus
	// the comment the router keeps as the key's info=.
	offered := strings.Fields(srv.OfferedKey)
	sealed := strings.Fields(creds.SSHPublicKey)
	if len(offered) < 2 || len(sealed) < 2 || offered[0] != sealed[0] || offered[1] != sealed[1] {
		t.Errorf("offered key = %q, want the sealed %q", srv.OfferedKey, creds.SSHPublicKey)
	}
}

func TestReviewKeepsTheAdminPasswordTheResetStillNeeds(t *testing.T) {
	// Review is the last step before the reset, and the reset is issued as
	// admin: forgetting the password here would strand the wizard one click
	// from the end. Nothing below prints it.
	j, srv, _ := reviewedJob(t)
	if j.adminPasswordForTest() == "" {
		t.Error("the admin password must still be held after a review: Confirm's reset signs in with it")
	}
	if got := j.dialedHostsForTest(); !slices.Contains(got, srv.Addr) {
		t.Errorf("dialled %v, want the address the wizard signed in to", got)
	}
}

// withFactWarnings sets the found card's warnings in the latest job's
// preflight facts, and keeps every other fact.
func withFactWarnings(t *testing.T, st *store.Store, warnings ...string) {
	t.Helper()
	job := jobIn(t, st)
	pf, _ := preflightOf(&job)
	pf.Warnings = warnings
	facts, err := json.Marshal(pf)
	if err != nil {
		t.Fatal(err)
	}
	job.Facts = facts
	if _, err := st.Takeover.Put(context.Background(), job); err != nil {
		t.Fatal(err)
	}
}

// TestTheReReadAtReviewUpdatesTheHost is launch-safety spec T7's review row:
// Review reads Amberwall's computer again, on its own admin session, and
// Facts.Host follows what the router says now. The Wi-Fi line goes, comes at
// the end, or names the new network to match, and the line another check put
// in the list stays where it was. A read that fails keeps what the preflight
// read, and is logged. The computer's MAC address is locally administered, as
// a private Wi-Fi address is, so the Wi-Fi line is the one that says the
// set-up can't keep its address.
func TestTheReReadAtReviewUpdatesTheHost(t *testing.T) {
	lan := "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
		"1 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n"
	arp := "0 DC address=192.168.88.30 mac-address=AA:BB:CC:DD:EE:01 interface=bridge published=no status=reachable vrf=main\r\n\r\n"
	wired := hostReads{addresses: lan, arp: arp}
	onWifi := hostReads{addresses: lan, arp: arp,
		wifi: routerCapture(t, "synthetic/interface-wifi-registration-table-print-terse.txt")}
	onAttic := hostReads{addresses: lan, arp: arp,
		wifi: "0 interface=wifi1 ssid=Attic mac-address=AA:BB:CC:DD:EE:01 uptime=5m signal=-60\r\n\r\n"}
	wiredHost := hostSeen{Side: "lan", Subnet: "192.168.88.0/24", RouterAddress: "192.168.88.1",
		UpstreamSubnet: "198.51.100.0/24", MAC: "AA:BB:CC:DD:EE:01"}
	wifiHost := func(ssid string) hostSeen {
		h := wiredHost
		h.OnWifi, h.SSID = true, ssid
		return h
	}
	const other = "Another check's warning."
	for _, tc := range []struct {
		name          string
		before, after hostReads
		was, want     []string
		host          hostSeen
		warned        bool
	}{
		{
			name: "plugged in with a cable after the preflight", before: onWifi, after: wired,
			was: []string{other, privateWifiWarningOn("MyHome")}, want: []string{other},
			host: wiredHost,
		},
		{
			name: "moved onto the router's Wi-Fi after the preflight", before: wired, after: onWifi,
			was: []string{other}, want: []string{other, privateWifiWarningOn("MyHome")},
			host: wifiHost("MyHome"),
		},
		{
			name: "still on the router's Wi-Fi, on another of its networks", before: onWifi, after: onAttic,
			was: []string{other, privateWifiWarningOn("MyHome")}, want: []string{other, privateWifiWarningOn("Attic")},
			host: wifiHost("Attic"),
		},
		{
			name: "a re-read that fails", before: onWifi, after: hostReads{addresses: lan, failing: true},
			was: []string{other, privateWifiWarningOn("MyHome")}, want: []string{other, privateWifiWarningOn("MyHome")},
			host: wifiHost("MyHome"), warned: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv, facts, _ := hostSideConsole(t, tc.before)
			j, _ := testJobWith(t, takenOverFake(), srv, hostAt("192.168.88.30"))
			startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			withFactWarnings(t, j.cfg.Store, tc.was...)
			srv.Exec = withHostReads(routerConsoleExecAs(srv, facts), tc.after)
			logs := captureLog(t)
			if _, err := j.Review(ctx, "ajay", ""); err != nil {
				t.Fatal(err)
			}
			st, err := j.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if host := hostOf(t, st); host != tc.host {
				t.Errorf("host = %+v, want %+v", host, tc.host)
			}
			if warnings := factWarningsOf(t, st); !slices.Equal(warnings, tc.want) {
				t.Errorf("warnings =\n%q\nwant\n%q", warnings, tc.want)
			}
			warned := strings.Contains(logs.String(),
				`level=WARN msg="could not tell which side of the router Amberwall is on" err=`)
			if warned != tc.warned {
				t.Errorf("warned = %v, want %v; the log is %q", warned, tc.warned, logs.String())
			}
		})
	}
}

// TestReviewsSecondLookReadsTheLinksAgain: Review's second look reads each
// port's link again, from the interface list it reads anyway, so a cable
// moved since the preflight counts where it is now. A second look whose read
// fails keeps the links the preflight read, as it keeps the host.
func TestReviewsSecondLookReadsTheLinksAgain(t *testing.T) {
	lan := "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
		"1 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n"
	arp := "0 DC address=192.168.88.30 mac-address=AA:BB:CC:DD:EE:01 interface=bridge published=no status=reachable vrf=main\r\n\r\n"
	// After the preflight, the cable leaves ether1 for ether2.
	moved := strings.Replace(strings.Replace(ax3Interfaces, " 0 R  name=ether1 ", " 0    name=ether1 ", 1),
		" 1  S name=ether2 ", " 1 RS name=ether2 ", 1)
	preflight := map[string]bool{"ether1": true, "ether2": false, "ether3": false, "ether4": false, "ether5": false}
	for _, tc := range []struct {
		name  string
		after hostReads
		want  map[string]bool
	}{
		{"a cable moved since the preflight", hostReads{addresses: lan, arp: arp},
			map[string]bool{"ether1": false, "ether2": true, "ether3": false, "ether4": false, "ether5": false}},
		{"the same move, and a second look whose read fails", hostReads{addresses: lan, failing: true}, preflight},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv, facts, _ := hostSideConsole(t, hostReads{addresses: lan, arp: arp})
			j, _ := testJobWith(t, takenOverFake(), srv, hostAt("192.168.88.30"))
			st := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			if st.Facts == nil {
				t.Fatal("Start recorded no facts")
			}
			if !maps.Equal(st.Facts.Links, preflight) {
				t.Fatalf("the preflight's links = %v, want %v", st.Facts.Links, preflight)
			}
			facts.setInterfaces(moved)
			srv.Exec = withHostReads(routerConsoleExecAs(srv, facts), tc.after)
			if _, err := j.Review(ctx, "ajay", ""); err != nil {
				t.Fatal(err)
			}
			st, err := j.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if st.Facts == nil {
				t.Fatal("Review left no facts")
			}
			if !maps.Equal(st.Facts.Links, tc.want) {
				t.Errorf("links after Review = %v, want %v", st.Facts.Links, tc.want)
			}
		})
	}
}

// moveInternetTo is PutIntent with the internet port moved to port: it leaves
// the main network and the port the settings had goes in, unless the internet
// cable is in it, the way the web's port picker moves them.
func moveInternetTo(t *testing.T, j *Job, port string) error {
	t.Helper()
	job := mustActive(t, j)
	doc, err := intent.Load(job.Intent)
	if err != nil {
		t.Fatal(err)
	}
	pf, _ := preflightOf(&job)
	old := doc.WAN.Interface
	doc.WAN.Interface = port
	for i := range doc.Networks {
		ports := []string{}
		for _, q := range doc.Networks[i].Ports {
			if q != port {
				ports = append(ports, q)
			}
		}
		if doc.Networks[i].Kind == "main" && old != port && old != pf.Internet.Port {
			ports = append(ports, old)
		}
		doc.Networks[i].Ports = ports
	}
	y, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	_, err = j.PutIntent(context.Background(), "ajay", string(y))
	return err
}

// TestStartStoresThePathItReadTheSideAgainst is Any MikroTik spec D2: when
// the finder found no port, Internet.Path is the suggested port's current
// name — the path the side was read against — so that Review's re-read reads
// against what Start read against. The side, the upstream subnet and the
// internet-port-stays refusal all survive the review.
func TestStartStoresThePathItReadTheSideAgainst(t *testing.T) {
	// ether1 as the household renamed it: the ax3's interface list with
	// ether1 under the name it has now, its default name unchanged.
	renamed := strings.Replace(ax3Interfaces, "name=ether1 default-name=ether1", "name=wan default-name=ether1", 1)
	if renamed == ax3Interfaces {
		t.Fatal("the rename did not apply")
	}
	for _, tc := range []struct {
		name       string
		iface      string
		interfaces string
		sets       func(*consoleFacts)
	}{
		{
			name:       "the suggested port renamed",
			iface:      "wan",
			interfaces: renamed,
		},
		{
			name:       "the suggested port as it came",
			iface:      "ether1",
			interfaces: ax3Interfaces,
		},
		{
			name:       "a follow that stopped at a bridge",
			iface:      "ether1",
			interfaces: ax3Interfaces + " 7   name=bridge1 default-name= type=bridge\n",
			sets: func(facts *consoleFacts) {
				facts.setPrint(dhcpClientCmd, " 0   interface=bridge1 add-default-route=yes status=searching...\n")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv, facts, _ := hostSideConsole(t, hostReads{
				addresses: "0 D address=192.168.1.15/24 network=192.168.1.0 interface=" + tc.iface + " actual-interface=" + tc.iface + " vrf=main\r\n\r\n",
				arp:       "0 DC address=192.168.1.20 mac-address=AA:BB:CC:DD:EE:20 interface=" + tc.iface + " published=no status=reachable vrf=main\r\n\r\n",
			})
			facts.setInterfaces(tc.interfaces)
			if tc.sets != nil {
				tc.sets(facts)
			}
			j, _ := testJobWith(t, takenOverFake(), srv, hostAt("192.168.1.20"))
			st := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			// Nothing was found: the suggested port is the found one, and
			// the stored path is the name it answers to now.
			if in := st.Facts.Internet; in.Port != "ether1" || in.State != "unknown" || !slices.Equal(in.Path, []string{tc.iface}) {
				t.Fatalf("internet = %+v, want the suggested port ether1 as the found one, unknown, path [%s]", in, tc.iface)
			}
			if host := hostOf(t, st); host.Side != "wan" || host.UpstreamSubnet != "192.168.1.0/24" {
				t.Fatalf("host = %+v, want side wan on the suggested port's network, upstream 192.168.1.0/24", host)
			}
			if _, err := j.Review(ctx, "ajay", ""); err != nil {
				t.Fatal(err)
			}
			st2, err := j.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if host := hostOf(t, st2); host.Side != "wan" || host.UpstreamSubnet != "192.168.1.0/24" {
				t.Errorf("host after the review = %+v, want side wan and the upstream subnet as Start read them", host)
			}
			err = moveInternetTo(t, j, "ether2")
			refusedWith(t, "PutIntent(wan=ether2) after the review", err, intent.Problem{
				Path: "wan.interface", Rule: "internet-port-stays",
				Message: "The computer running Amberwall reaches this router through ether1, so that has to be the internet port."})
		})
	}
}

// rereadConsole is a router whose computer sits on bridge port ether3 of a
// bridge that also holds its own network, with the internet on ether1: the
// reads Review's re-read makes, answered as Start answered them.
func rereadConsole(t *testing.T) (*sshtest.Server, *consoleFacts) {
	t.Helper()
	srv, facts, _ := hostSideConsole(t, hostReads{
		addresses: "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge1 actual-interface=bridge1 vrf=main\r\n" +
			"1 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n",
		arp: "0 DC address=192.168.88.30 mac-address=AA:BB:CC:DD:EE:30 interface=bridge1 published=no status=reachable vrf=main\r\n\r\n",
	})
	facts.setInterfaces(ax3Interfaces + " 7   name=bridge1 default-name= type=bridge\n")
	facts.setPrint(routePrintCmd,
		" 0 A S dst-address=0.0.0.0/0 routing-table=main gateway=198.51.100.1 immediate-gw=198.51.100.1%ether1 distance=1 scope=30 target-scope=10 vrf-interface=ether1\n")
	facts.setPrint(`/interface/bridge/host print terse where mac-address="AA:BB:CC:DD:EE:30"`,
		" 0 D mac-address=AA:BB:CC:DD:EE:30 interface=bridge1 bridge=bridge1 on-interface=ether3\n")
	return srv, facts
}

// amberwallsPort is the one problem a pick of the computer's own port draws.
func amberwallsPort(port string) intent.Problem {
	return intent.Problem{Path: "wan.interface", Rule: "internet-port-is-amberwalls",
		Message: "The computer running Amberwall is plugged into " + port +
			", so that can't be the internet port. Choose another, or plug the computer into another port first."}
}

// TestReviewKeepsTheComputersPortAndItsRefusal is launch-safety spec T7 with
// Any MikroTik spec D2's port: the re-read reads the router's interface list
// on Review's own session, so the computer's port survives the review and a
// pick of it is still refused after the review as before it.
func TestReviewKeepsTheComputersPortAndItsRefusal(t *testing.T) {
	ctx := context.Background()
	srv, _ := rereadConsole(t)
	j, _ := testJobWith(t, takenOverFake(), srv, hostAt("192.168.88.30"))
	startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	refusedWith(t, "PutIntent(wan=ether3) before the review",
		moveInternetTo(t, j, "ether3"), amberwallsPort("ether3"))
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatal(err)
	}
	st, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host := hostOf(t, st); host.Port != "ether3" {
		t.Errorf("host after the review = %+v, want the computer's port ether3 still known", host)
	}
	refusedWith(t, "PutIntent(wan=ether3) after the review",
		moveInternetTo(t, j, "ether3"), amberwallsPort("ether3"))
}

// TestReviewKeepsThePreflightsReadWhenTheInterfaceReadFails: the re-read's
// interface read is what tells a bridge from a port; when it fails, the
// preflight's Port and side stand, as a preflight whose read fails carries
// on.
func TestReviewKeepsThePreflightsReadWhenTheInterfaceReadFails(t *testing.T) {
	ctx := context.Background()
	srv, facts := rereadConsole(t)
	j, _ := testJobWith(t, takenOverFake(), srv, hostAt("192.168.88.30"))
	startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	facts.failPrint("/interface/print terse")
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatal(err)
	}
	st, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host := hostOf(t, st); host.Port != "ether3" || host.Side != "lan" {
		t.Errorf("host after the review = %+v, want the preflight's read kept: port ether3, side lan", host)
	}
	refusedWith(t, "PutIntent(wan=ether3) after the review",
		moveInternetTo(t, j, "ether3"), amberwallsPort("ether3"))
}

// TestReviewKeepsWhatItReadWhenOnlyThePortReadFails is B2: when only the
// bridge host table read fails, Review keeps the host, links and warnings the
// look read — a cable moved since the sign-in among them — without the port,
// rather than the sign-in's facts.
func TestReviewKeepsWhatItReadWhenOnlyThePortReadFails(t *testing.T) {
	ctx := context.Background()
	srv, facts := rereadConsole(t)
	j, _ := testJobWith(t, takenOverFake(), srv, hostAt("192.168.88.30"))
	startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	// Since the sign-in, a cable has left ether1 for ether2, the upstream has
	// moved and the computer is on the router's Wi-Fi.
	moved := strings.Replace(strings.Replace(ax3Interfaces, " 0 R  name=ether1 ", " 0    name=ether1 ", 1),
		" 1  S name=ether2 ", " 1 RS name=ether2 ", 1)
	facts.setInterfaces(moved + " 7   name=bridge1 default-name= type=bridge\n")
	srv.Exec = withHostReads(routerConsoleExecAs(srv, facts), hostReads{
		addresses: "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge1 actual-interface=bridge1 vrf=main\r\n" +
			"1 D address=203.0.113.15/24 network=203.0.113.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n",
		arp:  "0 DC address=192.168.88.30 mac-address=AA:BB:CC:DD:EE:30 interface=bridge1 published=no status=reachable vrf=main\r\n\r\n",
		wifi: "0 interface=wifi1 ssid=Attic mac-address=AA:BB:CC:DD:EE:30 uptime=5m signal=-60\r\n\r\n",
	})
	facts.failPrint(bridgeHostCommand + routeros.Quote("AA:BB:CC:DD:EE:30"))
	logs := captureLog(t)
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatal(err)
	}
	st, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := hostSeen{Side: "lan", Subnet: "192.168.88.0/24", RouterAddress: "192.168.88.1",
		UpstreamSubnet: "203.0.113.0/24", MAC: "AA:BB:CC:DD:EE:30", OnWifi: true, SSID: "Attic"}
	if host := hostOf(t, st); host != want {
		t.Errorf("host after the review = %+v, want %+v", host, want)
	}
	wantLinks := map[string]bool{"ether1": false, "ether2": true, "ether3": false, "ether4": false, "ether5": false}
	if st.Facts == nil {
		t.Fatal("Review left no facts")
	}
	if !maps.Equal(st.Facts.Links, wantLinks) {
		t.Errorf("links after the review = %v, want %v", st.Facts.Links, wantLinks)
	}
	if warnings := factWarningsOf(t, st); !slices.Contains(warnings, privateWifiWarningOn("Attic")) {
		t.Errorf("warnings = %q, want %q", warnings, privateWifiWarningOn("Attic"))
	}
	if !strings.Contains(logs.String(),
		`level=WARN msg="could not tell which side of the router Amberwall is on" err=`) ||
		!strings.Contains(logs.String(), "could not read which port the computer running Amberwall is on") {
		t.Errorf("the failed port read was not logged: %q", logs.String())
	}
}

// TestReviewKeepsASideTheBridgeDecided: the internet on a bridge and the
// computer on another of its ports reads side lan at Start, and the review's
// re-read — which can tell a bridge from a port again — leaves it lan.
func TestReviewKeepsASideTheBridgeDecided(t *testing.T) {
	ctx := context.Background()
	srv, facts, _ := hostSideConsole(t, hostReads{
		addresses: "0 D address=203.0.113.15/24 network=203.0.113.0 interface=bridge1 actual-interface=bridge1 vrf=main\r\n" +
			"1 address=192.168.88.1/24 network=192.168.88.0 interface=bridge1 actual-interface=bridge1 vrf=main\r\n\r\n",
		arp: "0 DC address=192.168.88.30 mac-address=AA:BB:CC:DD:EE:30 interface=bridge1 published=no status=reachable vrf=main\r\n\r\n",
	})
	facts.setInterfaces(ax3Interfaces + " 7   name=bridge1 default-name= type=bridge\n")
	facts.setPrint(routePrintCmd,
		" 0 A S dst-address=0.0.0.0/0 routing-table=main gateway=10.0.3.2 immediate-gw=10.0.3.2%bridge1 distance=1 scope=30 target-scope=10 vrf-interface=bridge1\n")
	facts.setPrint("/ip/arp print terse where address=10.0.3.2",
		" 0 DC address=10.0.3.2 mac-address=52:55:0A:00:03:02 interface=bridge1 published=no status=reachable vrf=main\n")
	facts.setPrint(`/interface/bridge/host print terse where mac-address="52:55:0A:00:03:02"`,
		" 0 D mac-address=52:55:0A:00:03:02 interface=bridge1 bridge=bridge1 on-interface=ether2\n")
	facts.setPrint(`/interface/bridge/host print terse where mac-address="AA:BB:CC:DD:EE:30"`,
		" 0 D mac-address=AA:BB:CC:DD:EE:30 interface=bridge1 bridge=bridge1 on-interface=ether3\n")
	j, _ := testJobWith(t, takenOverFake(), srv, hostAt("192.168.88.30"))
	st := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if host := hostOf(t, st); host.Side != "lan" {
		t.Fatalf("host at Start = %+v, want side lan: the computer is on another of the bridge's ports", host)
	}
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatal(err)
	}
	st2, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host := hostOf(t, st2); host.Side != "lan" {
		t.Errorf("host after the review = %+v, want side lan still: the bridge decided it", host)
	}
}

// TestReviewReadsTheUpstreamFromTheStoredGateway: Review re-reads the side
// against the gateway Start stored, so on that bridge it keeps the ISP's
// range as the upstream, as Start read it.
func TestReviewReadsTheUpstreamFromTheStoredGateway(t *testing.T) {
	ctx := context.Background()
	srv, facts, _ := hostSideConsole(t, hostReads{addresses: bridgeLeaseAddresses,
		arp: hostARPRow("192.168.1.197", "02:AA:00:00:00:10", "bridge")})
	bridgeLeaseInternet(facts)
	facts.setPrint(bridgeHostCommand+routeros.Quote("02:AA:00:00:00:10"),
		"0 D  mac-address=02:AA:00:00:00:10 interface=ether2 bridge=bridge on-interface=ether2\n")
	j, _ := testJobWith(t, takenOverFake(), srv, hostAt("192.168.1.197"))
	st := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if host := hostOf(t, st); host.UpstreamSubnet != "192.168.1.0/24" {
		t.Fatalf("host at Start = %+v, want the upstream 192.168.1.0/24, the network that holds the gateway", host)
	}
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatal(err)
	}
	st2, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host := hostOf(t, st2); host.UpstreamSubnet != "192.168.1.0/24" || host.Side != "lan" || host.Port != "ether2" {
		t.Errorf("host after the review = %+v, want the upstream 192.168.1.0/24, side lan and port ether2, as Start read them", host)
	}
}

// TestAReviewRefusesTheRangeTheOtherRouterTookAfterSignIn is P7, bench 2: the
// router had no internet address when the household signed in, and another
// router on its internet cable has handed out a lease in the range the main
// network uses since. Review's second look at the router sees it, refuses the
// settings before anything reaches the router, and keeps the refreshed facts
// with the failure.
func TestAReviewRefusesTheRangeTheOtherRouterTookAfterSignIn(t *testing.T) {
	ctx := context.Background()
	srv, facts, _ := hostSideConsole(t, hostReads{addresses: lanOnlyAddresses,
		arp: hostARPRow("192.168.88.20", "02:AA:00:00:00:10", "bridge")})
	facts.setInterfaces(bridgedInterfaces)
	facts.setPrint(bridgeHostCommand+routeros.Quote("02:AA:00:00:00:10"),
		"0 D  mac-address=02:AA:00:00:00:10 interface=ether2 bridge=bridge on-interface=ether2\n")
	wanDownAtSignIn(facts)
	lease := swapAddresses(srv, lanOnlyAddresses)
	j, _ := testJobWith(t, takenOverFake(), srv, hostAt("192.168.88.20"))
	started := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if host := hostOf(t, started); host.UpstreamSubnet != "" || host.Side != "lan" {
		t.Fatalf("host at Start = %+v, want side lan and no upstream at sign-in", host)
	}
	if started.Facts == nil || started.Facts.Internet.State == "connected" {
		t.Fatalf("internet at Start = %+v, want not connected", started.Facts)
	}
	putEdited(t, j, started, mainOn("192.168.88.0/24", "192.168.88.1", "192.168.88.100", "192.168.88.254"))
	lease(clashingLease)
	_, err := j.Review(ctx, "ajay", "")
	refusedWith(t, "Review", err, intent.Problem{Path: "networks[main].subnet",
		Rule:    "network-overlaps-upstream",
		Message: "Your other router already uses 192.168.88.0/24, so this router's networks can't use it too. Choose a different range."})
	st, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != StateConfigured {
		t.Errorf("state after the refused review = %s, want configured", st.State)
	}
	if host := hostOf(t, st); host.UpstreamSubnet != "192.168.88.0/24" {
		t.Errorf("host after the refused review = %+v, want the upstream the second look read kept", host)
	}
	for _, p := range st.Messages {
		if p.Step == StepSnapshot {
			t.Errorf("the review reported a snapshot before it refused: %+v", p)
		}
	}
}
