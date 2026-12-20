package takeover

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// TestJobSnapshotReturnsTheStoredCopyWithFilenames covers Job.Snapshot without
// a whole review/confirm run: PutSnapshot straight onto a store is exactly
// what Review's own step 2 does, and Snapshot only ever reads that back.
func TestJobSnapshotReturnsTheStoredCopyWithFilenames(t *testing.T) {
	ctx := context.Background()
	st := emptyStore(t)
	job, err := st.Takeover.Put(ctx, store.TakeoverJob{
		State: string(StateDone), Step: string(StepAudit), RouterBackup: "aw-before-20260904-101500"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Takeover.PutSnapshot(ctx, store.TakeoverSnapshot{
		JobID:        job.ID,
		RouterBackup: job.RouterBackup,
		Export:       `/interface/wifi/security set passphrase="old-secret"`,
		Backup:       []byte{0x00, 0x42},
	}); err != nil {
		t.Fatal(err)
	}
	j := New(Config{Store: st})

	data, name, err := j.Snapshot(ctx, 0, "export")
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `/interface/wifi/security set passphrase="old-secret"` {
		t.Errorf("export = %q", data)
	}
	if name != "aw-before-20260904-101500.rsc" {
		t.Errorf("export filename = %q", name)
	}

	data, name, err = j.Snapshot(ctx, 0, "backup")
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 2 || data[0] != 0x00 || data[1] != 0x42 {
		t.Errorf("backup = %v", data)
	}
	if name != "aw-before-20260904-101500.backup" {
		t.Errorf("backup filename = %q", name)
	}
}

// TestSnapshotStillAnswersAfterADisconnect: a closed job is history, and the
// "before Amberwall" copy it holds stays downloadable after the Disconnect
// that closed it.
func TestSnapshotStillAnswersAfterADisconnect(t *testing.T) {
	ctx := context.Background()
	st := emptyStore(t)
	job, err := st.Takeover.Put(ctx, store.TakeoverJob{
		State: string(StateDone), Step: string(StepAudit), RouterBackup: "aw-before-20260904-101500"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Takeover.PutSnapshot(ctx, store.TakeoverSnapshot{
		JobID: job.ID, RouterBackup: job.RouterBackup, Export: "/system identity", Backup: []byte{0x00, 0x42},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Takeover.CloseFinished(ctx); err != nil {
		t.Fatal(err)
	}
	data, name, err := New(Config{Store: st}).Snapshot(ctx, 0, "backup")
	if err != nil || len(data) != 2 || name != "aw-before-20260904-101500.backup" {
		t.Fatalf("the copy after a Disconnect = %v %q (%v), want the stored backup", data, name, err)
	}
}

// TestSnapshotRefusesASetUpThePageDidNotShow is the review of #17, A3: a
// snapshot request that names no set-up asks about the latest one, and one
// that names the latest set-up's id is answered; a request naming any other
// set-up is refused as ErrJobChanged, because the page that sent it was out
// of date.
func TestSnapshotRefusesASetUpThePageDidNotShow(t *testing.T) {
	ctx := context.Background()
	st := emptyStore(t)
	job, err := st.Takeover.Put(ctx, store.TakeoverJob{
		State: string(StateDone), Step: string(StepAudit), RouterBackup: "aw-before-20260904-101500"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Takeover.PutSnapshot(ctx, store.TakeoverSnapshot{
		JobID: job.ID, RouterBackup: job.RouterBackup, Export: "/system identity", Backup: []byte{0x00, 0x42},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Takeover.CloseFinished(ctx); err != nil {
		t.Fatal(err)
	}
	j := New(Config{Store: st})
	id := lastJob(t, j).ID
	for _, named := range []int64{id, 0} {
		data, _, err := j.Snapshot(ctx, named, "export")
		if err != nil || string(data) != "/system identity" {
			t.Errorf("snapshot(%d) = %q (%v); want the stored export", named, data, err)
		}
	}
	data, _, err := j.Snapshot(ctx, id+1, "export")
	if !errors.Is(err, ErrJobChanged) {
		t.Errorf("snapshot for another set-up = %v; want ErrJobChanged", err)
	}
	if data != nil {
		t.Errorf("snapshot for another set-up = %q; want nil bytes", data)
	}
}

func TestJobSnapshotWithNoJobAtAllIsErrNoJob(t *testing.T) {
	j := New(Config{Store: emptyStore(t)})
	if _, _, err := j.Snapshot(context.Background(), 0, "export"); !errors.Is(err, ErrNoJob) {
		t.Fatalf("err = %v, want ErrNoJob", err)
	}
}

// TestJobSnapshotWithNoSnapshotYetIsErrNoJob covers a job that exists (say, a
// preflight abandoned before step 2 ever ran) but never took a copy: from the
// caller's side "no job" and "no snapshot" are the same fact, so both answer
// the one sentinel takeoverError already maps to 404.
func TestJobSnapshotWithNoSnapshotYetIsErrNoJob(t *testing.T) {
	ctx := context.Background()
	st := emptyStore(t)
	if _, err := st.Takeover.Put(ctx, store.TakeoverJob{State: string(StateAbandoned), Step: string(StepPreflight)}); err != nil {
		t.Fatal(err)
	}
	j := New(Config{Store: st})
	if _, _, err := j.Snapshot(ctx, 0, "export"); !errors.Is(err, ErrNoJob) {
		t.Fatalf("err = %v, want ErrNoJob", err)
	}
}

// TestJobSnapshotWithAnUnknownWhichIsErrNoJob is fix round 1, Critical: a
// which outside {"export", "backup"} used to fall through to the export
// unconditionally. This proves the default branch on its own terms — a
// snapshot exists and would otherwise be served in clear — because the
// HTTP handler's own closed-set check (internal/api) only guards the one
// caller that goes through it, not this method itself.
func TestJobSnapshotWithAnUnknownWhichIsErrNoJob(t *testing.T) {
	ctx := context.Background()
	st := emptyStore(t)
	job, err := st.Takeover.Put(ctx, store.TakeoverJob{
		State: string(StateDone), Step: string(StepAudit), RouterBackup: "aw-before-20260904-101500"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Takeover.PutSnapshot(ctx, store.TakeoverSnapshot{
		JobID: job.ID, RouterBackup: job.RouterBackup,
		Export: `/interface/wifi/security set passphrase="old-secret"`, Backup: []byte{0x00, 0x42},
	}); err != nil {
		t.Fatal(err)
	}
	j := New(Config{Store: st})
	for _, which := range []string{"anything", "Backup", "EXPORT", ""} {
		data, _, err := j.Snapshot(ctx, 0, which)
		if !errors.Is(err, ErrNoJob) {
			t.Errorf("which=%q err = %v, want ErrNoJob", which, err)
		}
		if data != nil {
			t.Errorf("which=%q data = %q, want nil — never fall through to the export", which, data)
		}
	}
}

// backupSave is the snapshot's save command, whole: the copy's name, then its
// password, quoted as routeros.Quote quotes it and 32 characters of
// routeros.GeneratePassword's alphabet long (launch-safety spec T12).
var backupSave = regexp.MustCompile(`^/system backup save name=(aw-before-[0-9]{8}-[0-9]{6}) password="([A-Za-z0-9_-]{32})"$`)

// savedBackup reads the one save command the router was sent, and returns the
// name and the password the before-Amberwall backup was saved with. Callers
// compare the password and never print it, and nor does this.
func savedBackup(t *testing.T, srv *sshtest.Server) (name, password string) {
	t.Helper()
	var saves []string
	for _, cmd := range srv.Commands() {
		if strings.HasPrefix(cmd, "/system backup save ") {
			saves = append(saves, cmd)
		}
	}
	if len(saves) != 1 {
		t.Fatalf("the router was sent %d backup saves, want 1", len(saves))
	}
	m := backupSave.FindStringSubmatch(saves[0])
	if m == nil {
		t.Fatal(`the backup was not saved as name=aw-before-<time> password="<32 characters>"`)
	}
	return m[1], m[2]
}

// TestTheBackupIsSavedWithAPassword is launch-safety spec T12's failing-first
// test. RC-15 read the household's settings straight out of a copy saved with
// no password, and the copy stays on the router after the take-over.
func TestTheBackupIsSavedWithAPassword(t *testing.T) {
	_, srv, res := reviewedJob(t)
	if name, _ := savedBackup(t, srv); name != res.Backup {
		t.Errorf("the save named %q, want the copy Review reports, %q", name, res.Backup)
	}
}

// TestASaveThatFailsShowsNoPassword is spec §6.1's secrets rule for T12. A
// save the router ends with a non-zero status comes back as a
// routeros.ExitStatusError, whose text quotes the command, password and all
// (a RouterOS console error is a ScriptError, which leaves the command out).
// Review's failure goes through reviewFailed, which masks it with
// reconcile.MaskSecrets, so the password reaches none of the places the
// failure's words go: the error Review returns, which the API sends as the
// answer's body; the job's error and its step messages; the progress events;
// and the log.
func TestASaveThatFailsShowsNoPassword(t *testing.T) {
	ctx := context.Background()
	logs := captureLog(t)
	srv, _ := routerConsole(t)
	j, _ := testJobWith(t, takenOverFake(), srv, nil)
	startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	console := srv.Exec
	srv.Exec = func(cmd string) (string, int) {
		if strings.HasPrefix(cmd, "/system backup save ") {
			return "not enough free space", 1
		}
		return console(cmd)
	}
	_, err := j.Review(ctx, "ajay", "")
	if err == nil {
		t.Fatal("Review = nil, want the save's failure")
	}
	_, pw := savedBackup(t, srv)
	// The failure must be the one that quotes the command, or there is
	// nothing here for the masking to do and the test proves nothing.
	var exit *routeros.ExitStatusError
	if !errors.As(err, &exit) || !strings.Contains(exit.Cmd, pw) {
		t.Fatal("Review's error does not wrap the router's ExitStatusError for the save")
	}
	st, statusErr := j.Status(ctx)
	if statusErr != nil {
		t.Fatal(statusErr)
	}
	var messages, events []string
	for _, m := range st.Messages {
		messages = append(messages, m.Message)
	}
	for _, p := range drain(j) {
		events = append(events, p.Message)
	}
	reached := map[string]string{
		"the error Review returns": err.Error(),
		"the job's error":          st.Error,
		"the job's step messages":  strings.Join(messages, "\n"),
		"the progress events":      strings.Join(events, "\n"),
		"the log":                  logs.String(),
	}
	for where, text := range reached {
		if strings.Contains(text, pw) {
			t.Errorf("the backup's password is in %s", where)
		}
	}
	// The three that carry the failure do carry it, so each check above
	// looked at the failure's words, and the household still learns them.
	for _, where := range []string{"the error Review returns", "the job's step messages", "the progress events"} {
		if !strings.Contains(reached[where], "not enough free space") {
			t.Errorf("what the router said is not in %s", where)
		}
	}
}

// TestOnlyADoneTakeOverSaysItsBackupIsLocked is the done step's sentence
// (launch-safety spec T12). It says `amberwalld router credentials` prints the
// password, so it is there only on a take-over that is done and only while
// render.backup_password holds one. A review holds the password but has not
// handed it over, and a take-over done before T12 left none: its copy has no
// password.
func TestOnlyADoneTakeOverSaysItsBackupIsLocked(t *testing.T) {
	ctx := context.Background()
	reviewed, _, _ := reviewedJob(t)
	if st, err := reviewed.Status(ctx); err != nil || st.BackupLocked {
		t.Errorf("a reviewed job says its backup is locked (err %v)", err)
	}
	st := emptyStore(t)
	if _, err := st.Takeover.Put(ctx, store.TakeoverJob{
		State: string(StateDone), Step: string(StepAudit), RouterBackup: "aw-before-20260904-101500"}); err != nil {
		t.Fatal(err)
	}
	j := New(Config{Store: st})
	if got, err := j.Status(ctx); err != nil || got.BackupLocked {
		t.Errorf("a take-over done before T12 says its backup is locked (err %v)", err)
	}
	if err := st.Settings.SetSecret(ctx, "render.backup_password", "the-backup-one"); err != nil {
		t.Fatal(err)
	}
	if got, err := j.Status(ctx); err != nil || !got.BackupLocked {
		t.Errorf("a done take-over whose backup's password is kept does not say the backup is locked (err %v)", err)
	}
}
