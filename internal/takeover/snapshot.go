package takeover

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// snapshot is step 2: a full backup and a show-sensitive export, taken on the
// router and pulled back here.
//
// Design decision D8 — this is not a version. It has no intent, so it cannot
// be diffed, rolled back to or made current; it is a separate record with a
// download, and the copy left on the router is what "Put back what you had"
// loads.
func (j *Job) snapshot(ctx context.Context, s *routeros.SSH, job *store.TakeoverJob) error {
	if job.RouterBackup != "" {
		// A second Review after an edit reuses the copy already taken: the
		// point of "before Amberwall" is the state before Amberwall touched
		// anything, and a second snapshot of the same untouched router is
		// clutter on a device with a small file store.
		return nil
	}
	name := "aw-before-" + j.cfg.Now().Format("20060102-150405")
	// The copy is locked with a password of its own, made as Review makes the
	// others (launch-safety spec T12). RC-15 found why, on CHR 7.24.1 on
	// 2026-10-02: aw-before-20261002-051627.backup, saved with no password,
	// began with RouterOS's plain backup header, 88 ac a1 b1, and strings -n 6
	// read both markers set before the take-over straight out of it, the
	// identity rc15-marker and the static DNS name rc15-marker.example. The
	// copy holds the household's whole previous configuration, and it stays on
	// the router after the take-over.
	password, err := routeros.GeneratePassword()
	if err != nil {
		return err
	}
	if _, err := s.Exec(ctx, "/system backup save name="+name+" password="+routeros.Quote(password)); err != nil {
		return fmt.Errorf("takeover: saving a backup on the router failed: %w", err)
	}
	if _, err := s.Exec(ctx, "/export terse show-sensitive file="+name); err != nil {
		return fmt.Errorf("takeover: saving the router's own configuration failed: %w", err)
	}
	backup, err := s.Download(ctx, name+".backup")
	if err != nil {
		return fmt.Errorf("takeover: fetching the backup failed: %w", err)
	}
	export, err := s.Download(ctx, name+".rsc")
	if err != nil {
		return fmt.Errorf("takeover: fetching the router's own configuration failed: %w", err)
	}
	if err := j.cfg.Store.Takeover.PutSnapshot(ctx, store.TakeoverSnapshot{
		JobID: job.ID, RouterBackup: name, Export: string(export), Backup: backup}); err != nil {
		return err
	}
	// The export is clear text with every password in it and nothing on the
	// router consumes it, so it goes as soon as the copy is safely here
	// (spike S3 found four generations of these left behind on the bench).
	// Failing to remove it does not fail the take-over — the copy that
	// matters is already sealed on this side — but it is worth saying so.
	//
	// The backup stays, by name: it is the recovery path, and files survive
	// the reset, which is the same reason aw-takeover.rsc can run at all.
	if _, err := s.Exec(ctx, removeFileCommand(name+".rsc")); err != nil {
		slog.Warn("could not remove the clear-text export from the router", "file", name+".rsc", "err", err)
	}
	job.RouterBackup = name
	// Sealed with the job's other secrets until step 8 also keeps it in
	// settings, as render.backup_password.
	job.Creds.BackupPassword = password
	return nil
}

// backupPassword is the password the job's before-Amberwall copy was saved
// with (launch-safety spec T12): the job's own, else render.backup_password.
// A job holds its own from the snapshot until it ends, and step 8 keeps it in
// settings too. A job retried after step 8 has none of its own: finish
// dropped it with the rest, and the retry's Review carries over only what the
// job still holds. Its copy's password is the setting. A job saved before T12
// has neither, and its copy was saved with no password, so the answer is "".
func (j *Job) backupPassword(ctx context.Context, job store.TakeoverJob) (string, error) {
	if job.Creds.BackupPassword != "" {
		return job.Creds.BackupPassword, nil
	}
	password, _, err := j.cfg.Store.Settings.GetSecret(ctx, reconcile.SettingBackupPassword)
	return password, err
}

// backupLocked is Status.BackupLocked: the take-over is done, and its copy's
// password is there for `amberwalld router credentials` to print, which is
// what the done step's sentence promises. A take-over done before T12 left
// its copy unlocked and no password behind, and its done step says nothing.
func (j *Job) backupLocked(ctx context.Context, job store.TakeoverJob) bool {
	if State(job.State) != StateDone {
		return false
	}
	password, err := j.backupPassword(ctx, job)
	if err != nil {
		slog.Error("could not read the backup's password to say it is locked", "err", err)
		return false
	}
	return password != ""
}

// Snapshot returns one of the pair kept before Amberwall touched the router:
// the decrypted text export ("export") or the binary backup ("backup"), with
// the filename a browser should save it as. It answers about the latest job
// regardless of state, closed by a Disconnect or not (latest's "active, else
// most recent" rule, which Status and Recover narrow to current), because
// design decision D8 makes a snapshot its own record with a download, not a
// version, and both the wizard's done step and Maintain's later reveal want it
// long after the job that took it has ended.
//
// jobID is the set-up the page shows, the id GET /takeover gave it (the
// review of #17, A3); 0 means the latest set-up, unbound, so a download that
// names no set-up answers about the latest one as before. Any other id is
// refused as ErrJobChanged before anything is read back, because the page
// that sent it was out of date.
//
// No job at all, or a job that never got as far as taking a copy (aborted
// before step 2 ever ran), both answer ErrNoJob: from the caller's side,
// "there is nothing to show" is the same fact either way. which outside
// {"export", "backup"} answers the same ErrNoJob rather than falling through
// to the export (fix round 1, Critical): the HTTP handler already refuses
// anything else with its own 404 before this is ever called, but this is a
// public method of the package and must fail closed on its own terms too,
// not rely on every caller re-deriving the same closed set correctly.
func (j *Job) Snapshot(ctx context.Context, jobID int64, which string) ([]byte, string, error) {
	job, ok, err := j.latest(ctx)
	if err != nil {
		return nil, "", err
	}
	if !ok {
		return nil, "", ErrNoJob
	}
	if jobID != 0 && job.ID != jobID {
		return nil, "", ErrJobChanged
	}
	snap, ok, err := j.cfg.Store.Takeover.Snapshot(ctx, job.ID)
	if err != nil {
		return nil, "", err
	}
	if !ok {
		return nil, "", ErrNoJob
	}
	switch which {
	case "backup":
		return snap.Backup, snap.RouterBackup + ".backup", nil
	case "export":
		return []byte(snap.Export), snap.RouterBackup + ".rsc", nil
	default:
		return nil, "", ErrNoJob
	}
}
