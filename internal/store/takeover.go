package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TakeoverJob is one take-over run (spec §4). At most one is active at a time,
// which the takeover_active partial unique index enforces.
type TakeoverJob struct {
	ID        int64
	State     string // preflight|configured|reviewed|running|done|failed|restored|abandoned
	Step      string // the step name last completed
	StartedAt time.Time
	UpdatedAt time.Time
	Facts     json.RawMessage
	Intent    json.RawMessage // decrypted
	Rendered  json.RawMessage // decrypted
	// Creds are the credentials Review generated: Amberwall's own secrets,
	// sealed here exactly as router.password is sealed in settings, so a
	// server restarted between the reset and step 8 can still sign in as the
	// service user. Zero once the job finishes. The admin password the *user*
	// typed is never here — that one stays memory-only (spec §4).
	Creds TakeoverCreds
	// Previous is the set a Try again signed in with, kept until the router
	// has taken the new one (the first sign-in with Creds' key after this
	// attempt's reset), and sealed like Creds. It never holds
	// BackupPassword, which stays in Creds alone.
	Previous TakeoverCreds
	// PreviousHost is the address where Previous last signed in, kept apart
	// from RouterHost.
	PreviousHost string
	RouterBackup string
	// RouterHost is the address the wizard signed in to, kept because it is
	// where the router will be again once "Put back what you had" has run:
	// the restored configuration is the one it had before Amberwall, on the
	// address it had before Amberwall. Gateway is the address the *new*
	// configuration puts it on, and is the wrong place to look for a router
	// that has just been put back.
	RouterHost string
	// RouterUser is the login name that went with it. Not a secret, and kept
	// for the same reason: it is half of the credentials a restore signs back
	// in with, and a guess ("admin") would quietly fail a restore that
	// actually worked on a router whose owner renamed the account.
	RouterUser string
	HostIP     string
	Gateway    string
	// VersionID is the version step 8 recorded, and zero until it has. It is
	// what makes that step resumable: Versions.Create always inserts, so a job
	// resumed at the audit would otherwise write a second version of the same
	// take-over. Written only once RecordTakeover has returned successfully,
	// so a row that carries one is a row whose credentials and settings are
	// safely in place too.
	VersionID      int64
	Error          string
	Classification string
	User           string
	// Messages is the progress list the wizard replays: a JSON array of
	// internal/takeover's Progress, in the order the steps emitted them (P11).
	// Read by every read path; written by AppendMessage, PutWithMessage and
	// ResetMessages alone — Put does not touch it, and says why.
	Messages json.RawMessage
	// Closed marks a finished job a Disconnect or a Close has closed.
	// CloseFinished writes it alone, and any write of the row as unfinished
	// puts it back to false: closed always means finished.
	Closed bool
}

// TakeoverCreds is what Review generated and step 8 moves into settings. It is
// the wire shape of takeover_jobs.creds_enc.
type TakeoverCreds struct {
	ServicePassword  string `json:"servicePassword"`
	AdminPassword    string `json:"adminPassword"`
	SSHPrivateKeyPEM string `json:"sshPrivateKeyPem"`
	SSHPublicKey     string `json:"sshPublicKey"`
	// BackupPassword locks the before-Amberwall backup the snapshot saved on
	// the router (launch-safety spec T12). Step 8 also keeps it in settings,
	// as render.backup_password. A job saved before T12 has none.
	BackupPassword string `json:"backupPassword,omitempty"`
}

// Empty reports whether no credential has been generated yet (or they have
// been handed over and cleared), so a resuming job can tell whether it still
// holds the ones it needs to sign in.
func (c TakeoverCreds) Empty() bool { return c == TakeoverCreds{} }

// TakeoverSnapshot is the pre-reset copy of the router's own configuration:
// the text export and the binary backup, both encrypted at rest because an
// export carries every passphrase the router had.
type TakeoverSnapshot struct {
	JobID        int64
	Export       string // decrypted
	Backup       []byte // decrypted
	RouterBackup string
}

// TakeoverRepo stores take-over jobs and their snapshots.
type TakeoverRepo struct {
	db     *sql.DB
	cipher *Cipher
	// WriteHook, when non-nil, runs after every write to takeover_jobs
	// that committed, with the store's one connection free,
	// so a test can read back exactly what any other reader would see
	// between two writes. It exists for the row-and-message window PR #14's
	// CI flake lived in (docs spec §6.4): production leaves it nil.
	WriteHook func()
}

// fireWriteHook runs WriteHook after a committed write, with the connection
// free: the one observation point a test needs, and nothing to a production
// store.
func (r TakeoverRepo) fireWriteHook() {
	if r.WriteHook != nil {
		r.WriteHook()
	}
}

// ErrTakeoverActive is returned by Put when a take-over is already running: a
// reset is not something to start twice at once.
var ErrTakeoverActive = errors.New("store: a take-over is already in progress")

// finishedTakeoverStates are the states that end a job, releasing the "one
// active job" slot.
var finishedTakeoverStates = map[string]bool{
	"done": true, "failed": true, "restored": true, "abandoned": true,
}

const takeoverCols = `id, state, step, started_at, updated_at, facts, profile,
    intent_enc, rendered_enc, creds_enc, router_backup, router_host, router_user, host_ip, gateway,
    version_id, error, classification, user, messages, previous_creds_enc, previous_host, closed`

// Put inserts a new job (ID == 0) or updates an existing one, returning the
// job with its row id.
//
// It writes EVERY column from the struct it is given — there is no partial
// update and no field is preserved from the row already on disk. A caller
// advancing a job must therefore read it (Active or Get), change what it
// means to change, and write that value back; constructing a fresh
// TakeoverJob with only an ID and a state compiles, succeeds, and silently
// clears the rest of the row, including the sealed credentials the take-over
// needs to sign in as the service user after a restart (spec §4,
// Persistence). Clearing them is a real operation — step 8 does exactly that
// once they are in settings — so it cannot be told apart from an oversight
// here, which is why the contract is stated rather than guessed at. Two
// columns are exceptions. The messages column is written only by the message
// writers: a caller holding a row it read before another step landed would
// otherwise put the older progress list back over the newer one. And closed
// is never taken from the struct: CloseFinished sets it, a write of the row
// as unfinished clears it, and a write of it as finished leaves it as it was.
//
// Intent, rendered and the generated credentials are sealed under labels
// carrying the row id, so none of them can be moved to another job — or to
// another column — by editing the database. UpdatedAt is stamped when the
// caller left it zero, so the column never claims year 1.
func (r TakeoverRepo) Put(ctx context.Context, j TakeoverJob) (TakeoverJob, error) {
	if j.UpdatedAt.IsZero() {
		j.UpdatedAt = time.Now()
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return TakeoverJob{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := r.putInTx(ctx, tx, &j); err != nil {
		return TakeoverJob{}, err
	}
	if err := tx.Commit(); err != nil {
		return TakeoverJob{}, err
	}
	r.fireWriteHook()
	return j, nil
}

// PutWithMessage writes a job's row and appends one progress message in one
// transaction (docs spec §6.4). A job's terminal state is read the moment it
// lands — GET /takeover answers it, and the wizard re-reads on the finish
// event — so a row that says restored while the message list still ends with
// "putting your old settings back" is a lie a reader can act on: PR #14's CI
// flake was exactly that window, between Put's commit and AppendMessage's.
// One transaction is the only place where both facts are true together, and
// it holds for every step, so every ending is covered (spec ⚑5). The message
// is already-encoded JSON, exactly as AppendMessage takes it.
func (r TakeoverRepo) PutWithMessage(ctx context.Context, j TakeoverJob, message json.RawMessage) (TakeoverJob, json.RawMessage, error) {
	if j.UpdatedAt.IsZero() {
		j.UpdatedAt = time.Now()
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return TakeoverJob{}, nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := r.putInTx(ctx, tx, &j); err != nil {
		return TakeoverJob{}, nil, err
	}
	messages, err := r.appendMessageInTx(ctx, tx, j.ID, message)
	if err != nil {
		return TakeoverJob{}, nil, err
	}
	if err := tx.Commit(); err != nil {
		return TakeoverJob{}, nil, err
	}
	r.fireWriteHook()
	return j, messages, nil
}

// putInTx is the row half of a write: the insert-or-update, and the sealed
// columns behind it, inside the caller's transaction. It sets j.ID on an
// insert. The messages column is not its business (see Put's contract).
func (r TakeoverRepo) putInTx(ctx context.Context, tx *sql.Tx, j *TakeoverJob) error {
	active := boolInt(!finishedTakeoverStates[j.State])
	if j.ID == 0 {
		// The profile column stays (its default, '' — there is no migration,
		// spec D1); the Go field is gone, so Put writes the empty value.
		res, err := tx.ExecContext(ctx, `
INSERT INTO takeover_jobs (state, step, started_at, updated_at, facts, profile, router_backup,
    router_host, router_user, host_ip, gateway, version_id, error, classification, user, active,
    previous_host)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			j.State, j.Step, j.StartedAt.Unix(), j.UpdatedAt.Unix(), jsonOr(j.Facts, "{}"), "",
			j.RouterBackup, j.RouterHost, j.RouterUser, j.HostIP, j.Gateway, j.VersionID, j.Error,
			j.Classification, j.User, active, j.PreviousHost)
		if err != nil {
			return takeoverErr(err)
		}
		if j.ID, err = res.LastInsertId(); err != nil {
			return err
		}
	} else {
		res, err := tx.ExecContext(ctx, `
UPDATE takeover_jobs SET state = ?, step = ?, started_at = ?, updated_at = ?, facts = ?, profile = ?,
    router_backup = ?, router_host = ?, router_user = ?, host_ip = ?, gateway = ?, version_id = ?,
    error = ?, classification = ?, user = ?, active = ?, previous_host = ?,
    closed = CASE WHEN ? = 1 THEN 0 ELSE closed END
WHERE id = ?`,
			j.State, j.Step, j.StartedAt.Unix(), j.UpdatedAt.Unix(), jsonOr(j.Facts, "{}"), "",
			j.RouterBackup, j.RouterHost, j.RouterUser, j.HostIP, j.Gateway, j.VersionID, j.Error,
			j.Classification, j.User, active, j.PreviousHost, active, j.ID)
		if err != nil {
			return takeoverErr(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("store: take-over job %d not found", j.ID)
		}
	}
	// Sealed in a second statement because the labels carry the row id, which
	// an insert only knows once it has run.
	intentEnc, err := r.sealJob(j.ID, "intent_enc", string(j.Intent))
	if err != nil {
		return err
	}
	renderedEnc, err := r.sealJob(j.ID, "rendered_enc", string(j.Rendered))
	if err != nil {
		return err
	}
	// An empty set stays the empty string rather than becoming the ciphertext
	// of {}, so "this job has no credentials" is a fact the column states
	// plainly rather than one you have to decrypt to learn.
	credsEnc, err := r.sealCreds(j.ID, "creds_enc", j.Creds)
	if err != nil {
		return err
	}
	previousEnc, err := r.sealCreds(j.ID, "previous_creds_enc", j.Previous)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE takeover_jobs SET intent_enc = ?, rendered_enc = ?, creds_enc = ?, previous_creds_enc = ? WHERE id = ?`,
		intentEnc, renderedEnc, credsEnc, previousEnc, j.ID); err != nil {
		return err
	}
	return nil
}

func (r TakeoverRepo) sealCreds(id int64, col string, c TakeoverCreds) (string, error) {
	if c.Empty() {
		return "", nil
	}
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return r.sealJob(id, col, string(b))
}

// ForgetPrevious empties a job's previous set. It is the one targeted write,
// for a caller that holds no fresh copy of the row.
func (r TakeoverRepo) ForgetPrevious(ctx context.Context, id int64) error {
	if _, err := r.db.ExecContext(ctx,
		`UPDATE takeover_jobs SET previous_creds_enc = '', previous_host = '' WHERE id = ?`, id); err != nil {
		return err
	}
	r.fireWriteHook()
	return nil
}

// CloseFinished closes every set-up that has ended, however it ended. A closed
// job keeps its sealed set: its backup password is the only key to its "before
// Amberwall" copy.
func (r TakeoverRepo) CloseFinished(ctx context.Context) error {
	if _, err := r.db.ExecContext(ctx, `UPDATE takeover_jobs SET closed = 1 WHERE active = 0`); err != nil {
		return err
	}
	r.fireWriteHook()
	return nil
}

// Active returns the unfinished job, if there is one.
func (r TakeoverRepo) Active(ctx context.Context) (TakeoverJob, bool, error) {
	return r.scanJob(r.db.QueryRowContext(ctx, `SELECT `+takeoverCols+` FROM takeover_jobs WHERE active = 1`))
}

// Get returns one job by id.
func (r TakeoverRepo) Get(ctx context.Context, id int64) (TakeoverJob, bool, error) {
	return r.scanJob(r.db.QueryRowContext(ctx, `SELECT `+takeoverCols+` FROM takeover_jobs WHERE id = ?`, id))
}

// Latest returns the most recently started job whatever state it is in, with
// its sealed columns opened exactly as Get opens them.
//
// It exists because Active cannot answer for a job that has ended, and a job
// that has ended is precisely when the wizard has the most to say: a failed
// take-over offers "Put back what you had" and "Try again" from its own
// status, and that has to survive a daemon restart, not only a browser
// reload. id descending breaks a tie between two jobs started in the same
// second, which started_at's one-second resolution makes possible.
func (r TakeoverRepo) Latest(ctx context.Context) (TakeoverJob, bool, error) {
	return r.scanJob(r.db.QueryRowContext(ctx,
		`SELECT `+takeoverCols+` FROM takeover_jobs ORDER BY started_at DESC, id DESC LIMIT 1`))
}

// PutSnapshot stores (or replaces) the pre-reset export and backup of a job.
func (r TakeoverRepo) PutSnapshot(ctx context.Context, s TakeoverSnapshot) error {
	exportEnc, err := r.sealSnapshot(s.JobID, "export_enc", s.Export)
	if err != nil {
		return err
	}
	// The backup is binary; base64 first so the sealed plaintext is text like
	// every other value the cipher handles.
	backupEnc, err := r.sealSnapshot(s.JobID, "backup_enc", base64.StdEncoding.EncodeToString(s.Backup))
	if err != nil {
		return err
	}
	_, err = r.db.ExecContext(ctx, `
INSERT INTO takeover_snapshots (job_id, router_backup, export_enc, backup_enc) VALUES (?, ?, ?, ?)
ON CONFLICT(job_id) DO UPDATE SET router_backup = excluded.router_backup,
    export_enc = excluded.export_enc, backup_enc = excluded.backup_enc`,
		s.JobID, s.RouterBackup, exportEnc, backupEnc)
	return err
}

// Snapshot returns a job's snapshot, if it has one.
func (r TakeoverRepo) Snapshot(ctx context.Context, jobID int64) (TakeoverSnapshot, bool, error) {
	s := TakeoverSnapshot{JobID: jobID}
	var exportEnc, backupEnc string
	err := r.db.QueryRowContext(ctx,
		`SELECT router_backup, export_enc, backup_enc FROM takeover_snapshots WHERE job_id = ?`, jobID).
		Scan(&s.RouterBackup, &exportEnc, &backupEnc)
	if errors.Is(err, sql.ErrNoRows) {
		return TakeoverSnapshot{}, false, nil
	}
	if err != nil {
		return TakeoverSnapshot{}, false, err
	}
	if s.Export, err = r.openSnapshot(jobID, "export_enc", exportEnc); err != nil {
		return TakeoverSnapshot{}, false, err
	}
	backup, err := r.openSnapshot(jobID, "backup_enc", backupEnc)
	if err != nil {
		return TakeoverSnapshot{}, false, err
	}
	if backup != "" {
		if s.Backup, err = base64.StdEncoding.DecodeString(backup); err != nil {
			return TakeoverSnapshot{}, false, fmt.Errorf("store: take-over backup of job %d: %w", jobID, err)
		}
	}
	return s, true, nil
}

// AppendMessage adds one progress message to a job's own list and returns the
// list as it now stands (P11). The element is already-encoded JSON: its shape
// is internal/takeover's Progress, which this package must not import, and
// which is also exactly what the API puts on the wire.
//
// Read-modify-write in one transaction rather than SQLite's json_insert: every
// other statement here is plain SQL, Open holds the database to one connection,
// and one goroutine at a time writes a take-over's progress. A column that
// cannot be decoded starts a fresh list rather than failing the step being
// recorded: this is a log the wizard replays, not the take-over itself.
func (r TakeoverRepo) AppendMessage(ctx context.Context, id int64, message json.RawMessage) (json.RawMessage, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	out, err := r.appendMessageInTx(ctx, tx, id, message)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	r.fireWriteHook()
	return out, nil
}

// appendMessageInTx is AppendMessage's read-modify-write inside the caller's
// transaction, so PutWithMessage can make one fact of a row and its message.
func (r TakeoverRepo) appendMessageInTx(ctx context.Context, tx *sql.Tx, id int64, message json.RawMessage) (json.RawMessage, error) {
	var raw string
	if err := tx.QueryRowContext(ctx,
		`SELECT messages FROM takeover_jobs WHERE id = ?`, id).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("store: take-over job %d not found", id)
		}
		return nil, err
	}
	var list []json.RawMessage
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &list); err != nil {
			list = nil
		}
	}
	list = append(list, message)
	out, err := json.Marshal(list)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE takeover_jobs SET messages = ? WHERE id = ?`, string(out), id); err != nil {
		return nil, err
	}
	return out, nil
}

// ResetMessages empties a job's progress list. One caller: a second preflight
// over a row a blocker stopped the first time — the wizard's "Check again" —
// which reads the router afresh and must not stack a second set of steps on.
func (r TakeoverRepo) ResetMessages(ctx context.Context, id int64) error {
	if _, err := r.db.ExecContext(ctx, `UPDATE takeover_jobs SET messages = '[]' WHERE id = ?`, id); err != nil {
		return err
	}
	r.fireWriteHook()
	return nil
}

func (r TakeoverRepo) sealJob(id int64, col, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	return r.cipher.SealAs("takeover:"+col+":"+itoa64(id), plain)
}

func (r TakeoverRepo) openJob(id int64, col, enc string) (string, error) {
	if enc == "" {
		return "", nil
	}
	return r.cipher.OpenAs("takeover:"+col+":"+itoa64(id), enc)
}

func (r TakeoverRepo) sealSnapshot(jobID int64, col, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	return r.cipher.SealAs("takeover_snapshots:"+col+":"+itoa64(jobID), plain)
}

func (r TakeoverRepo) openSnapshot(jobID int64, col, enc string) (string, error) {
	if enc == "" {
		return "", nil
	}
	return r.cipher.OpenAs("takeover_snapshots:"+col+":"+itoa64(jobID), enc)
}

func (r TakeoverRepo) scanJob(row *sql.Row) (TakeoverJob, bool, error) {
	var j TakeoverJob
	var started, updated int64
	var facts, intentEnc, renderedEnc, credsEnc, previousEnc, messages string
	// profile is read-only history: the column stays so no migration is
	// needed (spec D1), and nothing reads what it holds any more.
	var profile string
	err := row.Scan(&j.ID, &j.State, &j.Step, &started, &updated, &facts, &profile,
		&intentEnc, &renderedEnc, &credsEnc, &j.RouterBackup, &j.RouterHost, &j.RouterUser,
		&j.HostIP, &j.Gateway, &j.VersionID,
		&j.Error, &j.Classification, &j.User, &messages, &previousEnc, &j.PreviousHost, &j.Closed)
	if errors.Is(err, sql.ErrNoRows) {
		return TakeoverJob{}, false, nil
	}
	if err != nil {
		return TakeoverJob{}, false, err
	}
	j.StartedAt = time.Unix(started, 0).UTC()
	j.UpdatedAt = time.Unix(updated, 0).UTC()
	j.Facts = json.RawMessage(facts)
	j.Messages = json.RawMessage(messages)
	intent, err := r.openJob(j.ID, "intent_enc", intentEnc)
	if err != nil {
		return TakeoverJob{}, false, err
	}
	if intent != "" {
		j.Intent = json.RawMessage(intent)
	}
	rendered, err := r.openJob(j.ID, "rendered_enc", renderedEnc)
	if err != nil {
		return TakeoverJob{}, false, err
	}
	if rendered != "" {
		j.Rendered = json.RawMessage(rendered)
	}
	if j.Creds, err = r.openCreds(j.ID, "creds_enc", credsEnc); err != nil {
		return TakeoverJob{}, false, err
	}
	if j.Previous, err = r.openCreds(j.ID, "previous_creds_enc", previousEnc); err != nil {
		return TakeoverJob{}, false, err
	}
	return j, true, nil
}

func (r TakeoverRepo) openCreds(id int64, col, enc string) (TakeoverCreds, error) {
	var c TakeoverCreds
	plain, err := r.openJob(id, col, enc)
	if err != nil {
		return c, err
	}
	if plain == "" {
		return c, nil
	}
	if err := json.Unmarshal([]byte(plain), &c); err != nil {
		return TakeoverCreds{}, fmt.Errorf("store: take-over credentials (%s) of job %d: %w", col, id, err)
	}
	return c, nil
}

// takeoverErr turns the takeover_active index's own complaint into
// ErrTakeoverActive. The refusal is the database's, not a Go-side check
// repeating it: the index is the invariant, and a check in front of it could
// only ever go stale between the read and the write.
func takeoverErr(err error) error {
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed: takeover_jobs.active") {
		return ErrTakeoverActive
	}
	return err
}
