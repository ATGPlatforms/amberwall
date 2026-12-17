package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestTakeoverJobRoundTripsEncrypted(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	job, err := st.Takeover.Put(ctx, TakeoverJob{
		State: "preflight", Step: "preflight", StartedAt: time.Now(), UpdatedAt: time.Now(),
		Facts:    []byte(`{"board":"hAP ax^3"}`),
		Intent:   []byte(`{"schemaVersion":2,"wifi":{"ssids":[{"passphrase":"hunter2"}]}}`),
		Rendered: []byte(`{"Objects":[]}`), HostIP: "10.73.31.204", User: "ajay",
	})
	if err != nil {
		t.Fatal(err)
	}
	if job.ID == 0 {
		t.Fatal("Put must return the row id")
	}
	got, ok, err := st.Takeover.Active(ctx)
	if err != nil || !ok {
		t.Fatalf("active = %v %v", ok, err)
	}
	if string(got.Intent) != string(job.Intent) {
		t.Error("the job's intent did not round trip")
	}
	if got.User != "ajay" || got.Step != "preflight" ||
		got.HostIP != "10.73.31.204" || string(got.Facts) != `{"board":"hAP ax^3"}` ||
		string(got.Rendered) != `{"Objects":[]}` {
		t.Errorf("job = %s/%s/%s, facts %s, rendered %s",
			got.User, got.Step, got.HostIP, got.Facts, got.Rendered)
	}
	// The profile column stays, read-only history (spec D1): Put binds the
	// empty value the column defaults to, and no reader carries it.
	var prof string
	if err := st.db.QueryRowContext(ctx, `SELECT profile FROM takeover_jobs WHERE id = ?`, job.ID).Scan(&prof); err != nil {
		t.Fatal(err)
	}
	if prof != "" {
		t.Errorf("profile column = %q, want the empty value Put binds", prof)
	}
	var enc string
	if err := st.db.QueryRowContext(ctx, `SELECT intent_enc FROM takeover_jobs WHERE id = ?`, job.ID).Scan(&enc); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(enc, "hunter2") {
		t.Fatal("the job's intent must be encrypted at rest")
	}
	// Get finds it by id too, not only through Active.
	byID, ok, err := st.Takeover.Get(ctx, job.ID)
	if err != nil || !ok || string(byID.Intent) != string(job.Intent) {
		t.Fatalf("Get(%d) = %v %v", job.ID, ok, err)
	}
	if _, ok, err := st.Takeover.Get(ctx, job.ID+1); err != nil || ok {
		t.Fatalf("Get of a job that does not exist = %v %v", ok, err)
	}
}

func TestTakeoverCredentialsAreSealedAndCleared(t *testing.T) {
	// The credentials a take-over generates are Amberwall's own secrets, and
	// they have to survive a restart between the reset and step 8 — otherwise
	// a resumed process cannot sign in as the service user and a healthy
	// router gets declared "partial" (spec §4, Persistence).
	ctx := context.Background()
	st := openStore(t)
	creds := TakeoverCreds{
		ServicePassword:  "the-service-password",
		AdminPassword:    "the-new-admin-password",
		SSHPrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nc2VjcmV0\n-----END OPENSSH PRIVATE KEY-----\n",
		SSHPublicKey:     "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA amberwall",
	}
	job, err := st.Takeover.Put(ctx, TakeoverJob{State: "reviewed", Step: "render",
		StartedAt: time.Now(), UpdatedAt: time.Now(), Creds: creds})
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := st.Takeover.Active(ctx)
	if err != nil || !ok {
		t.Fatalf("active = %v %v", ok, err)
	}
	if got.Creds != creds {
		t.Fatal("the credentials did not come back verbatim")
	}
	// Nowhere in the database, in clear, in any column of any table.
	dump, err := st.RawDumpForTest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"the-service-password", "the-new-admin-password", "c2VjcmV0"} {
		if strings.Contains(dump, secret) {
			t.Fatal("a generated credential is in the database in clear")
		}
	}
	// The column is bound to its own AAD label like every other sealed value,
	// so a ciphertext moved from versions.intent_enc would not open here.
	var enc string
	if err := st.db.QueryRowContext(ctx, `SELECT creds_enc FROM takeover_jobs WHERE id = ?`, job.ID).Scan(&enc); err != nil {
		t.Fatal(err)
	}
	c, err := NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.OpenAs("versions:intent_enc:h", enc); err == nil {
		t.Fatal("the credentials must be bound to their own column")
	}
	// A finished job holds none of them: step 8 has moved them into settings.
	job.Creds, job.State = TakeoverCreds{}, "done"
	if _, err := st.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	dump, err = st.RawDumpForTest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dump, "the-service-password") {
		t.Fatal("a finished job must not keep the credentials it handed over")
	}
	if !(TakeoverCreds{}).Empty() {
		t.Error("Empty must report a zero set, so the job can tell whether it has them")
	}
	if creds.Empty() {
		t.Error("a full set is not empty")
	}
	// An absent set is the empty column, not the ciphertext of an empty
	// struct: "this job has no credentials" is stated, not decrypted.
	if err := st.db.QueryRowContext(ctx, `SELECT creds_enc FROM takeover_jobs WHERE id = ?`, job.ID).Scan(&enc); err != nil {
		t.Fatal(err)
	}
	if enc != "" {
		t.Error("a job with no credentials must leave creds_enc empty")
	}
}

func TestPutWritesTheWholeRowSoCallersReadModifyWrite(t *testing.T) {
	// Put has no partial update: it writes every column from the struct it is
	// given. A caller that advances a job by reading it, changing one field
	// and writing it back keeps everything it did not touch; one that
	// constructs a fresh TakeoverJob with only an id and a state clears the
	// rest, credentials included. Both halves are pinned here, because the
	// second is a real operation — step 8 clears them once they are in
	// settings — and so is not something Put could refuse on the caller's
	// behalf.
	ctx := context.Background()
	st := openStore(t)
	creds := TakeoverCreds{
		ServicePassword:  "the-service-password",
		SSHPrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nc2VjcmV0\n-----END OPENSSH PRIVATE KEY-----\n",
	}
	job, err := st.Takeover.Put(ctx, TakeoverJob{State: "reviewed", Step: "render",
		StartedAt: time.Now(), Creds: creds, Intent: []byte(`{"schemaVersion":2}`)})
	if err != nil {
		t.Fatal(err)
	}
	// Read, modify, write.
	got, ok, err := st.Takeover.Active(ctx)
	if err != nil || !ok {
		t.Fatalf("active = %v %v", ok, err)
	}
	got.State, got.Step, got.VersionID = "running", "reset", 7
	if _, err := st.Takeover.Put(ctx, got); err != nil {
		t.Fatal(err)
	}
	after, ok, err := st.Takeover.Get(ctx, job.ID)
	if err != nil || !ok {
		t.Fatalf("get = %v %v", ok, err)
	}
	if after.Creds != creds {
		t.Error("a read-modify-write must keep the credentials the job already had")
	}
	// The version step 8 recorded round-trips: it is what stops a job resumed
	// at the audit recording a second one.
	if after.VersionID != 7 {
		t.Errorf("version id = %d, want the one the job recorded", after.VersionID)
	}
	if after.State != "running" || after.Step != "reset" ||
		string(after.Intent) != `{"schemaVersion":2}` {
		t.Errorf("job = %s/%s, intent %d bytes", after.State, after.Step, len(after.Intent))
	}
	// The other half: a partially built struct clears what it left out.
	// Plant a stale profile first: the column is read-only history (spec D1)
	// and the Go field is gone, so the only proof that Put's UPDATE still
	// rewrites it is that the empty value it binds lands over a non-empty one.
	if _, err := st.db.ExecContext(ctx, `UPDATE takeover_jobs SET profile = 'stale' WHERE id = ?`, job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Takeover.Put(ctx, TakeoverJob{ID: job.ID, State: "running", Step: "reset",
		StartedAt: after.StartedAt}); err != nil {
		t.Fatal(err)
	}
	cleared, ok, err := st.Takeover.Get(ctx, job.ID)
	if err != nil || !ok {
		t.Fatalf("get = %v %v", ok, err)
	}
	if !cleared.Creds.Empty() {
		t.Error("Put of a job with no credentials must clear the column, not merge with the row on disk")
	}
	// The profile column keeps its empty value on every write, so a column
	// check keeps its force now the struct field has gone.
	var prof string
	if err := st.db.QueryRowContext(ctx, `SELECT profile FROM takeover_jobs WHERE id = ?`, job.ID).Scan(&prof); err != nil {
		t.Fatal(err)
	}
	if prof != "" || len(cleared.Intent) != 0 || cleared.VersionID != 0 {
		t.Errorf("Put must write every column: profile %q, intent %d bytes, version %d",
			prof, len(cleared.Intent), cleared.VersionID)
	}
}

func TestOnlyOneTakeoverJobIsActive(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	first, err := st.Takeover.Put(ctx, TakeoverJob{State: "preflight", StartedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Takeover.Put(ctx, TakeoverJob{State: "preflight", StartedAt: time.Now()})
	if !errors.Is(err, ErrTakeoverActive) {
		t.Fatalf("a second active job = %v, want ErrTakeoverActive: the reset is not something to run twice at once", err)
	}
	first.State = "done"
	if _, err := st.Takeover.Put(ctx, first); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.Takeover.Active(ctx); ok {
		t.Error("a finished job is not active")
	}
	if _, err := st.Takeover.Put(ctx, TakeoverJob{State: "preflight", StartedAt: time.Now()}); err != nil {
		t.Errorf("a new job after the last one finished: %v", err)
	}
}

func TestLatestFindsAFinishedJob(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	if _, ok, err := st.Takeover.Latest(ctx); err != nil || ok {
		t.Fatalf("Latest of an empty table = %v %v, want no job and no error", ok, err)
	}
	start := time.Date(2026, 9, 4, 10, 15, 0, 0, time.UTC)
	// A take-over that failed. Its status has to stay reachable after the
	// daemon restarts: "Put back what you had" and "Try again" are offered
	// from a job that is, by then, no longer the active one.
	failed, err := st.Takeover.Put(ctx, TakeoverJob{
		State: "failed", Step: "verify", StartedAt: start, UpdatedAt: start,
		Facts:        []byte(`{"board":"hAP ax^3"}`),
		Intent:       []byte(`{"schemaVersion":2,"wifi":{"ssids":[{"passphrase":"hunter2"}]}}`),
		Creds:        TakeoverCreds{ServicePassword: "service-secret"},
		RouterBackup: "aw-before-20260904-101500", Classification: "partial", User: "ajay",
	})
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := st.Takeover.Latest(ctx)
	if err != nil || !ok {
		t.Fatalf("Latest = %v %v", ok, err)
	}
	if got.ID != failed.ID || got.State != "failed" || got.Step != "verify" {
		t.Errorf("job = %d/%s/%s", got.ID, got.State, got.Step)
	}
	// The sealed columns are opened exactly as Get opens them.
	if string(got.Intent) != string(failed.Intent) || got.Creds != failed.Creds {
		t.Error("Latest must open the sealed columns, or a resumed job cannot sign in")
	}
	if got.Classification != "partial" || got.RouterBackup != "aw-before-20260904-101500" {
		t.Errorf("job = %s/%s", got.Classification, got.RouterBackup)
	}
	// An older job never wins over a newer one, and a *newer* job wins even
	// while it is still running.
	older := failed
	older.ID = 0
	older.StartedAt = start.Add(-time.Hour)
	if _, err := st.Takeover.Put(ctx, older); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := st.Takeover.Latest(ctx); got.ID != failed.ID {
		t.Errorf("Latest = job %d, want the most recently started, %d", got.ID, failed.ID)
	}
	running, err := st.Takeover.Put(ctx, TakeoverJob{State: "running", Step: "reset",
		StartedAt: start.Add(time.Hour), UpdatedAt: start.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if got, _, _ := st.Takeover.Latest(ctx); got.ID != running.ID {
		t.Errorf("Latest = job %d, want the running one, %d", got.ID, running.ID)
	}
}

func TestTakeoverSnapshotIsEncrypted(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	job, err := st.Takeover.Put(ctx, TakeoverJob{State: "preflight", StartedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	want := TakeoverSnapshot{JobID: job.ID, RouterBackup: "aw-before-20260904-101500",
		Export: `/interface/wifi/security set passphrase="hunter2"`,
		Backup: []byte{0x00, 0x88, 0xff, 0x00}}
	if err := st.Takeover.PutSnapshot(ctx, want); err != nil {
		t.Fatal(err)
	}
	got, ok, err := st.Takeover.Snapshot(ctx, job.ID)
	if err != nil || !ok {
		t.Fatalf("snapshot = %v %v", ok, err)
	}
	if got.Export != want.Export || string(got.Backup) != string(want.Backup) ||
		got.RouterBackup != want.RouterBackup || got.JobID != want.JobID {
		t.Error("the snapshot did not round trip")
	}
	var e, b string
	if err := st.db.QueryRowContext(ctx, `SELECT export_enc, backup_enc FROM takeover_snapshots WHERE job_id = ?`, job.ID).Scan(&e, &b); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(e, "hunter2") || strings.Contains(b, "\x88") {
		t.Fatal("both snapshot files must be encrypted at rest")
	}
	if _, ok, err := st.Takeover.Snapshot(ctx, job.ID+1); err != nil || ok {
		t.Fatalf("a job with no snapshot = %v %v", ok, err)
	}
}

func TestAuditRowsReplaceWholesale(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	at := time.Now().Truncate(time.Second)
	rows := []AuditRow{
		{ID: "admin-disabled", Title: "The router's built-in admin account is switched off", Level: "pass", FixKind: "none"},
		{ID: "services-restricted", Title: "Only the services you need are on", Level: "fail",
			Reason: "ftp and telnet are reachable", FixKind: "apply"},
	}
	if _, checked, err := st.Hardening.List(ctx); err != nil || !checked.IsZero() {
		t.Fatalf("before any check ran: %v %v", checked, err)
	}
	if err := st.Hardening.Replace(ctx, at, rows); err != nil {
		t.Fatal(err)
	}
	got, checked, err := st.Hardening.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "admin-disabled" || got[1].FixKind != "apply" {
		t.Fatalf("rows = %+v", got)
	}
	if got[1].Reason != "ftp and telnet are reachable" || got[0].Title != rows[0].Title {
		t.Errorf("rows = %+v", got)
	}
	if !checked.Equal(at) {
		t.Errorf("checkedAt = %v, want %v", checked, at)
	}
	if err := st.Hardening.Replace(ctx, at.Add(time.Minute), rows[:1]); err != nil {
		t.Fatal(err)
	}
	if got, checked, _ := st.Hardening.List(ctx); len(got) != 1 || !checked.Equal(at.Add(time.Minute)) {
		t.Errorf("a replace must not leave the previous run's rows behind: %+v (checked %v)", got, checked)
	}
}

func TestVersionsAcceptTheTakeoverSourceAndResetGuard(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	for _, source := range []string{"takeover", "audit-fix"} {
		if _, err := st.Versions.Create(ctx, NewVersion{At: time.Now(), User: "ajay",
			Source: source, State: "applied", Guard: "reset", LiveHash: "h-" + source,
			Intent: []byte(`{"schemaVersion":2}`), Rendered: []byte(`{}`), Ops: []byte(`[]`)}); err != nil {
			t.Errorf("source %q: %v", source, err)
		}
	}
	if _, err := st.Versions.Create(ctx, NewVersion{At: time.Now(), Source: "made-up", State: "applied",
		LiveHash: "x", Intent: []byte(`{}`), Rendered: []byte(`{}`), Ops: []byte(`[]`)}); err == nil {
		t.Error("an unknown source must still be refused")
	}
	if _, err := st.Versions.Create(ctx, NewVersion{At: time.Now(), Source: "takeover", State: "applied",
		Guard: "made-up", LiveHash: "y", Intent: []byte(`{}`), Rendered: []byte(`{}`), Ops: []byte(`[]`)}); err == nil {
		t.Error("an unknown guard must be refused now that guard is constrained")
	}
	// Defense in depth: the CHECK holds for a write that bypasses the repo.
	if _, err := st.db.ExecContext(ctx, `INSERT INTO versions (at, source, state, guard, intent_enc, rendered_enc, ops_enc)
		VALUES (1, 'takeover', 'applied', 'made-up', '', '', '')`); err == nil {
		t.Error("the versions table must refuse an unknown guard at the database level")
	}
}

// seededV3 is what seedV3 wrote, so the assertions after the migration can
// compare against the plaintexts rather than re-deriving them.
type seededV3 struct {
	routerPassword, sshKey, pendingTOTP, channels string
	userTOTP                                      string
	draftIntent                                   string
	versionRows                                   []string // every non-encrypted column, joined
	versionIntents                                map[int64]string
	plainSettings                                 map[string]string
}

// seedV3 builds a database at schema version 3 — the shape M2a shipped, before
// migration 0004 existed — with a row in every table the migration touches and
// every secret sealed in the v1 (unlabelled) envelope. It applies migrations
// 0001..0003 by hand rather than using a fixture, so it keeps working
// unchanged as later migrations are appended.
func seedV3(t *testing.T, dir string) seededV3 {
	t.Helper()
	ctx := context.Background()
	dsn := "file:" + filepath.Join(dir, "amberwall.db") +
		"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	seed, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	seed.SetMaxOpenConns(1)
	if _, err := seed.ExecContext(ctx,
		`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ { // migrations 0001, 0002, 0003 — a v3 database
		if _, err := seed.ExecContext(ctx, migrations[i]); err != nil {
			t.Fatalf("seed migration %d: %v", i+1, err)
		}
		if _, err := seed.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, applied_at) VALUES (?, 1)`, i+1); err != nil {
			t.Fatal(err)
		}
	}
	c, err := NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	v1 := func(plain string) string { // the pre-0004 envelope: no version byte, no AAD
		t.Helper()
		enc, err := c.Seal(plain)
		if err != nil {
			t.Fatal(err)
		}
		return enc
	}
	out := seededV3{
		routerPassword: "hunter2",
		sshKey:         "-----BEGIN OPENSSH PRIVATE KEY-----\nc2VjcmV0\n-----END OPENSSH PRIVATE KEY-----\n",
		pendingTOTP:    "PENDINGTOTPSECRET",
		channels:       `[{"id":"ntfy","url":"https://ntfy.example/aw-topic"}]`,
		userTOTP:       "JBSWY3DPEHPK3PXP",
		draftIntent:    `{"schemaVersion":2,"wifi":{"ssids":[{"passphrase":"draft-passphrase"}]}}`,
		versionIntents: map[int64]string{},
		// A plain setting must survive the sweep untouched — including one
		// whose value is valid base64 and long enough to be a ciphertext, so
		// the sweep has to reject it on the AEAD tag rather than on its shape.
		plainSettings: map[string]string{
			"router.host": "192.168.88.1",
			"router.user": "YWRtaW5pc3RyYXRvci1hY2NvdW50LW5hbWUtaGVyZQ==",
		},
	}
	for k, v := range map[string]string{
		"router.password": v1(out.routerPassword),
		"router.ssh_key":  v1(out.sshKey),
		"totp.pending.1":  v1(out.pendingTOTP),
		"notify.channels": v1(out.channels),
		"router.host":     out.plainSettings["router.host"],
		"router.user":     out.plainSettings["router.user"],
	} {
		if _, err := seed.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?)`, k, v); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := seed.ExecContext(ctx,
		`INSERT INTO users (id, name, pw_hash, totp_secret_enc, role, created_at) VALUES (1, 'ajay', 'argon2id$x', ?, 'admin', 1)`,
		v1(out.userTOTP)); err != nil {
		t.Fatal(err)
	}
	// Three versions, two of which share a live_hash: the label is per-column
	// plus live_hash, which is not unique, so a sweep that wrote back by
	// live_hash instead of by id would copy one row's intent over the other's.
	type seedVersion struct {
		id                                    int64
		at                                    int64
		user, source, state, guard, liveHash  string
		summary, probe                        string
		intent, rendered, export, ops, isCurr string
	}
	for _, v := range []seedVersion{
		{1, 1000, "ajay", "adopt", "applied", "", "hash-a", `["adopted"]`, `{}`,
			`{"schemaVersion":2,"a":1}`, `{"Objects":[]}`, "/export of a", `[]`, "0"},
		{2, 2000, "ajay", "network", "applied", "safe-mode", "hash-b", `["changed Wi-Fi"]`, `{"ok":true}`,
			`{"schemaVersion":2,"b":2}`, `{"Objects":[1]}`, "", `[{"kind":"set"}]`, "0"},
		{3, 3000, "ajay", "reassert", "failed", "none", "hash-b", `["re-asserted"]`, `{}`,
			`{"schemaVersion":2,"c":3}`, `{"Objects":[2]}`, "/export of c", `[]`, "1"},
	} {
		export := ""
		if v.export != "" {
			export = v1(v.export)
		}
		if _, err := seed.ExecContext(ctx, `
INSERT INTO versions (id, at, user, source, state, guard, live_hash, summary, intent_enc, rendered_enc, export_enc, ops_enc, probe, is_current)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			v.id, v.at, v.user, v.source, v.state, v.guard, v.liveHash, v.summary,
			v1(v.intent), v1(v.rendered), export, v1(v.ops), v.probe, v.isCurr); err != nil {
			t.Fatal(err)
		}
		out.versionRows = append(out.versionRows, fmt.Sprintf("%d|%d|%s|%s|%s|%s|%s|%s|%s|%s",
			v.id, v.at, v.user, v.source, v.state, v.guard, v.liveHash, v.summary, v.probe, v.isCurr))
		out.versionIntents[v.id] = v.intent
	}
	if _, err := seed.ExecContext(ctx,
		`INSERT INTO drafts (id, at, user, source, base_version, intent_enc) VALUES (1, 4000, 'ajay', 'network', 3, ?)`,
		v1(out.draftIntent)); err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}
	return out
}

// versionRowsOf reads back the columns the rebuild has to preserve verbatim.
func versionRowsOf(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(),
		`SELECT id, at, user, source, state, guard, live_hash, summary, probe, is_current FROM versions ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id, at int64
		var user, source, state, guard, liveHash, summary, probe string
		var isCurrent int
		if err := rows.Scan(&id, &at, &user, &source, &state, &guard, &liveHash, &summary, &probe, &isCurrent); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%d|%d|%s|%s|%s|%s|%s|%s|%s|%d",
			id, at, user, source, state, guard, liveHash, summary, probe, isCurrent))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// storedEnvelope reports the envelope version byte of a stored ciphertext.
func storedEnvelope(t *testing.T, db *sql.DB, query string, args ...any) byte {
	t.Helper()
	var stored string
	if err := db.QueryRowContext(context.Background(), query, args...).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(stored)
	if err != nil || len(raw) == 0 {
		t.Fatalf("stored value is not base64: %v", err)
	}
	return raw[0]
}

func TestMigration0004ReEncryptsExistingSecrets(t *testing.T) {
	// A populated v3 data directory — every table migration 0004 touches has
	// rows, every secret in the pre-0004 envelope — must come out of Open with
	// every value still readable and every one of them re-sealed under its own
	// label.
	ctx := context.Background()
	dir := t.TempDir()
	want := seedV3(t, dir)

	st, err := Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatalf("Open on a populated v3 database: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var version int
	if err := st.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != len(migrations) {
		t.Fatalf("schema version after Open = %d, want %d", version, len(migrations))
	}
	for key, wantValue := range map[string]string{
		"router.password": want.routerPassword,
		"router.ssh_key":  want.sshKey,
		"totp.pending.1":  want.pendingTOTP,
		"notify.channels": want.channels,
	} {
		got, ok, err := st.Settings.GetSecret(ctx, key)
		if err != nil || !ok {
			t.Fatalf("after the migration, %s: ok=%v err=%v", key, ok, err)
		}
		if got != wantValue {
			t.Errorf("after the migration, %s did not come back as it went in", key)
		}
		if b := storedEnvelope(t, st.db, `SELECT value FROM settings WHERE key = ?`, key); b != CipherVersion {
			t.Errorf("%s is still in the v1 envelope (first byte %d)", key, b)
		}
	}
	for key, wantValue := range want.plainSettings {
		got, ok, err := st.Settings.Get(ctx, key)
		if err != nil || !ok || got != wantValue {
			t.Errorf("plain setting %s = %q %v %v, want %q untouched", key, got, ok, err, wantValue)
		}
	}
	secret, ok, err := st.Users.TOTPSecret(ctx, 1)
	if err != nil || !ok || secret != want.userTOTP {
		t.Errorf("the user's TOTP secret did not survive: ok=%v err=%v matched=%v", ok, err, secret == want.userTOTP)
	}
	if b := storedEnvelope(t, st.db, `SELECT totp_secret_enc FROM users WHERE id = 1`); b != CipherVersion {
		t.Errorf("users.totp_secret_enc is still in the v1 envelope (first byte %d)", b)
	}
	draft, ok, err := st.Drafts.Get(ctx)
	if err != nil || !ok || string(draft.Intent) != want.draftIntent {
		t.Errorf("the draft did not survive: ok=%v err=%v matched=%v", ok, err, string(draft.Intent) == want.draftIntent)
	}
	if b := storedEnvelope(t, st.db, `SELECT intent_enc FROM drafts WHERE id = 1`); b != CipherVersion {
		t.Errorf("drafts.intent_enc is still in the v1 envelope (first byte %d)", b)
	}
	for id, wantIntent := range want.versionIntents {
		v, ok, err := st.Versions.Get(ctx, id)
		if err != nil || !ok {
			t.Fatalf("version %d: ok=%v err=%v", id, ok, err)
		}
		if string(v.Intent) != wantIntent {
			t.Errorf("version %d came back with another row's intent", id)
		}
		for _, col := range []string{"intent_enc", "rendered_enc", "ops_enc"} {
			if b := storedEnvelope(t, st.db, `SELECT `+col+` FROM versions WHERE id = ?`, id); b != CipherVersion {
				t.Errorf("versions.%s of row %d is still in the v1 envelope (first byte %d)", col, id, b)
			}
		}
	}
	// An export carries every passphrase the router had, so the assertions
	// below report whether it matched, never what it held.
	if v, _, err := st.Versions.Get(ctx, 1); err != nil || v.Export != "/export of a" {
		t.Errorf("version 1 export did not survive: err=%v, matched=%v", err, v.Export == "/export of a")
	}
	if v, _, err := st.Versions.Get(ctx, 2); err != nil || v.Export != "" {
		t.Errorf("version 2 had no export and must still have none: %d bytes, err=%v", len(v.Export), err)
	}
}

func TestMigration0004RebuildsVersionsKeepingEveryRow(t *testing.T) {
	// The versions rebuild is the first migration in this codebase that drops
	// a table holding real data. Every row, every column and the one-current
	// invariant have to come out the other side.
	ctx := context.Background()
	dir := t.TempDir()
	want := seedV3(t, dir)

	st, err := Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatalf("Open on a populated v3 database: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	got := versionRowsOf(t, st.db)
	if len(got) != len(want.versionRows) {
		t.Fatalf("versions rows after the rebuild = %d, want %d", len(got), len(want.versionRows))
	}
	for i := range got {
		if got[i] != want.versionRows[i] {
			t.Errorf("versions row %d changed:\n got %s\nwant %s", i, got[i], want.versionRows[i])
		}
	}
	// The partial unique index came back with the table.
	if _, err := st.db.ExecContext(ctx,
		`UPDATE versions SET is_current = 1 WHERE id = 1`); err == nil {
		t.Error("the one-current index must be back after the rebuild")
	}
	// AUTOINCREMENT continues past the copied rows rather than restarting.
	v, err := st.Versions.Create(ctx, NewVersion{At: time.Now(), User: "ajay", Source: "takeover",
		State: "applied", Guard: "reset", LiveHash: "hash-d",
		Intent: []byte(`{"schemaVersion":2}`), Rendered: []byte(`{}`), Ops: []byte(`[]`)})
	if err != nil {
		t.Fatal(err)
	}
	if v.ID != 4 {
		t.Errorf("next version id = %d, want 4 (the rebuild must keep the sequence)", v.ID)
	}
	// The M2b tables are there.
	var tables int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN
		('takeover_jobs','takeover_snapshots','audit_items','audit_state')`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables != 4 {
		t.Errorf("M2b tables after the migration = %d, want 4", tables)
	}
}

func TestMigration0004SweepRunsOnceAndIsIdempotent(t *testing.T) {
	// The marker in settings is what stops the sweep re-running on every open;
	// re-opening must leave the already-migrated ciphertexts byte for byte.
	ctx := context.Background()
	dir := t.TempDir()
	seedV3(t, dir)
	st, err := Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	var first string
	if err := st.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'router.password'`).Scan(&first); err != nil {
		t.Fatal(err)
	}
	mark, ok, err := st.Settings.Get(ctx, settingCipherVersion)
	if err != nil || !ok || mark != "2" {
		t.Fatalf("cipher-version marker = %q %v %v", mark, ok, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	var second string
	if err := st2.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'router.password'`).Scan(&second); err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Error("the sweep re-ran on the second open instead of stopping at its marker")
	}
	if got, ok, err := st2.Settings.GetSecret(ctx, "router.password"); err != nil || !ok || got != "hunter2" {
		t.Errorf("after the second open: ok=%v err=%v matched=%v", ok, err, got == "hunter2")
	}
}

func TestGetSecretReportsADecryptFailure(t *testing.T) {
	// A value that does not decrypt is an error, not "unset": a caller that
	// only checked ok would treat a corrupt or mislabelled secret as missing
	// and, in the router password's case, quietly generate a new one.
	ctx := context.Background()
	st := openStore(t)
	if err := st.Settings.SetSecret(ctx, "router.password", "hunter2"); err != nil {
		t.Fatal(err)
	}
	var enc string
	if err := st.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'router.password'`).Scan(&enc); err != nil {
		t.Fatal(err)
	}
	// The same ciphertext under another key: the label no longer matches.
	if err := st.Settings.Set(ctx, "totp.pending.1", enc); err != nil {
		t.Fatal(err)
	}
	got, ok, err := st.Settings.GetSecret(ctx, "totp.pending.1")
	if err == nil {
		t.Fatal("a ciphertext moved to another settings key must report an error")
	}
	if got != "" || !ok {
		t.Errorf("a decrypt failure must report the row as present and empty: %d bytes, ok=%v", len(got), ok)
	}
}

// TestTakeoverPutWithMessageWritesRowAndMessageTogether (docs spec §6.4) pins
// the single write the take-over's steps go through: one call returns a row
// and a message list that agree, and a reader seeing one sees the other. The
// atomicity itself — that no intermediate state is ever visible — is pinned
// from the write hook by internal/takeover's seam test, and, for a split whose
// hook fires only at the end, by the rollback test below; this row pins the
// contract PutWithMessage's callers rely on.
func TestTakeoverPutWithMessageWritesRowAndMessageTogether(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	first := json.RawMessage(`{"jobId":1,"step":"preflight","status":"running","message":"looking"}`)
	job, messages, err := st.Takeover.PutWithMessage(ctx, TakeoverJob{
		State: "preflight", Step: "preflight", StartedAt: time.Now(), UpdatedAt: time.Now(),
	}, first)
	if err != nil {
		t.Fatal(err)
	}
	if job.ID == 0 {
		t.Fatal("PutWithMessage must return the row id")
	}
	// Stored as given: the caller marshals the message, before the insert
	// knows the id, and the store appends it verbatim.
	wantFirst := "[" + string(first) + "]"
	if string(messages) != wantFirst {
		t.Errorf("messages = %s, want %s", messages, wantFirst)
	}
	job.State = "restored"
	job.Step = "reset"
	second := json.RawMessage(`{"jobId":1,"step":"reset","status":"ok","message":"put back"}`)
	_, messages, err = st.Takeover.PutWithMessage(ctx, job, second)
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := st.Takeover.Get(ctx, job.ID)
	if err != nil || !ok {
		t.Fatalf("get = %v %v", ok, err)
	}
	if got.State != "restored" || got.Step != "reset" {
		t.Errorf("row = %s/%s, want restored/reset", got.State, got.Step)
	}
	var list []json.RawMessage
	if err := json.Unmarshal(got.Messages, &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || string(list[0]) != string(first) || string(list[1]) != string(second) {
		t.Errorf("stored messages = %s, want the first then the second", got.Messages)
	}
	if string(got.Messages) != string(messages) {
		t.Errorf("returned messages %s differ from the stored %s", messages, got.Messages)
	}
}

// TestTakeoverPutWithMessageRefusesAMissingRow pins the refusal the
// read-modify-write half owes: a caller holding a stale id must not get a
// green write that lands nowhere.
func TestTakeoverPutWithMessageRefusesAMissingRow(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	_, _, err := st.Takeover.PutWithMessage(ctx, TakeoverJob{
		ID: 999, State: "running", Step: "reset", StartedAt: time.Now(), UpdatedAt: time.Now(),
	}, json.RawMessage(`{}`))
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("err = %v, want job 999 not found", err)
	}
}

// TestTakeoverPutWithMessageRollsBackTheRowWhenTheMessageFails pins the
// one-transaction property at the store itself, without the write hook: a
// message that cannot be appended (invalid JSON makes the list's marshal
// fail inside appendMessageInTx) must leave the row exactly as it was. A
// PutWithMessage split into two transactions commits the row first (docs
// spec §6.4).
func TestTakeoverPutWithMessageRollsBackTheRowWhenTheMessageFails(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	job, err := st.Takeover.Put(ctx, TakeoverJob{
		State: "running", Step: "reset", StartedAt: time.Now(), UpdatedAt: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	job.State = "restored"
	if _, _, err := st.Takeover.PutWithMessage(ctx, job, json.RawMessage(`not json`)); err == nil {
		t.Fatal("an unencodable message must fail the write")
	}
	got, ok, err := st.Takeover.Get(ctx, job.ID)
	if err != nil || !ok {
		t.Fatalf("get = %v %v", ok, err)
	}
	if got.State != "running" {
		t.Errorf("row state = %q after a failed PutWithMessage, want running: the row committed without its message", got.State)
	}
}

// TestTakeoverResetMessagesFiresNoHookWhenTheWriteFails pins R14: WriteHook
// runs only after a write that succeeded, so a ResetMessages that fails (here,
// on a cancelled context) returns its error and leaves the hook unfired.
func TestTakeoverResetMessagesFiresNoHookWhenTheWriteFails(t *testing.T) {
	st := openStore(t)
	job, err := st.Takeover.Put(context.Background(), TakeoverJob{
		State: "running", Step: "preflight", StartedAt: time.Now(), UpdatedAt: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	fires := 0
	st.Takeover.WriteHook = func() { fires++ }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := st.Takeover.ResetMessages(ctx, job.ID); err == nil {
		t.Fatal("ResetMessages on a cancelled context must fail")
	}
	if fires != 0 {
		t.Errorf("WriteHook fired %d times after a failed ResetMessages, want 0", fires)
	}
}

// previousColumns reads the previous set's two columns as stored.
func previousColumns(t *testing.T, st *Store, id int64) (enc, host string) {
	t.Helper()
	if err := st.db.QueryRowContext(context.Background(),
		`SELECT previous_creds_enc, previous_host FROM takeover_jobs WHERE id = ?`, id).Scan(&enc, &host); err != nil {
		t.Fatal(err)
	}
	return enc, host
}

// snapshotTakeoverRows copies every take-over row as stored into want_rows,
// then runs edit to turn the copy into the rows the test expects.
func snapshotTakeoverRows(t *testing.T, st *Store, edit string) {
	t.Helper()
	if _, err := st.db.ExecContext(context.Background(),
		`DROP TABLE IF EXISTS want_rows; CREATE TABLE want_rows AS SELECT * FROM takeover_jobs; `+edit); err != nil {
		t.Fatal(err)
	}
}

// rowsUnlikeWant counts the rows that differ in any column between
// takeover_jobs and want_rows, either way round.
func rowsUnlikeWant(t *testing.T, st *Store) (n int) {
	t.Helper()
	if err := st.db.QueryRowContext(context.Background(), `SELECT
    (SELECT COUNT(*) FROM (SELECT * FROM takeover_jobs EXCEPT SELECT * FROM want_rows)) +
    (SELECT COUNT(*) FROM (SELECT * FROM want_rows EXCEPT SELECT * FROM takeover_jobs))`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestTakeoverPreviousCredentialsAreSealedAndCleared: the set a Try again
// signed in with must outlive a restart, so it is sealed like the new set,
// under its own column's label, by Put's insert and its update alike.
func TestTakeoverPreviousCredentialsAreSealedAndCleared(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	creds := TakeoverCreds{ServicePassword: "the-new-service-password", BackupPassword: "the-backup-password"}
	first := TakeoverCreds{ServicePassword: "the-first-service-password", SSHPrivateKeyPEM: "the-first-key"}
	previous := TakeoverCreds{ServicePassword: "the-old-service-password", AdminPassword: "the-old-admin-password",
		SSHPrivateKeyPEM: "the-old-key", SSHPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAB amberwall"}
	job, err := st.Takeover.Put(ctx, TakeoverJob{State: "reviewed", Step: "render", StartedAt: time.Now(),
		Creds: creds, Previous: first, PreviousHost: "192.168.88.1"})
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := st.Takeover.Get(ctx, job.ID)
	if err != nil || got.Previous != first || got.PreviousHost != "192.168.88.1" {
		t.Fatalf("the inserted previous set did not come back verbatim (host %q, %v)", got.PreviousHost, err)
	}
	got.Previous, got.PreviousHost = previous, "192.0.2.1"
	if _, err := st.Takeover.Put(ctx, got); err != nil {
		t.Fatal(err)
	}
	got, _, err = st.Takeover.Get(ctx, job.ID)
	if err != nil || got.Previous != previous || got.PreviousHost != "192.0.2.1" || got.Creds != creds {
		t.Fatalf("the updated previous set did not come back verbatim beside the new one (host %q, %v)", got.PreviousHost, err)
	}
	dump, err := st.RawDumpForTest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"the-old-service-password", "the-old-admin-password", "the-old-key", "the-first-key"} {
		if strings.Contains(dump, secret) {
			t.Fatal("a secret of the previous set is in the database in clear")
		}
	}
	enc, _ := previousColumns(t, st, job.ID)
	c, err := NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.OpenAs("takeover:previous_creds_enc:"+itoa64(job.ID), enc); err != nil {
		t.Fatalf("the previous set must open under its own label: %v", err)
	}
	if _, err := c.OpenAs("takeover:creds_enc:"+itoa64(job.ID), enc); err == nil {
		t.Fatal("the previous set must not open under the new set's label")
	}
	got.Previous, got.PreviousHost = TakeoverCreds{}, ""
	if _, err := st.Takeover.Put(ctx, got); err != nil {
		t.Fatal(err)
	}
	if enc, host := previousColumns(t, st, job.ID); enc != "" || host != "" {
		t.Errorf("a job with no previous set left a sealed value %v and host %q, want both columns empty", enc != "", host)
	}
}

// TestForgetPreviousTouchesNothingElse: the one targeted write empties the two
// previous-set columns of its row and changes nothing else, in any row.
func TestForgetPreviousTouchesNothingElse(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	if _, err := st.Takeover.Put(ctx, TakeoverJob{State: "failed", Step: "wait", StartedAt: time.Now().Add(-time.Hour),
		Previous: TakeoverCreds{SSHPrivateKeyPEM: "older-key"}, PreviousHost: "192.168.88.1"}); err != nil {
		t.Fatal(err)
	}
	job, err := st.Takeover.Put(ctx, TakeoverJob{State: "reviewed", Step: "render", StartedAt: time.Now(),
		Intent: []byte(`{"schemaVersion":2}`), Rendered: []byte(`{"Objects":[]}`),
		Creds:    TakeoverCreds{ServicePassword: "the-new-service-password", BackupPassword: "the-backup-password"},
		Previous: TakeoverCreds{SSHPrivateKeyPEM: "old-key"}, PreviousHost: "192.168.88.1", User: "ajay"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Takeover.AppendMessage(ctx, job.ID, json.RawMessage(`{"jobId":2,"step":"render","status":"ok"}`)); err != nil {
		t.Fatal(err)
	}
	snapshotTakeoverRows(t, st, `UPDATE want_rows SET previous_creds_enc = '', previous_host = '' WHERE id = `+itoa64(job.ID))
	if rowsUnlikeWant(t, st) == 0 {
		t.Fatal("the job must hold a previous set before ForgetPrevious")
	}
	fires := 0
	st.Takeover.WriteHook = func() { fires++ }
	if err := st.Takeover.ForgetPrevious(ctx, job.ID); err != nil {
		t.Fatal(err)
	}
	if n := rowsUnlikeWant(t, st); n != 0 || fires != 1 {
		t.Errorf("%d rows differ from the rows with only this job's previous set emptied (hook fired %d times, want once)", n, fires)
	}
}

// TestCloseFinishedClosesOnlyFinishedJobs: Disconnect closes every set-up that
// has ended, however it ended, none still going, and changes nothing else: a
// failed job's sealed set holds the only key to its downloadable copy.
func TestCloseFinishedClosesOnlyFinishedJobs(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	for i, state := range []string{"done", "failed", "restored", "abandoned", "preflight"} {
		if _, err := st.Takeover.Put(ctx, TakeoverJob{State: state, Step: "audit", StartedAt: time.Now().Add(time.Duration(i) * time.Minute),
			Creds: TakeoverCreds{ServicePassword: "the-service-password", BackupPassword: "the-backup-password"}}); err != nil {
			t.Fatal(err)
		}
	}
	snapshotTakeoverRows(t, st, `UPDATE want_rows SET closed = 1 WHERE state != 'preflight'`)
	fires := 0
	st.Takeover.WriteHook = func() { fires++ }
	if err := st.Takeover.CloseFinished(ctx); err != nil {
		t.Fatal(err)
	}
	if n := rowsUnlikeWant(t, st); n != 0 || fires != 1 {
		t.Errorf("%d rows differ from the rows with only the finished jobs closed (hook fired %d times, want once)", n, fires)
	}
	for id := int64(1); id <= 5; id++ {
		if job, _, err := st.Takeover.Get(ctx, id); err != nil || job.Closed != (job.State != "preflight") {
			t.Errorf("the %s job reads closed = %v (%v)", job.State, job.Closed, err)
		}
	}
}

// closedFailedJob is a failed job, read back after a Disconnect closed it.
func closedFailedJob(t *testing.T, st *Store) TakeoverJob {
	t.Helper()
	ctx := context.Background()
	job, err := st.Takeover.Put(ctx, TakeoverJob{State: "failed", Step: "verify", StartedAt: time.Now(), Classification: "unreachable"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Takeover.CloseFinished(ctx); err != nil {
		t.Fatal(err)
	}
	if job, _, err = st.Takeover.Get(ctx, job.ID); err != nil || !job.Closed {
		t.Fatalf("the failed job must be closed first (%v)", err)
	}
	return job
}

// TestPutLeavesAClosedFinishedJobClosed: Put never writes closed from the
// struct, so a Check again that read the job before a Disconnect closed it,
// and writes it back after, cannot reopen it.
func TestPutLeavesAClosedFinishedJobClosed(t *testing.T) {
	st := openStore(t)
	job := closedFailedJob(t, st)
	job.Closed, job.Classification = false, "partial" // the copy read before the close
	if _, err := st.Takeover.Put(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	if got, _, err := st.Takeover.Get(context.Background(), job.ID); err != nil || !got.Closed || got.Classification != "partial" {
		t.Fatalf("closed %v, classification %q (%v); want the row written and still closed", got.Closed, got.Classification, err)
	}
}

// TestPutOfAnUnfinishedJobOpensIt: a row written unfinished is open, whatever
// the struct says, so a Try again that claimed a job just before a Disconnect
// closed it leaves it open. Closed always means finished.
func TestPutOfAnUnfinishedJobOpensIt(t *testing.T) {
	st := openStore(t)
	job := closedFailedJob(t, st)
	job.State = "configured" // Try again's claim, from the closed copy
	if _, err := st.Takeover.Put(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	if got, _, err := st.Takeover.Get(context.Background(), job.ID); err != nil || got.Closed {
		t.Fatalf("an unfinished job must be open (%v)", err)
	}
}
