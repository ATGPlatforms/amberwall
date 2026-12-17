package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Version is one applied (or failed) configuration state. Exactly one row is
// current; failed and aborted rows never become current (spec §5).
type Version struct {
	ID       int64           `json:"id"`
	At       time.Time       `json:"at"`
	User     string          `json:"user"`
	Source   string          `json:"source"` // adopt|adopt-converge|import|network|rollback:<k>|reassert
	State    string          `json:"state"`  // applied|failed|aborted
	Guard    string          `json:"guard"`
	LiveHash string          `json:"liveHash"`
	Current  bool            `json:"current"`
	Summary  []string        `json:"summary"`
	Probe    json.RawMessage `json:"probe"`
	// Inputs are the render parameters Rendered was rendered with, less the
	// secrets (render.Inputs, M5b spec §6.1), as JSON in the clear. Empty is a
	// version saved before M5b.
	Inputs   json.RawMessage `json:"-"`
	Intent   json.RawMessage `json:"-"` // decrypted; never serialised into an API list
	Rendered json.RawMessage `json:"-"`
	Ops      json.RawMessage `json:"-"`
	Export   string          `json:"-"` // decrypted
}

// NewVersion is the input to Create.
type NewVersion struct {
	At                                   time.Time
	User, Source, State, Guard, LiveHash string
	Summary                              []string
	Intent, Rendered, Ops, Probe         []byte
	Inputs                               []byte // render.Inputs as JSON; nil records none
	Export                               string
}

// VersionsRepo is the append-only version history.
type VersionsRepo struct {
	db     *sql.DB
	cipher *Cipher
}

// ErrNotApplied is returned when a caller tries to make a failed or aborted
// version current.
var ErrNotApplied = errors.New("store: only an applied version can become current")

// ErrInvalidState is returned by Create when state is not one of the spec §5
// enum values (applied, failed, aborted).
var ErrInvalidState = errors.New("store: invalid version state")

// ErrInvalidSource is returned by Create when source is neither one of the
// spec §5 enum values (adopt, adopt-converge, import, network, protect,
// reassert, takeover, audit-fix) nor a rollback:<k> reference.
var ErrInvalidSource = errors.New("store: invalid version source")

// ErrInvalidGuard is returned by Create when guard is not one of the guards a
// version can have run under.
var ErrInvalidGuard = errors.New("store: invalid version guard")

// versionLabel is the AAD label of one sealed versions column, shared with the
// migration 0004 re-encrypt sweep.
func versionLabel(col, liveHash string) string { return "versions:" + col + ":" + liveHash }

func jsonOr(b []byte, def string) string {
	if len(b) == 0 {
		return def
	}
	return string(b)
}

// validVersionStates is the spec §5 state enum.
var validVersionStates = map[string]bool{"applied": true, "failed": true, "aborted": true}

// validVersionSources is the spec §5 source enum, minus the rollback:<k>
// pattern (checked separately since k varies). takeover and audit-fix are
// M2b's (decision P6); protect is M3a's, and migration 0005 widens the
// column's own CHECK to match. pause, resume and rules are M4a's, widened by
// migration 0010: the first two are the instant-apply path's own sources
// (M4a spec §4.2), and the third is an applied rules draft, whose source
// finishApply copies straight off the draft row. vpn is M4b's, widened by
// migration 0012: the parked enable/disable drafts and the instant peer
// applies, which record the same way. finish is M5b's, widened by migration
// 0013: the draft "Finish these changes" parks (M5b spec §6.5). Create
// refuses a source here before SQL ever sees it, so every one of them has to
// be widened in both places or in neither.
var validVersionSources = map[string]bool{
	"adopt": true, "adopt-converge": true, "import": true, "network": true,
	"protect": true, "reassert": true, "takeover": true, "audit-fix": true,
	"pause": true, "resume": true, "rules": true, "vpn": true, "finish": true,
}

// validVersionGuards mirrors the CHECK migration 0004 puts on the column. ""
// is a version that never opened a guard at all (an adoption); "reset" is the
// take-over, which no guard protected because the router was wiped (spec
// deviation 5).
var validVersionGuards = map[string]bool{
	"": true, "safe-mode": true, "scheduler": true, "none": true, "reset": true,
}

func validVersionSource(s string) bool {
	return validVersionSources[s] || strings.HasPrefix(s, "rollback:")
}

// Create inserts a version. It never marks it current — call SetCurrent.
// State and source are validated against the spec §5 enums before anything
// is written; the versions table's CHECK constraints enforce the same rule
// as defense in depth for any write that bypasses this method.
func (r VersionsRepo) Create(ctx context.Context, v NewVersion) (Version, error) {
	if !validVersionStates[v.State] {
		return Version{}, fmt.Errorf("%w: %q", ErrInvalidState, v.State)
	}
	if !validVersionSource(v.Source) {
		return Version{}, fmt.Errorf("%w: %q", ErrInvalidSource, v.Source)
	}
	if !validVersionGuards[v.Guard] {
		return Version{}, fmt.Errorf("%w: %q", ErrInvalidGuard, v.Guard)
	}
	// The sealed columns are bound to the column name plus the live hash: the
	// row id would be the better label but is not knowable here, because the
	// seal has to happen before the INSERT that allocates it, and a per-column
	// label already stops the swap the AAD exists to stop. Get opens with the
	// row's own live_hash.
	intentEnc, err := r.cipher.SealAs(versionLabel("intent_enc", v.LiveHash), string(v.Intent))
	if err != nil {
		return Version{}, err
	}
	// rendered and ops carry the same secrets intent does — a rendered
	// Object's Props and an op's Props hold the real value of every
	// write-only property (Wi-Fi passphrase, user passwords, WireGuard
	// private keys); only their render/describe text form masks that, not
	// the struct itself — so both are sealed exactly like intent.
	renderedEnc, err := r.cipher.SealAs(versionLabel("rendered_enc", v.LiveHash), jsonOr(v.Rendered, "{}"))
	if err != nil {
		return Version{}, err
	}
	opsEnc, err := r.cipher.SealAs(versionLabel("ops_enc", v.LiveHash), jsonOr(v.Ops, "[]"))
	if err != nil {
		return Version{}, err
	}
	exportEnc := ""
	if v.Export != "" {
		if exportEnc, err = r.cipher.SealAs(versionLabel("export_enc", v.LiveHash), v.Export); err != nil {
			return Version{}, err
		}
	}
	summary, err := json.Marshal(v.Summary)
	if err != nil {
		return Version{}, err
	}
	// inputs is not sealed: render.Inputs holds no secret, and '' is a
	// version that recorded none.
	res, err := r.db.ExecContext(ctx, `
INSERT INTO versions (at, user, source, state, guard, live_hash, summary, intent_enc, rendered_enc, export_enc, ops_enc, probe, inputs)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		v.At.Unix(), v.User, v.Source, v.State, v.Guard, v.LiveHash, string(summary),
		intentEnc, renderedEnc, exportEnc, opsEnc, jsonOr(v.Probe, "{}"), string(v.Inputs))
	if err != nil {
		return Version{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Version{}, err
	}
	out, _, err := r.Get(ctx, id)
	return out, err
}

// SetCurrent makes id the one current version, atomically.
func (r VersionsRepo) SetCurrent(ctx context.Context, id int64) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var state string
	if err := tx.QueryRowContext(ctx, `SELECT state FROM versions WHERE id = ?`, id).Scan(&state); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("store: version %d not found", id)
		}
		return err
	}
	if state != "applied" {
		return ErrNotApplied
	}
	if _, err := tx.ExecContext(ctx, `UPDATE versions SET is_current = 0 WHERE is_current = 1`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE versions SET is_current = 1 WHERE id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

const versionCols = `id, at, user, source, state, guard, live_hash, summary, probe, inputs, is_current`

func scanVersion(sc interface{ Scan(...any) error }) (Version, error) {
	var v Version
	var at int64
	var summary, probe, inputs string
	var current int
	if err := sc.Scan(&v.ID, &at, &v.User, &v.Source, &v.State, &v.Guard, &v.LiveHash, &summary, &probe, &inputs, &current); err != nil {
		return Version{}, err
	}
	v.At = time.Unix(at, 0).UTC()
	v.Current = current == 1
	v.Probe = json.RawMessage(probe)
	if inputs != "" {
		v.Inputs = json.RawMessage(inputs)
	}
	if err := json.Unmarshal([]byte(summary), &v.Summary); err != nil {
		return Version{}, err
	}
	return v, nil
}

// Get returns one version with its decrypted payloads.
func (r VersionsRepo) Get(ctx context.Context, id int64) (Version, bool, error) {
	v, err := scanVersion(r.db.QueryRowContext(ctx, `SELECT `+versionCols+` FROM versions WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Version{}, false, nil
	}
	if err != nil {
		return Version{}, false, err
	}
	var intentEnc, renderedEnc, exportEnc, opsEnc string
	if err := r.db.QueryRowContext(ctx,
		`SELECT intent_enc, rendered_enc, export_enc, ops_enc FROM versions WHERE id = ?`, id).
		Scan(&intentEnc, &renderedEnc, &exportEnc, &opsEnc); err != nil {
		return Version{}, false, err
	}
	plain, err := r.cipher.OpenAs(versionLabel("intent_enc", v.LiveHash), intentEnc)
	if err != nil {
		return Version{}, false, err
	}
	v.Intent = json.RawMessage(plain)
	renderedPlain, err := r.cipher.OpenAs(versionLabel("rendered_enc", v.LiveHash), renderedEnc)
	if err != nil {
		return Version{}, false, err
	}
	v.Rendered = json.RawMessage(renderedPlain)
	opsPlain, err := r.cipher.OpenAs(versionLabel("ops_enc", v.LiveHash), opsEnc)
	if err != nil {
		return Version{}, false, err
	}
	v.Ops = json.RawMessage(opsPlain)
	if exportEnc != "" {
		if v.Export, err = r.cipher.OpenAs(versionLabel("export_enc", v.LiveHash), exportEnc); err != nil {
			return Version{}, false, err
		}
	}
	return v, true, nil
}

// List returns up to limit versions, newest first, without the payloads.
func (r VersionsRepo) List(ctx context.Context, limit int) ([]Version, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := r.db.QueryContext(ctx, `SELECT `+versionCols+` FROM versions ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Version
	for rows.Next() {
		v, err := scanVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// PredecessorOf returns the newest version older than id, or 0 when there is
// none. A single MAX(id) query, not a bounded List scan (M4, whole-branch
// review): reconcile.Manager's own predecessorOf used to scan List(ctx, 500)
// for the same answer, which silently stopped finding a predecessor past the
// 500th version and let a version diff quietly degrade to the first-version
// "describe everything" path instead.
func (r VersionsRepo) PredecessorOf(ctx context.Context, id int64) (int64, error) {
	var pid sql.NullInt64
	if err := r.db.QueryRowContext(ctx, `SELECT MAX(id) FROM versions WHERE id < ?`, id).Scan(&pid); err != nil {
		return 0, err
	}
	return pid.Int64, nil // sql.NullInt64's zero value is already 0 when !Valid
}

// Current returns the current version, if there is one.
func (r VersionsRepo) Current(ctx context.Context) (Version, bool, error) {
	var id int64
	err := r.db.QueryRowContext(ctx, `SELECT id FROM versions WHERE is_current = 1`).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return Version{}, false, nil
	}
	if err != nil {
		return Version{}, false, err
	}
	return r.Get(ctx, id)
}
