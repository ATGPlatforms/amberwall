// Package store persists Amberwall's state in SQLite (WAL mode, pure-Go
// driver) and encrypts secrets at rest with the master key.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver (CGO-free)

	"github.com/ATGPlatforms/amberwall/internal/version"
)

// ErrNotFound is returned by a repo method whose row genuinely does not
// exist — never for a store fault — so a caller can tell the two apart with
// errors.Is instead of matching the error's text (P19).
var ErrNotFound = errors.New("store: not found")

// Store bundles the repositories over one SQLite database file.
type Store struct {
	db          *sql.DB
	dir         string
	Settings    SettingsRepo
	Users       UsersRepo
	Sessions    SessionsRepo
	Devices     DevicesRepo
	Groups      GroupsRepo
	Presence    PresenceRepo
	Metrics     MetricsRepo
	Events      EventsRepo
	Alarms      AlarmsRepo
	Audit       AuditRepo
	Versions    VersionsRepo
	Drafts      DraftsRepo
	Drift       DriftRepo
	Leftovers   LeftoversRepo
	Syslog      SyslogRepo
	Takeover    TakeoverRepo
	Hardening   HardeningRepo
	Feeds       FeedsRepo
	DNS         DNSRepo
	RouterLists RouterListsRepo
	ThreatHits  ThreatHitsRepo
	Usage       UsageRepo
	Pauses      PausesRepo
	VPNStatus   VPNStatusRepo
}

// OpenOption changes what Open may do (launch-safety spec O7).
type OpenOption func(*openOptions)

type openOptions struct {
	readOnly bool
}

// ReadOnly opens the store and writes nothing of Amberwall's own: no
// migration, no copy before one, no re-encryption, no repair of merged-device
// chains, no store.binary_version and no key check. It refuses a database
// with migrations pending, and one newer than this binary. `amberwalld
// backup` and `amberwalld router credentials` open the store with it,
// because both run beside a running server.
func ReadOnly() OpenOption {
	return func(o *openOptions) { o.readOnly = true }
}

// NewerDatabaseError is Open's refusal of a database that a newer Amberwall
// has migrated past what this binary knows (launch-safety spec O7). Have is
// the database's schema version, Know the newest this binary knows, and
// Binary the release that last opened the database, "" when none recorded
// one. Nothing is written before it is returned.
type NewerDatabaseError struct {
	Have, Know int
	Binary     string
}

func (e *NewerDatabaseError) Error() string {
	return fmt.Sprintf("store: the database is at schema version %d, newer than the %d this binary knows", e.Have, e.Know)
}

// PreMigrationCopyError is Open's refusal to migrate a database it could not
// copy first (launch-safety spec O7). Err is why the copy failed. Nothing is
// migrated.
type PreMigrationCopyError struct{ Err error }

func (e *PreMigrationCopyError) Error() string {
	return "store: the copy before migrating failed: " + e.Err.Error()
}

func (e *PreMigrationCopyError) Unwrap() error { return e.Err }

// ErrMigrationsPending is a ReadOnly Open's refusal of a database this binary
// would migrate: ReadOnly migrates nothing (launch-safety spec O7).
var ErrMigrationsPending = errors.New("store: the database has migrations pending, and a read-only open runs none")

// settingBinaryVersion records the release of Amberwall that last opened the
// database, so an older release's refusal can name it (launch-safety spec O7).
const settingBinaryVersion = "store.binary_version"

// Open opens (or creates) dir/amberwall.db in WAL mode, creating dir if
// needed, brings the database up to this binary's schema and wires the
// repositories. Before it migrates, it refuses a database newer than this
// binary and copies an older one into dir/backups (launch-safety spec O7).
// ReadOnly changes what it may do.
func Open(ctx context.Context, dir string, masterKey []byte, opts ...OpenOption) (*Store, error) {
	var o openOptions
	for _, opt := range opts {
		opt(&o)
	}
	path := filepath.Join(dir, "amberwall.db")
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	if o.readOnly {
		// A read-only open makes nothing, not even an empty database that a
		// later start would take for the household's.
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("store: there is no database in %s", dir)
		}
		// mode=ro has SQLite refuse every write. It would refuse the
		// journal-mode pragma too, on a database not in WAL mode, so that
		// pragma is left out: a WAL database stays one without it.
		dsn = "file:" + path + "?mode=ro&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	} else if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	c, err := NewCipher(masterKey)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// modernc/sqlite serialises writes anyway; one connection avoids
	// SQLITE_BUSY between our own goroutines.
	db.SetMaxOpenConns(1)
	if err := prepare(ctx, db, dir, c, o); err != nil {
		_ = db.Close()
		return nil, err
	}
	s := &Store{db: db, dir: dir}
	s.Settings = SettingsRepo{db: db, cipher: c}
	s.Users = UsersRepo{db: db, cipher: c}
	s.Sessions = SessionsRepo{db: db}
	s.Devices = DevicesRepo{db: db}
	s.Groups = GroupsRepo{db: db}
	s.Presence = PresenceRepo{db: db}
	s.Metrics = MetricsRepo{db: db}
	s.Events = EventsRepo{db: db}
	s.Alarms = AlarmsRepo{db: db}
	s.Audit = AuditRepo{db: db}
	s.Versions = VersionsRepo{db: db, cipher: c}
	s.Drafts = DraftsRepo{db: db, cipher: c}
	s.Drift = DriftRepo{db: db}
	s.Leftovers = LeftoversRepo{db: db}
	s.Syslog = SyslogRepo{db: db}
	s.Takeover = TakeoverRepo{db: db, cipher: c}
	s.Hardening = HardeningRepo{db: db}
	s.Feeds = FeedsRepo{db: db}
	s.DNS = DNSRepo{db: db}
	s.RouterLists = RouterListsRepo{db: db}
	s.ThreatHits = ThreatHitsRepo{db: db}
	s.Usage = UsageRepo{db: db}
	s.Pauses = PausesRepo{db: db}
	s.VPNStatus = VPNStatusRepo{db: db}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// prepare brings the database up to this binary's schema (launch-safety spec
// O7). A database newer than the binary is refused before anything is
// written, and so is a master key the database was not made with (O8). An
// older database is copied before it is migrated, and a read-only open takes
// only a database that needs nothing done.
func prepare(ctx context.Context, db *sql.DB, dir string, c *Cipher, o openOptions) error {
	have, err := schemaVersion(ctx, db)
	if err != nil {
		return err
	}
	know := len(migrations)
	if have > know {
		return &NewerDatabaseError{Have: have, Know: know, Binary: recordedBinary(ctx, db)}
	}
	if o.readOnly {
		if have < know {
			return ErrMigrationsPending
		}
		return nil
	}
	writeCheck, err := checkKey(ctx, db, c, have)
	if err != nil {
		return err
	}
	if have > 0 && have < know {
		if err := copyBeforeMigrating(ctx, db, dir, have, know); err != nil {
			return &PreMigrationCopyError{Err: err}
		}
	}
	if err := migrate(ctx, db); err != nil {
		return err
	}
	// The AAD-bound envelope needs the master key, so it cannot live in a
	// migration string (decision P16, Task 4). From now on a data change
	// written in Go goes behind a migration number instead, so that the copy
	// before migrating covers it (launch-safety spec O7).
	if err := reencryptV2(ctx, db, c); err != nil {
		return err
	}
	// A database written before Merge's chain guard can still hold
	// A2 -> A -> S, which Aliases cannot see past. Repair it before anything
	// reads an alias. Like reencryptV2 this cannot be a migration: a
	// migration is only a SQL string and this one has something to say.
	moved, unresolved, err := flattenMergeChains(ctx, db)
	if err != nil {
		return err
	}
	if moved > 0 {
		slog.Warn("flattened merged-device chains written before the guard existed",
			"rows", moved,
			"why", "a chain's deepest row was invisible to every pause, bedtime and rule scope")
	}
	if unresolved {
		slog.Warn("a merged-device chain was found and could not be resolved",
			"cause", "a cycle of merged_into rows, or a chain longer than one pass can walk",
			"why", "the rows are deliberately left untouched so the daemon can start",
			"effect", "those devices are invisible to every pause, bedtime and rule scope until it clears — a long chain clears on the next start, a cycle stays until somebody repairs it")
	}
	if writeCheck {
		if err := writeKeyCheck(ctx, db, c); err != nil {
			return err
		}
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		settingBinaryVersion, version.Version)
	return err
}

// schemaVersion reads the database's schema version, 0 for a new database,
// without creating schema_migrations: migrate creates it, and only when it is
// missing.
func schemaVersion(ctx context.Context, db *sql.DB) (int, error) {
	var tables int
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'`).Scan(&tables); err != nil {
		return 0, err
	}
	if tables == 0 {
		return 0, nil
	}
	var v int
	err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&v)
	return v, err
}

// recordedBinary is the release recorded in store.binary_version, or "" when
// there is none to read.
func recordedBinary(ctx context.Context, db *sql.DB) string {
	var v string
	_ = db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, settingBinaryVersion).Scan(&v)
	return v
}

func migrate(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx,
		`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		return err
	}
	var current int
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current); err != nil {
		return err
	}
	for i := current; i < len(migrations); i++ {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("store: migration %04d: %w", i+1, err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, i+1, time.Now().Unix()); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// boolInt converts a bool to SQLite's 0/1.
func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// nullInt64 converts *int64 to a driver-friendly value.
func nullInt64(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}
