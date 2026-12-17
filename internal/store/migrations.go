package store

// migrations run in order, each inside its own transaction. Index i applies as
// version i+1. Never edit an applied migration — append a new one.
var migrations = []string{
	// 0001 — walking-skeleton tables (Task 1). Timestamps are Unix seconds.
	// devices carries three columns beyond master §8.7 (notify_presence,
	// presence_online_s, presence_offline_s): required by the M1 design §5
	// (per-device presence opt-in and windows), which the master table omits.
	`
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    pw_hash TEXT NOT NULL,
    totp_secret_enc TEXT,
    role TEXT NOT NULL DEFAULT 'admin',
    created_at INTEGER NOT NULL
);
CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mac TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL DEFAULT '',
    icon TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    -- group_id has no FK to groups (this table predates it by one
    -- migration, m1.md:295-297); integrity rests on GroupsRepo.Delete's
    -- manual detach (groups.go) instead, pinned by
    -- TestGroupsCRUDAndDeviceDetach in groups_test.go.
    group_id INTEGER,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    online INTEGER NOT NULL DEFAULT 0,
    randomized INTEGER NOT NULL DEFAULT 0,
    merged_into INTEGER,
    notes TEXT NOT NULL DEFAULT '',
    notify_presence INTEGER NOT NULL DEFAULT 0,
    presence_online_s INTEGER,
    presence_offline_s INTEGER
);
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    type TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE alarms (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,
    at INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'new',
    dedupe_key TEXT NOT NULL DEFAULT '',
    device_id INTEGER,
    payload TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX alarms_dedupe ON alarms (type, dedupe_key, state);
CREATE TABLE iface_metrics (
    ts INTEGER NOT NULL,
    iface TEXT NOT NULL,
    rx INTEGER NOT NULL,
    tx INTEGER NOT NULL,
    PRIMARY KEY (ts, iface)
);
`,
	// 0002 — full M1 schema (Task 3): groups (design §9.3), IP history,
	// presence, wifi state, router health, audit log.
	`
CREATE TABLE groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    icon TEXT NOT NULL DEFAULT ''
);
CREATE TABLE device_ips (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    valid_from INTEGER NOT NULL,
    valid_to INTEGER
);
CREATE INDEX device_ips_device ON device_ips (device_id, valid_from);
CREATE INDEX device_ips_open ON device_ips (ip) WHERE valid_to IS NULL;
CREATE TABLE presence_events (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    state TEXT NOT NULL,
    at INTEGER NOT NULL
);
CREATE INDEX presence_events_device ON presence_events (device_id, at DESC);
CREATE TABLE wifi_state (
    device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    ssid TEXT NOT NULL,
    iface TEXT NOT NULL,
    signal INTEGER NOT NULL,
    tx_rate TEXT NOT NULL,
    rx_rate TEXT NOT NULL,
    seen_at INTEGER NOT NULL
);
CREATE TABLE router_metrics (
    ts INTEGER PRIMARY KEY,
    cpu INTEGER NOT NULL,
    mem_free INTEGER NOT NULL,
    mem_total INTEGER NOT NULL,
    temp INTEGER
);
CREATE TABLE audit_log (
    at INTEGER NOT NULL,
    user TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL,
    from_ip TEXT NOT NULL
);
`,
	// 0003 — M2a reconcile engine: version history, the single draft, the drift
	// list with its ignores, and the raw syslog ring. Intent documents, live
	// exports, rendered sets and op logs are all stored encrypted (columns
	// named _enc): a rendered Object's Props and an op's Props carry the same
	// secrets intent does (Wi-Fi passphrase, user passwords, WireGuard
	// private keys) — only their render/describe text form masks a
	// write-only value, not the struct itself, and Task 6 marshals both
	// straight into NewVersion. versions_current is a partial unique index:
	// it lets any number of rows carry is_current = 0 but only one carry 1,
	// so "exactly one current version" is a database invariant rather than
	// an application convention. state and source are constrained by CHECK
	// to the spec §5 enums (source's rollback:<k> is matched with LIKE) as
	// defense in depth alongside VersionsRepo.Create's own validation — a
	// write that bypasses the repo (a bug, a manual fixup) still cannot
	// leave the table in a state the rest of the app doesn't understand.
	`
CREATE TABLE versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    user TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL CHECK (source IN ('adopt','adopt-converge','import','network','reassert') OR source LIKE 'rollback:%'),
    state TEXT NOT NULL CHECK (state IN ('applied','failed','aborted')),
    guard TEXT NOT NULL DEFAULT '',
    live_hash TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '[]',
    intent_enc TEXT NOT NULL,
    rendered_enc TEXT NOT NULL,
    export_enc TEXT NOT NULL DEFAULT '',
    ops_enc TEXT NOT NULL,
    probe TEXT NOT NULL DEFAULT '{}',
    is_current INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX versions_current ON versions (is_current) WHERE is_current = 1;
CREATE TABLE drafts (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    at INTEGER NOT NULL,
    user TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL,
    base_version INTEGER NOT NULL DEFAULT 0,
    intent_enc TEXT NOT NULL
);
CREATE TABLE drift_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    menu TEXT NOT NULL,
    kind TEXT NOT NULL,
    aw_key TEXT NOT NULL DEFAULT '',
    fingerprint TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '{}',
    ignored INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE drift_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    checked_at INTEGER NOT NULL,
    hash TEXT NOT NULL DEFAULT ''
);
CREATE TABLE drift_ignores (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    menu TEXT NOT NULL,
    aw_key TEXT NOT NULL DEFAULT '',
    fingerprint TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    at INTEGER NOT NULL
);
CREATE UNIQUE INDEX drift_ignores_target ON drift_ignores (menu, aw_key, fingerprint);
CREATE TABLE syslog_raw (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    facility INTEGER NOT NULL DEFAULT 0,
    severity INTEGER NOT NULL DEFAULT 0,
    host TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL
);
CREATE INDEX syslog_raw_at ON syslog_raw (at);
`,
	// 0004 — M2b take-over, audit and the AAD-bound settings cipher.
	//
	// takeover_jobs holds one row per take-over (spec §4). takeover_active is
	// a partial unique index over a constant: it lets any number of finished
	// jobs exist but only one unfinished one, so "at most one job is active"
	// is a database invariant rather than an application convention — the same
	// device the versions_current index uses.
	//
	// creds_enc holds the credentials the take-over *generated* — the service
	// password, the new admin password and the service user's private key.
	// They are Amberwall's own secrets, sealed exactly as router.password is,
	// because a server restarted between the reset and step 8 has to be able
	// to sign in as the service user and finish rather than declare a healthy
	// router "partial" (spec §4, Persistence). Step 8 moves them into settings
	// and the job's own completion clears the column.
	//
	// The admin password the *user* typed is deliberately not a column at all:
	// it lives only in the job's memory for the job's lifetime. The address it
	// was typed against is the opposite case and is router_host: a restored
	// router comes back on the address it had before Amberwall, and a job that
	// outlived the process that started it — or simply finished, which clears
	// the in-memory copy — has no other way to know where to look for it.
	//
	// version_id is the version step 8 recorded, and it is what makes step 8
	// resumable: Versions.Create always inserts, so a job resumed at the audit
	// would otherwise write a second version of the same take-over. It is
	// written only after RecordTakeover has returned successfully, which is
	// what makes it exact — "this job recorded that version, credentials and
	// settings and all" rather than "a version that looks like this one
	// exists".
	//
	// This migration has never shipped: it exists only on the M2b branch, so
	// columns are added to it in place rather than by a 0005 that would
	// migrate nothing on any real database.
	//
	// versions is rebuilt rather than altered because SQLite cannot change a
	// CHECK in place: source gains 'takeover' and 'audit-fix', and guard —
	// which had no constraint at all — gains one including 'reset', the value
	// the take-over version carries because no guard protected it (spec
	// deviation 5). The whole migration runs in one transaction (migrate opens
	// it), so a failure anywhere leaves the v3 table exactly as it was.
	//
	// Re-encrypting every sealed value into the v2 envelope is deliberately
	// NOT in this string: it needs the master key, which SQL does not have.
	// store.Open runs reencryptV2 immediately after migrate() returns and
	// records its own completion in settings under 'store.cipher_version'.
	// Doing it there rather than here keeps every migration a pure SQL
	// string, as all three before it are.
	`
CREATE TABLE takeover_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    state TEXT NOT NULL CHECK (state IN ('preflight','configured','reviewed','running','done','failed','restored','abandoned')),
    step TEXT NOT NULL DEFAULT '',
    started_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    facts TEXT NOT NULL DEFAULT '{}',
    profile TEXT NOT NULL DEFAULT '',
    intent_enc TEXT NOT NULL DEFAULT '',
    rendered_enc TEXT NOT NULL DEFAULT '',
    creds_enc TEXT NOT NULL DEFAULT '',
    router_backup TEXT NOT NULL DEFAULT '',
    router_host TEXT NOT NULL DEFAULT '',
    router_user TEXT NOT NULL DEFAULT '',
    host_ip TEXT NOT NULL DEFAULT '',
    gateway TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    classification TEXT NOT NULL DEFAULT '',
    user TEXT NOT NULL DEFAULT '',
    version_id INTEGER NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX takeover_active ON takeover_jobs (active) WHERE active = 1;
CREATE TABLE takeover_snapshots (
    job_id INTEGER PRIMARY KEY REFERENCES takeover_jobs(id) ON DELETE CASCADE,
    router_backup TEXT NOT NULL DEFAULT '',
    export_enc TEXT NOT NULL DEFAULT '',
    backup_enc TEXT NOT NULL DEFAULT ''
);
CREATE TABLE audit_items (
    id TEXT PRIMARY KEY,
    ord INTEGER NOT NULL DEFAULT 0,
    title TEXT NOT NULL,
    level TEXT NOT NULL CHECK (level IN ('pass','warn','fail')),
    reason TEXT NOT NULL DEFAULT '',
    fix_kind TEXT NOT NULL CHECK (fix_kind IN ('apply','maintenance','instruction','none')),
    instruction TEXT NOT NULL DEFAULT ''
);
CREATE TABLE audit_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    checked_at INTEGER NOT NULL
);
CREATE TABLE versions_new (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    user TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL CHECK (source IN ('adopt','adopt-converge','import','network','reassert','takeover','audit-fix') OR source LIKE 'rollback:%'),
    state TEXT NOT NULL CHECK (state IN ('applied','failed','aborted')),
    guard TEXT NOT NULL DEFAULT '' CHECK (guard IN ('','safe-mode','scheduler','none','reset')),
    live_hash TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '[]',
    intent_enc TEXT NOT NULL,
    rendered_enc TEXT NOT NULL,
    export_enc TEXT NOT NULL DEFAULT '',
    ops_enc TEXT NOT NULL,
    probe TEXT NOT NULL DEFAULT '{}',
    is_current INTEGER NOT NULL DEFAULT 0
);
INSERT INTO versions_new SELECT id, at, user, source, state, guard, live_hash, summary,
    intent_enc, rendered_enc, export_enc, ops_enc, probe, is_current FROM versions;
DROP INDEX versions_current;
DROP TABLE versions;
ALTER TABLE versions_new RENAME TO versions;
CREATE UNIQUE INDEX versions_current ON versions (is_current) WHERE is_current = 1;
`,
	// 0005 — M3a DNS protection and the per-client query log (spec §7).
	//
	// feeds holds one row per list Amberwall fetches on the host: the three
	// curated adlists, any custom ones a household added, and the two
	// DoH-resolver sources. entries/etag/last_modified are the fetcher's
	// bookkeeping; the file itself lives under <data>/feeds/<key>.txt, and
	// the row is what says whether that file is trustworthy.
	//
	// dns_queries keeps raw rows for the retention window (7 days by
	// default). id is INTEGER PRIMARY KEY, not AUTOINCREMENT, exactly as the
	// spec writes it: SQLite reuses a rowid only when the largest has been
	// deleted, and retention only ever deletes the oldest, so the "ids
	// increase with time" assumption the `before` cursor rests on holds. The
	// one writer that does delete the largest is DNSRepo.DeleteAll — the
	// switch going off — after which the table is empty and no cursor is
	// outstanding, so ids restarting at 1 costs at most a "Show more" held
	// across the switch re-showing the newest page.
	// device_id is nullable on purpose — an address nobody owns is kept as a
	// bare address rather than dropped (spec §6).
	//
	// dns_1h is the hourly rollup that outlives the raw rows. device_id 0
	// (not NULL) aggregates lookups from addresses no device owns, because it
	// is part of the primary key and SQLite would treat two NULLs as distinct.
	// Its primary key leads with device_id, so dns_1h_ts is what PruneRollups
	// deletes through rather than scanning the whole table every hour.
	//
	// device_ips_ip_from is OwnerOfIPAt's index. The existing device_ips_open
	// is partial (WHERE valid_to IS NULL) and cannot serve that query's
	// (valid_to IS NULL OR valid_to >= ?), so the attribution of every lookup
	// from an address the 30-second cache has not seen was a full scan of a
	// table nothing ever prunes. It belongs here rather than in a 0006 because
	// 0005 has not shipped.
	//
	// versions is rebuilt for the same reason 0004 rebuilt it — SQLite cannot
	// change a CHECK in place — to add 'protect' to source. PatchProtect
	// parks its draft with that source and finishApply copies a draft's
	// source into the version row, so without this the first Protect apply
	// would reach the router and then fail to record what it did.
	`
CREATE TABLE feeds (
    key TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('adlist','resolvers-v4','resolvers-v6')),
    url TEXT NOT NULL,
    last_fetch INTEGER,
    last_ok INTEGER,
    etag TEXT,
    last_modified TEXT,
    entries INTEGER NOT NULL DEFAULT 0,
    error TEXT
);
CREATE TABLE dns_queries (
    id INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    device_id INTEGER,
    client_ip TEXT NOT NULL,
    name TEXT NOT NULL,
    qtype TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('allowed','blocked','rewritten','local')),
    list_key TEXT,
    outcome TEXT CHECK (outcome IN ('resolved','no-record','failed'))
);
CREATE INDEX dns_queries_at ON dns_queries (at);
CREATE INDEX dns_queries_device_at ON dns_queries (device_id, at);
CREATE TABLE dns_1h (
    device_id INTEGER NOT NULL DEFAULT 0,
    ts INTEGER NOT NULL,
    name TEXT NOT NULL,
    count INTEGER NOT NULL,
    blocked INTEGER NOT NULL,
    PRIMARY KEY (device_id, ts, name)
);
CREATE INDEX dns_1h_ts ON dns_1h (ts);
CREATE INDEX device_ips_ip_from ON device_ips (ip, valid_from);
CREATE TABLE versions_new (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    user TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL CHECK (source IN ('adopt','adopt-converge','import','network','protect','reassert','takeover','audit-fix') OR source LIKE 'rollback:%'),
    state TEXT NOT NULL CHECK (state IN ('applied','failed','aborted')),
    guard TEXT NOT NULL DEFAULT '' CHECK (guard IN ('','safe-mode','scheduler','none','reset')),
    live_hash TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '[]',
    intent_enc TEXT NOT NULL,
    rendered_enc TEXT NOT NULL,
    export_enc TEXT NOT NULL DEFAULT '',
    ops_enc TEXT NOT NULL,
    probe TEXT NOT NULL DEFAULT '{}',
    is_current INTEGER NOT NULL DEFAULT 0
);
INSERT INTO versions_new SELECT id, at, user, source, state, guard, live_hash, summary,
    intent_enc, rendered_enc, export_enc, ops_enc, probe, is_current FROM versions;
DROP INDEX versions_current;
DROP TABLE versions;
ALTER TABLE versions_new RENAME TO versions;
CREATE UNIQUE INDEX versions_current ON versions (is_current) WHERE is_current = 1;
`,
	// 0006 — M3b threat feeds, the router's own list membership, and the hits
	// the firewall logs (spec §8).
	//
	// feeds is rebuilt the way 0004 and 0005 rebuilt versions, and for the
	// same reason: SQLite cannot change a CHECK in place, and the kind column
	// has to admit 'threat'. It carries no index and nothing references it,
	// so the rebuild is four statements. Every column is copied across by
	// name, because losing an etag or a last_modified would make every list
	// re-download its whole body on the next cycle, and losing an entries
	// count would make the Protect screen report a current list as one that
	// has never been fetched.
	//
	// router_lists is the sync's own record, one row per (menu, list): what
	// it wanted, what was there afterwards, how it got there and what went
	// wrong. It is derived state — the router is the truth and the next sync
	// converges — so it has no foreign key and no history.
	//
	// threat_hits.id is INTEGER PRIMARY KEY, not AUTOINCREMENT, exactly as
	// dns_queries is: SQLite reuses a rowid only when the largest has been
	// deleted, and retention only ever deletes the oldest, so the "ids
	// increase with time" assumption the `before` cursor rests on holds.
	// device_id is nullable on purpose — an inbound hit has no device, and an
	// address nobody owns is kept bare rather than dropped (spec §7).
	// dst_port and proto are nullable because a line RouterOS logged without
	// them is still a hit worth keeping.
	`
CREATE TABLE feeds_new (
    key TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('adlist','resolvers-v4','resolvers-v6','threat')),
    url TEXT NOT NULL,
    last_fetch INTEGER,
    last_ok INTEGER,
    etag TEXT,
    last_modified TEXT,
    entries INTEGER NOT NULL DEFAULT 0,
    error TEXT
);
INSERT INTO feeds_new (key, kind, url, last_fetch, last_ok, etag, last_modified, entries, error)
    SELECT key, kind, url, last_fetch, last_ok, etag, last_modified, entries, error FROM feeds;
DROP TABLE feeds;
ALTER TABLE feeds_new RENAME TO feeds;
CREATE TABLE router_lists (
    menu TEXT NOT NULL,
    list TEXT NOT NULL,
    wanted INTEGER NOT NULL DEFAULT 0,
    present INTEGER NOT NULL DEFAULT 0,
    last_sync INTEGER,
    last_ok INTEGER,
    method TEXT CHECK (method IN ('rest','import','none')),
    error TEXT,
    PRIMARY KEY (menu, list)
);
CREATE TABLE threat_hits (
    id INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    device_id INTEGER,
    kind TEXT NOT NULL CHECK (kind IN ('threat','portscan','bypass')),
    direction TEXT NOT NULL CHECK (direction IN ('in','out')),
    src TEXT NOT NULL,
    dst TEXT NOT NULL,
    dst_port INTEGER,
    proto TEXT,
    feed TEXT
);
CREATE INDEX threat_hits_at ON threat_hits (at);
CREATE INDEX threat_hits_device_at ON threat_hits (device_id, at);
`,
	// 0007 — M3c usage, destinations and the daemon's health (spec §8).
	//
	// usage_1m/1h/1d are per-device up/down bytes as the router counted them
	// (D3), keyed by the bucket's start: a UTC minute, a UTC hour, a LOCAL
	// midnight (D13, P3). device_id 0 is the bytes no device owned (D6), the
	// same convention dns_1h uses, so a whole-router total is one sum. The
	// primary key leads with device_id because every screen reads one
	// device; the _ts index is what the prunes delete through.
	//
	// dest_1h is one row per device, hour, far end, service port and
	// protocol. name is the label the answer cache put on the tuple at first
	// sighting (spec §6) and is '' rather than NULL so the grouping
	// COALESCE(NULLIF(name, ''), dst_ip) can lean on it. conns counts tuples
	// first seen under the key in the hour (P20).
	//
	// wan_1m is the WAN interface's own bytes per minute (P2): rx is the
	// household's download. Minutes, not hours, because a local midnight in a
	// half-hour timezone is not on a UTC hour.
	//
	// rollup_state is the scheduler's marks: `through` is the START of the
	// last period the named job folded (P6).
	//
	// router_lists gains the failure streak the Threats card never had (M3b's
	// handoff): failures since the last success, and when the streak began.
	// Both are maintained by RouterListsRepo.Upsert's own SQL (P9).
	`
CREATE TABLE usage_1m (
    device_id INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    up INTEGER NOT NULL,
    down INTEGER NOT NULL,
    PRIMARY KEY (device_id, ts)
);
CREATE INDEX usage_1m_ts ON usage_1m (ts);
CREATE TABLE usage_1h (
    device_id INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    up INTEGER NOT NULL,
    down INTEGER NOT NULL,
    PRIMARY KEY (device_id, ts)
);
CREATE INDEX usage_1h_ts ON usage_1h (ts);
CREATE TABLE usage_1d (
    device_id INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    up INTEGER NOT NULL,
    down INTEGER NOT NULL,
    PRIMARY KEY (device_id, ts)
);
CREATE INDEX usage_1d_ts ON usage_1d (ts);
CREATE TABLE dest_1h (
    device_id INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER NOT NULL,
    proto TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    up INTEGER NOT NULL,
    down INTEGER NOT NULL,
    conns INTEGER NOT NULL,
    PRIMARY KEY (device_id, ts, dst_ip, dst_port, proto)
);
CREATE INDEX dest_1h_ts ON dest_1h (ts);
CREATE TABLE wan_1m (
    ts INTEGER NOT NULL PRIMARY KEY,
    rx INTEGER NOT NULL,
    tx INTEGER NOT NULL
);
CREATE TABLE rollup_state (
    name TEXT NOT NULL PRIMARY KEY,
    through INTEGER NOT NULL
);
ALTER TABLE router_lists ADD COLUMN failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE router_lists ADD COLUMN failing_since INTEGER;
`,
	// 0008 — M3d: the take-over's progress list moves into the job row (P11).
	//
	// A JSON array of internal/takeover's Progress, in the order the steps
	// emitted them. Until now it lived only in the Job's memory, so a daemon
	// restarted mid-take-over answered GET /takeover with an empty list for a
	// job that was still findable and still recoverable (spec
	// §9 lists `messages` unconditionally). Plain text, not sealed, exactly
	// like takeover_jobs.error beside it: every message is either this
	// project's own words or a router line reconcile.MaskSecrets has been over.
	// NOT NULL DEFAULT '[]' so a row written before this migration reads as an
	// empty list rather than a null every reader would have to guard.
	`
ALTER TABLE takeover_jobs ADD COLUMN messages TEXT NOT NULL DEFAULT '[]';
`,
	// 0009 — M4a: the deadlines behind a pause (spec §6, §8).
	//
	// One row per paused subject, kind+key being the intent's own identity
	// for it: 'device' plus a devices[].key, or 'rule' plus a rules[].key.
	// The router carries the pause itself — a reject rule on the device's MAC
	// (comment=aw:pause:<key>), or a disabled filter rule (D8) — and a
	// deadline renders to nothing at all, so it is host state and belongs
	// here rather than in a document whose whole purpose is to be rendered
	// (master §5, D6).
	//
	// until is nullable because "until I say" is one of the four durations
	// (D13) and has no deadline; a NULL row is never returned by Due and is
	// cleared only by a human. at is when the pause was taken, which is what
	// the device page shows beside the deadline.
	//
	// Plain, not sealed: a pause row holds no secret, exactly like
	// rollup_state beside it.
	`
CREATE TABLE pauses (
    kind  TEXT    NOT NULL,           -- 'device' | 'rule'
    key   TEXT    NOT NULL,           -- the intent key
    until INTEGER,                    -- unix seconds; NULL = until I say
    at    INTEGER NOT NULL,           -- when the pause started
    PRIMARY KEY (kind, key)
);
`,
	// 0010 — M4a: 'pause', 'resume' and 'rules' join the version sources.
	//
	// The versions table is rebuilt the way 0004 and 0005 rebuilt it, and for
	// the same reason: SQLite cannot change a CHECK in place. 'pause' and
	// 'resume' are the instant-apply path's own sources (M4a spec §4.2 step
	// 5, which records the CHANGED document so the intent and the router
	// agree afterwards); 'rules' is what an applied rules draft records,
	// since finishApply copies the draft's source onto the version. Without
	// all three, recordVersion fails, finishApply demotes that to a warning,
	// and the version silently never becomes current — which is the exact
	// disagreement the instant path exists to prevent.
	//
	// Every column is copied across by name; the partial unique index is
	// dropped with the old table and recreated after the rename, exactly as
	// 0005 does, because an index is not carried by ALTER TABLE ... RENAME.
	`
CREATE TABLE versions_new (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    user TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL CHECK (source IN ('adopt','adopt-converge','import','network','protect','reassert','takeover','audit-fix','pause','resume','rules') OR source LIKE 'rollback:%'),
    state TEXT NOT NULL CHECK (state IN ('applied','failed','aborted')),
    guard TEXT NOT NULL DEFAULT '' CHECK (guard IN ('','safe-mode','scheduler','none','reset')),
    live_hash TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '[]',
    intent_enc TEXT NOT NULL,
    rendered_enc TEXT NOT NULL,
    export_enc TEXT NOT NULL DEFAULT '',
    ops_enc TEXT NOT NULL,
    probe TEXT NOT NULL DEFAULT '{}',
    is_current INTEGER NOT NULL DEFAULT 0
);
INSERT INTO versions_new SELECT id, at, user, source, state, guard, live_hash, summary,
    intent_enc, rendered_enc, export_enc, ops_enc, probe, is_current FROM versions;
DROP INDEX versions_current;
DROP TABLE versions;
ALTER TABLE versions_new RENAME TO versions;
CREATE UNIQUE INDEX versions_current ON versions (is_current) WHERE is_current = 1;
`,
	// 0011 — M4b: what the router last said about each WireGuard peer (spec §8).
	// Status only: the intent document remains the single source of truth for who
	// the peers are, so nothing here is configuration.
	`
CREATE TABLE vpn_peer_status (
  public_key       TEXT PRIMARY KEY,
  peer_key         TEXT NOT NULL,
  last_handshake   INTEGER NOT NULL DEFAULT 0,  -- unix seconds, 0 = never
  rx               INTEGER NOT NULL DEFAULT 0,
  tx               INTEGER NOT NULL DEFAULT 0,
  endpoint_address TEXT NOT NULL DEFAULT '',
  updated_at       INTEGER NOT NULL
);
`,
	// 0012 — M4b: 'vpn' joins the version sources.
	//
	// The versions table is rebuilt the way 0010 rebuilt it, and for the same
	// reason: SQLite cannot change a CHECK in place. 'vpn' is the source of
	// both the parked enable/disable drafts and the instant peer applies, and
	// finishApply copies it onto whatever those changes record. Without it,
	// recordVersion fails, finishApply demotes that to a warning, and the
	// version silently never becomes current — which is the exact
	// disagreement the instant path exists to prevent.
	//
	// Every column is copied across by name; the partial unique index is
	// dropped with the old table and recreated after the rename, exactly as
	// 0010 does, because an index is not carried by ALTER TABLE ... RENAME.
	`
CREATE TABLE versions_new (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    user TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL CHECK (source IN ('adopt','adopt-converge','import','network','protect','reassert','takeover','audit-fix','pause','resume','rules','vpn') OR source LIKE 'rollback:%'),
    state TEXT NOT NULL CHECK (state IN ('applied','failed','aborted')),
    guard TEXT NOT NULL DEFAULT '' CHECK (guard IN ('','safe-mode','scheduler','none','reset')),
    live_hash TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '[]',
    intent_enc TEXT NOT NULL,
    rendered_enc TEXT NOT NULL,
    export_enc TEXT NOT NULL DEFAULT '',
    ops_enc TEXT NOT NULL,
    probe TEXT NOT NULL DEFAULT '{}',
    is_current INTEGER NOT NULL DEFAULT 0
);
INSERT INTO versions_new SELECT id, at, user, source, state, guard, live_hash, summary,
    intent_enc, rendered_enc, export_enc, ops_enc, probe, is_current FROM versions;
DROP INDEX versions_current;
DROP TABLE versions;
ALTER TABLE versions_new RENAME TO versions;
CREATE UNIQUE INDEX versions_current ON versions (is_current) WHERE is_current = 1;
`,
	// 0013 — M5b: a version records the inputs it was rendered with, and
	// 'finish' joins the version sources.
	//
	// inputs is the JSON of render.Inputs: the parameters the version's
	// rendered set was rendered with, less the secrets (M5b spec §6.1). It is
	// in the clear because nothing in it is secret, and '' is a version saved
	// before this migration, which the leftovers pass reads as older. 'finish'
	// is the draft "Finish these changes" parks (spec §6.5); finishApply copies
	// it onto the version like every other draft's source.
	//
	// The versions table is rebuilt the way 0012 rebuilt it, and for the same
	// reason: SQLite cannot change a CHECK in place. The copy names its columns
	// on both sides, because the new table has one the old one lacks. The
	// partial unique index is dropped with the old table and recreated after
	// the rename, exactly as 0012 does.
	`
CREATE TABLE versions_new (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    user TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL CHECK (source IN ('adopt','adopt-converge','import','network','protect','reassert','takeover','audit-fix','pause','resume','rules','vpn','finish') OR source LIKE 'rollback:%'),
    state TEXT NOT NULL CHECK (state IN ('applied','failed','aborted')),
    guard TEXT NOT NULL DEFAULT '' CHECK (guard IN ('','safe-mode','scheduler','none','reset')),
    live_hash TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '[]',
    intent_enc TEXT NOT NULL,
    rendered_enc TEXT NOT NULL,
    export_enc TEXT NOT NULL DEFAULT '',
    ops_enc TEXT NOT NULL,
    probe TEXT NOT NULL DEFAULT '{}',
    inputs TEXT NOT NULL DEFAULT '',
    is_current INTEGER NOT NULL DEFAULT 0
);
INSERT INTO versions_new (id, at, user, source, state, guard, live_hash, summary,
    intent_enc, rendered_enc, export_enc, ops_enc, probe, is_current)
SELECT id, at, user, source, state, guard, live_hash, summary,
    intent_enc, rendered_enc, export_enc, ops_enc, probe, is_current FROM versions;
DROP INDEX versions_current;
DROP TABLE versions;
ALTER TABLE versions_new RENAME TO versions;
CREATE UNIQUE INDEX versions_current ON versions (is_current) WHERE is_current = 1;
`,
	// 0014 — M5b: the leftovers pass's findings (spec §6.3), the earlier
	// changes that never reached the router. They are stored beside the drift
	// report, and every check that runs the pass replaces them. ref is the
	// row's identity as the operation names it (aw:<key>, name:<name> or
	// singleton), and props is the operation's properties as JSON, less any
	// write-only one: the table is not sealed.
	`
CREATE TABLE leftovers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    menu TEXT NOT NULL,
    ref TEXT NOT NULL,
    op TEXT NOT NULL,
    props TEXT NOT NULL DEFAULT '{}',
    sentence TEXT NOT NULL DEFAULT ''
);
`,
	// 0015 — a take-over keeps the set a Try again signed in with, and a
	// finished job can be closed without being deleted. previous_creds_enc
	// holds that older set, sealed like creds_enc and under its own label;
	// previous_host is the address it last signed in at. closed marks a
	// set-up that has ended and been closed. The backfill closes only done
	// jobs, because a failed job may still be waiting for Try again.
	`
ALTER TABLE takeover_jobs ADD COLUMN previous_creds_enc TEXT NOT NULL DEFAULT '';
ALTER TABLE takeover_jobs ADD COLUMN previous_host TEXT NOT NULL DEFAULT '';
ALTER TABLE takeover_jobs ADD COLUMN closed INTEGER NOT NULL DEFAULT 0;
UPDATE takeover_jobs SET closed = 1 WHERE state = 'done' AND NOT EXISTS (SELECT 1 FROM settings WHERE key = 'router.managed');
`,
}
