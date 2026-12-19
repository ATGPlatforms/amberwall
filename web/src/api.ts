// Typed client for /api/v1. Status is never conveyed by colour alone in the
// UI, and primary labels avoid RouterOS jargon (master §10).

export type WAN = { state: "up" | "down" | "unknown"; interface: string; rxBps: number; txBps: number };
export type Health = { cpu: number; memFree: number; memTotal: number; uptimeSeconds: number; temperature: number | null } | null;
export type Status = {
  router: { configured: boolean; reachable: boolean; lastPollAt: string };
  wan: WAN;
  health: Health;
  devices: { online: number; total: number };
  alarms: { new: number };
  // The last day's own connections the router dropped (M3b, spec §11). It
  // rides on the status the Dashboard already reads, so the Protect tile's
  // second sentence needs no second route and no second poll.
  threats: { blockedLastDay: number; devicesLastDay: number };
  // M3c (spec §12): the five busiest devices right now and the day so far,
  // both as the router counted them (D3).
  usage: {
    topTalkers: { deviceId: number; name: string; upBps: number; downBps: number }[];
    today: { up: number; down: number; routerUp: number; routerDown: number };
  };
  // The daemon's own worst problem, or "" (spec §11, P13).
  amberwall: { problem: string };
};
export type Device = {
  id: number; mac: string; name: string; icon: string; vendor: string; hostname: string;
  groupId: number | null; firstSeen: string; lastSeen: string; online: boolean; randomized: boolean;
  mergedInto: number | null; notes: string; notifyPresence: boolean;
  presenceOnlineS: number | null; presenceOfflineS: number | null;
  // M4a (spec §9): the LIST carries this one field, so a paused device can
  // be marked without a request each. It is the one of the five with no
  // omitempty on the Go side (internal/api/devices.go:48), so it is the one
  // that is always there — a browser reads an absent boolean and an explicit
  // false identically, but only this one is promised.
  paused: boolean;
};
// DeviceSchedule is intent.Schedule on the wire: allowed windows per day,
// keyed by a day name or a range ("mon-fri", "sat-sun"), each "HH:MM-HH:MM",
// one window per day in Phase 1. The Bedtime card writes the two keys D12
// offers; the per-day form stays reachable through the YAML paste on Maintain.
//
// allow is nullable because intent.Schedule.Allow has no omitempty
// (internal/intent/doc.go:185-188): a schedule with no window on any day goes
// out as `"allow": null`, not as an absent key, so a reader has to handle the
// absent map and the null one. Both mean the same thing — no window is set —
// which windowOf reads as "may use the internet all day".
export type DeviceSchedule = { enabled: boolean; allow: Record<string, string[]> | null };
// DeviceControl is what GET /devices/{id} adds to the device it carries
// (spec §9) and GET /devices does not: whether the intent knows this MAC, the
// fixed address a rule scope gave it, when a pause ends — null both for an
// open-ended pause and for a device that is not paused — and its bedtime.
//
// The four are omitempty on the Go side (internal/api/devices.go:46-50) and
// are therefore ABSENT rather than false, empty or null when unset: a device
// the intent has never heard of has no `managed` key at all, and a device
// that is not paused has no `pausedUntil` — which
// internal/api/devices_test.go:492 pins. Optional rather than plain fields
// for the reason the TargetPatch comment below gives: a field the server may
// leave out is one a type must not promise, or a reader tests it `=== null`
// and reads a missing bedtime as one the device has.
export type DeviceControl = {
  managed?: boolean; reservedIp?: string; pausedUntil?: string | null; schedule?: DeviceSchedule | null;
};
export type DeviceDetail = {
  device: Device & DeviceControl;
  ips: { ip: string; validFrom: string; validTo: string | null }[];
  wifi: { ssid: string; iface: string; signal: number; txRate: string; rxRate: string; seenAt: string } | null;
  presence: { deviceId: number; state: string; at: string }[];
  // What the router stopped for this device in the last day (M3b, spec §11).
  // lastAt is Go's zero time until something is first blocked, which is what
  // "Nothing has been blocked for this device." is built from.
  threats: { blockedLastDay: number; bypassLastDay: number; lastAt: string };
  // M3c (spec §12). now is absent when the last poll is stale; lookupLogOff
  // is why a destination can be unnamed.
  usage: { now?: { upBps: number; downBps: number; at: string }; today: Totals; week: Totals; month: Totals; lookupLogOff: boolean };
  destinations: Destination[];
};
export type Totals = { up: number; down: number };
// One row of the device page's Destinations: exactly one of name and address
// is set (spec §6's grouping); port is the service port.
export type Destination = { name: string; address: string; port: number; proto: string; up: number; down: number; conns: number };
export type Group = { id: number; name: string; icon: string };
export type Alarm = { id: number; type: string; at: string; state: string; dedupeKey: string; deviceId: number | null; payload: Record<string, string> };
// url is write-only (a webhook secret): the server never returns it, so a
// Channel read from GET/POST/PATCH /notify/channels never carries one.
export type Channel = { id: number; name: string; url?: string; routing?: Record<string, string> };
export type RouterInfo = {
  configured: boolean; host: string; user: string; restFingerprint: string; sshFingerprint: string;
  reachable: boolean; lastPollAt: string;
  collectors: { name: string; state: string; lastSuccess: string; lastError: string }[];
  // Launch-safety spec T11: the Router screen's line for a router that runs a
  // RouterOS newer than any Amberwall has been tested with; absent otherwise.
  versionWarning?: string;
  // Any MikroTik spec D3: the board the router last named itself by, and
  // whether Amberwall has not been tested on it. Both omitempty on the Go
  // side (internal/api/status.go), so ABSENT rather than empty until the
  // engine has read them.
  board?: string;
  experimental?: boolean;
  // Each radio Amberwall sets up that last said it has failed, with the
  // router's reason ("" when it gave none). omitempty on the Go side, so
  // absent while every radio works.
  failedRadios?: { name: string; band: string; reason: string }[];
  health?: DaemonHealth;
  // M5c (spec §3.4): the last confirmed change of the router's web
  // certificate, absent until one is confirmed, and where the router's
  // identity stands.
  previousRestFingerprint?: string;
  restFingerprintChangedAt?: string;
  trust: TrustInfo;
  // Whether Amberwall looks after this router: the daemon's router.managed
  // flag, which a take-over, an adoption or an apply sets and Disconnect
  // clears (bench 2026-09-27 finding 35). The Router screen says which.
  managed: boolean;
  // Launch-safety spec O1: the router connected now is not the one Amberwall
  // set up, so Amberwall only reads from it. Always on the wire, as managed is.
  differentRouter: boolean;
  // The serial of the router Amberwall set up, for Maintain's frozen banner:
  // only while a different router is connected, and only when the router
  // Amberwall set up has a serial.
  setUpSerial?: string;
};
// TrustInfo is where the router's identity stands (M5c spec §3.4): ok, or
// unconfirmed with its cause (format.ts has the cause's sentence) and the
// fingerprint the router presented. checkedAt is the time of the latest
// check that concluded, in either state: the Router screen watches it move
// while a check runs on after Check again stopped waiting (ruling PW-48).
export type TrustInfo = { state: "ok" | "unconfirmed"; cause?: string; presented?: string; checkedAt?: string };
// TrustCheck is Check again's answer, POST /router/repin (M5c spec §3.6).
// matches: the router presents the pinned certificate. confirmed: it
// confirmed a new one over its secure shell, and Amberwall now trusts it.
// unconfirmed: it could not, and cause says why. busy: an apply or a
// take-over is running, or the router's connection is being changed.
// unreachable: the router's web service did not answer. checking: the check
// outlasted the 45 s Check again waits, and goes on (ruling PW-48).
export type TrustCheck = {
  state: "matches" | "confirmed" | "unconfirmed" | "busy" | "unreachable" | "checking";
  cause?: string;
};
// The daemon's own health (M3c spec §11, P13): GET /router's health block.
// syslog is null when the receiver is off.
export type DaemonHealth = {
  syslog: { accepted: number; droppedSource: number; droppedRate: number; droppedOversize: number; droppedGateway: number; lastLineAt: string } | null;
  lookups: { buffered: number; dropped: number };
  blocked: { buffered: number; dropped: number };
  usage: { buffered: number; dropped: number; connections: number; unreadable: number; intervalSeconds: number; lastPollAt: string; stale: boolean };
  rollups: { name: string; through: string; lastError: string }[];
  feeds: { total: number; freshLastDay: number; failing: string[] };
  lists: { menu: string; list: string; wanted: number; present: number; lastOk: string; failures: number; failingSince: string; error: string }[];
  problem: string;
};
// The six retentions, in days (spec §9).
export type RetentionSettings = {
  lookupsDays: number; lookupRollupsDays: number; usageMinutesDays: number;
  usageHoursDays: number; usageDaysDays: number; destinationsDays: number;
};
// The update check's one switch (M4b spec §9): off by default, and Amberwall
// never installs anything — it only reports that a newer RouterOS exists.
export type UpdatesSettings = { checkDaily: boolean };
export type User = { id: number; name: string; totpEnabled: boolean };

export type Version = {
  id: number; at: string; user: string; source: string; state: string;
  guard: string; liveHash: string; current: boolean; summary: string[]; probe: unknown;
};
export type PreviewLine = { text: string; detail: string; kind: string };
// One property moving from one value to another, for the review surface —
// reconcile's Change on the wire (spec §5.2). op is the index into lines of
// the set op the row belongs under, which is what lets a renderer hang rows
// beneath sentences instead of replacing them. from is ABSENT, not null,
// when the property did not previously exist (Go omitempty), which renders
// as an em dash. Every household-visible value here has already passed the
// derivation's two write-only/secret filters; nothing on this path re-checks
// them, because Diff produced these ops. cleared marks a property the
// change takes off the row altogether (M5b spec §3.2): to is then empty,
// and the op's sentence says the setting in words (§3.8).
export type PreviewChange = {
  op: number; menu: string; key: string; prop: string; from?: string; to: string; cleared?: boolean;
};
// FindingDevice is one device a finding names (M5c spec §4.5): connected
// there now, for the review to list under the finding's sentence. id is the
// device's own, for a link to its page; a device set up for remote access
// has none, and the server leaves it out.
export type FindingDevice = { id?: number; name: string };
// devices is absent when the finding names nobody (json omitempty).
export type Finding = { level: "fatal" | "risky"; rule: string; message: string; devices?: FindingDevice[] };
export type DriftItem = {
  menu: string; kind: string; key?: string;
  // name is the drifted row's own name when the menu identifies its rows by a
  // property rather than by an aw: key (a /ip/service row, a router account),
  // and absent otherwise (D24). The drift card shows the server's own sentence
  // (summary) rather than this; it is typed because it is part of the item's
  // shape, not because any screen here reads it.
  name?: string;
  fingerprint: string;
  live?: Record<string, string>; want?: Record<string, string>; ignored: boolean; summary?: string;
};
export type Ignore = { id: number; menu: string; key?: string; fingerprint: string; note: string };
// Leftover is one earlier change that never reached the router (M5b spec
// §6.3), in the review's own sentence. Its properties stay on the server: a
// cleared one is spelled there with a marker no household reads.
export type Leftover = { menu: string; ref: string; op: string; sentence: string };
// error is set only on the SSE "drift" event Run emits after a check that
// failed to complete (I6, whole-branch review): checkedAt/items/ignores/hash
// are then the unchanged, previously-stored report, never a synthetic clean
// one. GET /drift itself never sets it. leftovers is [] when there are
// none, never absent, and a failed check's event carries the stored list
// as it was (M5b spec §6.3).
export type DriftReport = {
  checkedAt: string; items: DriftItem[]; ignores: Ignore[]; hash: string; error?: string; leftovers: Leftover[];
};
export type Preview = {
  opCount: number; lines: PreviewLine[]; ops: string[]; changes: PreviewChange[]; findings: Finding[];
  guard: string; guardText: string; refused?: string; liveHash: string; drift: DriftItem[];
};
// AdoptResult is POST /router/adopt's answer. board is the board name the
// router Adopt read answered with (Any MikroTik spec D1): the part the
// document was fit against, and what the adopt audit line names.
export type AdoptResult = { managed: boolean; version: number; board?: string; preview?: Preview };
export type Draft = { at: string; user: string; source: string; baseVersion: number; intent: string };
// ApplyOutcome is what is known of the router after a change that did not
// work (internal/reconcile's Outcome). Only "put-back" says it was put back.
export type ApplyOutcome =
  "not-started" | "put-back" | "restarted" | "unconfirmed" | "scheduled" | "unprotected" | "release-failed" |
  "nothing-sent";
// restored marks the "apply" event that ends a list sync: it puts back the
// last apply's progress, and no change ended with it. openStream hands that
// event to onApplyRestored, never to onApply. outcome, words and restoreAt come
// on the events that end a change that did not work, and warnings on the last
// event of every change. words is the server's own sentence for the error,
// when it has one. draft marks every event of an apply of the change waiting
// for review.
export type ApplyProgress = {
  phase: string; index: number; total: number; op?: string; message?: string; restored?: boolean;
  outcome?: ApplyOutcome; words?: string; warnings?: ApplyWarning[]; restoreAt?: string; draft?: boolean;
};
// ApplyWarning is one thing a change has to tell the household that did not
// stop it (internal/reconcile's Warning): words is its sentence, and detail,
// when there is one, the error behind it, for Technical details.
export type ApplyWarning = { words: string; detail?: string };
export type ApplyResult = {
  ok: boolean; guard: string; ops: string[]; failedOp?: unknown; error?: string; words?: string; outcome?: ApplyOutcome;
  probe: { ok: boolean; checks: { name: string; ok: boolean; detail: string }[]; failed?: string };
  warnings?: ApplyWarning[]; restoreAt?: string;
};
export type ApplyState = { running: boolean; startedAt: string; version: number; progress: ApplyProgress; result?: ApplyResult };
// The Network screen's view and its four kinds of edit, matching
// internal/reconcile/manager_network.go's own types field for field. There is
// no PPPoE password here for the same reason there is none in WANView: it is
// write-only, and a field that does not exist cannot be shown by accident.
export type WANView = {
  interface: string; type: string; address: string; gateway: string; dns: string[];
  pppoeUser: string; ipv6: boolean; prefixDelegation: boolean;
};
export type NetworkSummary = {
  key: string; name: string; kind: string; subnet: string; gateway: string;
  rangeStart: string; rangeEnd: string; leaseTime: string; ports: string[]; mdnsRelay: boolean;
};
export type RadioSummary = {
  band: string; enabled: boolean; channelWidth: string; channel: string; txPower: string; country: string;
};
// PortChoice is one wired socket the router has; takenBy is the *name* of the
// network that already has it ("" when it is free). Structurally identical to
// forms/NetworkForm.tsx's own PortChoice, which is what lets the view's list
// go straight into that card — the form deliberately depends on nothing here.
export type PortChoice = { name: string; takenBy: string };
export type SSIDSummary = {
  key: string; name: string; security: string; network: string; networkKind: string;
  bands: string[]; hidden: boolean; clientIsolation: boolean; enabled: boolean; guest: boolean;
};
export type NetworkView = {
  wan: WANView;
  networks: NetworkSummary[];
  radios: RadioSummary[];
  ports: PortChoice[];
  ssids: SSIDSummary[];
  pending: boolean;
};
// Every field of every section is optional because only the ones that moved
// are ever sent: the server reads an absent field as "not touched" and a JSON
// null as the same thing (ruling R51), so a card omits what it did not change
// rather than sending it back. `key` and `band` are not edits — they name the
// row being edited.
export type WANPatch = {
  type?: string; address?: string; gateway?: string; dns?: string[];
  pppoeUser?: string; pppoePassword?: string; ipv6?: boolean; prefixDelegation?: boolean;
};
export type NetworkEdit = {
  key: string; name?: string; subnet?: string; gateway?: string; rangeStart?: string;
  rangeEnd?: string; leaseTime?: string; ports?: string[]; mdnsRelay?: boolean;
};
export type RadioPatch = {
  band: string; enabled?: boolean; channelWidth?: string; channel?: string; txPower?: string; country?: string;
};
export type SSIDPatch = {
  key: string; name?: string; passphrase?: string; security?: string; bands?: string[];
  hidden?: boolean; clientIsolation?: boolean; enabled?: boolean;
};
// A union rather than four optional keys: PATCH /network takes exactly one
// section per request (spec §7 — a patch carrying two has no honest error
// message when the second one is the invalid half), and this way a caller
// that tries to send two is refused by the compiler rather than the router.
export type NetworkPatch =
  | { wan: WANPatch }
  | { network: NetworkEdit }
  | { radio: RadioPatch }
  | { ssid: SSIDPatch };
export type SSIDShare = { key: string; name: string; security: string; hidden: boolean; passphrase: string; revealed: boolean };

// The Protect screen's view and its five kinds of edit, matching
// internal/reconcile/manager_protect.go's own types field for field.
// failing is true while the router's own log says its encrypted lookups are
// failing (D28) — the card says so while it is. lastFailure is the newest
// such line inside the hour, null when there is none: null is "nothing in
// the window", not "not failing yet". lookups is what a real lookup through
// the router said once failing is true: "answered" means the fallback to
// plain DNS still resolves names, "failed" a router that can't look names
// up, "unknown" one Amberwall could not tell, and "" a lookup never asked.
export type UpstreamView = {
  mode: string; provider: string; url: string; bootstrap: string[]; servers: string[];
  failing: boolean; lastFailure: string | null; lookups: "" | "answered" | "failed" | "unknown";
};
// routerNames and routerMatches are what the ROUTER says about its copy of a
// list, and are null when it could not be read — Amberwall shows, it never
// guesses (spec §12), so null and 0 are different things here.
export type AdlistView = {
  key: string; name: string; url: string; enabled: boolean; curated: boolean; description: string;
  // hostEntries is what Amberwall's copy holds; roughEntries is the
  // catalogue's own size, which stands in until a fetch has landed and is
  // what puts the word "about" on the screen (0 for a list somebody added).
  hostEntries: number; roughEntries: number;
  routerNames: number | null; routerMatches: number | null;
  // lastFetch is when a fetch was last attempted, lastOk when one last
  // succeeded; spec §12's sentence needs both.
  lastFetch: string; lastOk: string; error: string;
};
export type SwitchesView = { safeSearch: boolean; forceLocalDns: boolean; blockDnsBypass: boolean };
export type DomainView = { domain: string; includeSubdomains: boolean };
export type ResolversView = { v4Entries: number; v6Entries: number; lastFetch: string; error: string };
// pending is true while the size the router is running is not the one the
// next apply would write — including while nothing has been applied at all.
// It is what puts "after the next apply" on the card (D12).
export type CacheView = { kib: number; approximate: boolean; pending: boolean };
export type LogView = { enabled: boolean; retentionDays: number; storedRows: number };
// routerDrops is what the ROUTER's own counters say, and is null until
// something has actually read them — Amberwall shows, it never guesses, so
// null and 0 are different things here (spec §10).
export type RouterDropsView = { packets: number; since: string };
export type ThreatFeedView = {
  key: string; name: string; description: string; enabled: boolean;
  // entries is what Amberwall's own copy holds after parsing; rows is what
  // was actually sent to the router after aggregation, dedupe and the
  // budget; roughEntries is the catalogue's own size, which stands in until
  // a fetch has landed and is what puts the word "about" on the screen.
  entries: number; rows: number; roughEntries: number;
  lastFetch: string; error: string;
  cutShort: boolean; overBudget: boolean;
  onRouter: number | null; routerDrops: RouterDropsView | null;
};
// ListState is one owned address list as the last sync left it.
export type ListState = {
  menu: string; list: string; wanted: number; present: number;
  lastSync: string; lastOk: string; method: string; error: string;
};
export type ThreatsView = {
  feeds: ThreatFeedView[];
  budget: { used: number; max: number };
  logHits: boolean;
  portScanDetection: boolean;
  lists: ListState[];
  lastDay: { outbound: number; inbound: number; bypass: number; devices: number };
};
export type ProtectView = {
  upstream: UpstreamView;
  adlists: AdlistView[];
  switches: SwitchesView;
  blockedDomains: DomainView[];
  allowedDomains: DomainView[];
  resolvers: ResolversView;
  cache: CacheView;
  log: LogView;
  threats: ThreatsView;
  pending: boolean;
};
export type UpstreamPatch = { mode?: string; provider?: string; url?: string; bootstrap?: string[]; servers?: string[] };
export type AdlistPatch = { key?: string; enabled?: boolean; name?: string; url?: string; remove?: boolean };
export type SwitchesPatch = { safeSearch?: boolean; forceLocalDns?: boolean; blockDnsBypass?: boolean };
export type DomainPatch = { domain: string; includeSubdomains?: boolean; remove?: boolean };
// The Threats card's own section. A feed toggle names the one feed that
// moved, so the server rewrites only that row; the two switches are the
// host-facing extras the card carries (spec §9).
export type ThreatsPatch = {
  feeds?: { key: string; enabled: boolean }[];
  logHits?: boolean;
  portScanDetection?: boolean;
};
// A union, for the reason NetworkPatch is one: PATCH /protect takes exactly
// one section per request, so a caller that tries to send two is refused by
// the compiler rather than by the server.
export type ProtectPatch =
  | { upstream: UpstreamPatch }
  | { adlist: AdlistPatch }
  | { switches: SwitchesPatch }
  | { blockedDomain: DomainPatch }
  | { allowedDomain: DomainPatch }
  | { threats: ThreatsPatch };
// --- M4a: rules, pause and bedtime (spec §7, §9) ---

// The four target kinds the form offers (D15). The wire words are the
// intent's own — a household reads "an address" for `ip` and "a range of
// addresses" for `cidr`. `list` is deliberately absent: custom target lists
// are Phase 2 and nothing creates them. Both optionals are omitempty on the
// Go side, so they are ABSENT rather than false or empty when unset, which is
// why they are optional here and not merely falsy.
export type TargetPatch = { type: string; value: string; includeSubdomains?: boolean; protocol?: string };
// ScopePatch names the subject in the screen's own terms: a store id, which
// the manager resolves, promotes and (for a device or group scope) gives a
// fixed address to. Type "all" carries neither id.
export type ScopePatch = { type: string; deviceId?: number; groupId?: number };
export type RuleTimePatch = { days: string[]; from: string; to: string };
// RuleView is one rule as the Rules screen reads it, and it carries the rule
// TWICE on purpose. target, scope and schedule are household phrasing the
// server already built ("tiktok.com and everything under it", "the Kids
// group", "09:00 to 17:00, weekdays"), for DISPLAY only. targetRaw,
// scheduleRaw, scopeKind and scopeId are the same three in parts, so the edit
// form seeds itself instead of parsing that prose back into fields.
//
// The two raw shapes are intent.Target and intent.RuleSchedule on the wire,
// which is field for field what the patch sends — so an edit hands one
// straight back, and the types are the patch's own rather than a second pair
// that could drift from it. scheduleRaw is null when the rule has no times.
// scopeId is the STORE row behind the scope, which is what the form shows and
// what the household recognises (`key` is the only intent key on this wire),
// and is null when that row is gone. hits is null when the counters have
// never reported this rule (M3b's first minute after a restart), which is a
// different thing from a rule that matched nothing — and reachesNobody is
// that same distinction on the other side: true when the rule's scope would
// render an EMPTY address list (a group no reserved device is filed under,
// or a device with no reservation), so the rule is loaded and matches no
// packet at all (finding 23, reconcile's reachesNobody). "Matched 0 times"
// and "matches no device yet" are different sentences and only this field
// tells them apart. countable is false for a rule with no row the router
// counts on (finding 40i: an allow on a website name, or a block on a name
// for every device with no times, is a lookup row alone), whose hits can only
// ever be null or 0. Plain rather than optional: the Go side has no
// omitempty on either.
export type RuleView = {
  key: string; name: string; enabled: boolean; action: string;
  target: string; scope: string; schedule: string;
  targetRaw: TargetPatch; scheduleRaw: RuleTimePatch | null;
  scopeKind: string; scopeId: number | null;
  hits: number | null; paused: boolean; pausedUntil: string | null; reachesNobody: boolean;
  countable: boolean;
};
export type RulesView = { rules: RuleView[]; pending: boolean };
// Every field is optional because only the ones that moved are ever sent, as
// on Network and Protect: an absent field is "not touched". A schedule is the
// one that has to be PRESENT to say something — RulePatch.Schedule is a
// pointer on the server, so a JSON null and an absent key decode to the same
// nil there and both read as "not touched". A rule's times are cleared by an
// empty window ({days: [], from: "", to: ""}), which is what the form sends
// when a household picks "at any time" (spec §4.1, reconcile's
// applyRulePatch), and the type has no place for a null because none is ever
// sent.
export type RulePatch = {
  key?: string; name?: string; enabled?: boolean; action?: string;
  target?: TargetPatch; scope?: ScopePatch; schedule?: RuleTimePatch; remove?: boolean;
};
// What every writing rules route answers: the parked draft, how many devices
// the scope gave a fixed address to (spec §5) — 0 whenever the patch scoped
// nothing new — and, from the M4a sweep, the one thing a save may have to warn
// about (decision 6): a domain target a blocklist already covers, which this
// rule makes reachable again for every device outside its scope. `warning` is
// absent, not empty, when there is nothing to say.
//
// nextJoin names the devices this save gave a BAND address to, because the
// router holds no lease for them yet: that address lands when the device next
// joins, and a household has to be told that nothing is on the router yet
// (D2, P4). Absent rather than empty when nobody is waiting, and every entry
// is a device name — the same label the device list shows, never "" (a device
// with no name at all is named by its key). PATCH /devices/{id}/schedule
// answers the same envelope and always reports 0: a bedtime allocates only
// when a rule scope already reaches the device
// (reconcile's allocateIfScoped), which is not a device the household is being
// asked about, so there is nothing for the card to say — and the Bedtime card
// never sets nextJoin either.
export type RulesResult = { draft: Draft; addressed: number; warning?: string; nextJoin?: string[] };

// RollbackResult is what POST /versions/{id}/rollback answers: the pending
// change it parked, and — since the M4a sweep (Task 8) — the one sentence the
// document being replayed has to say out loud beside it. A rollback restores a
// whole historical document, so a pause in it comes back with no end time
// behind it when the pauses table has nothing left to end it: a deadline lives
// there and never in the document, which is not something the parked draft's
// own diff can show. A pause with a deadline still ahead of it says nothing —
// that one ends by itself, and the server decides which is which (fix round
// 1). `warning` is absent, not empty, when there is nothing to say — the same
// shape RulesResult's is.
export type RollbackResult = { draft: Draft; warning?: string };

// A pause body carries EXACTLY ONE of the three (spec §9): a union, for the
// reason NetworkPatch is one — a caller that sends two is refused by the
// compiler rather than by the router, which answers 400 "say how long for".
export type PauseBody = { minutes: number } | { untilTomorrow: true } | { open: true };
// The four durations D13 fixes, in spec §10's order, written out rather than
// assembled from a duration a caller could leave at zero. Both screens that
// offer them — the Rules screen's per-rule pause and the device page's Pause
// card — read this one list, because a paused rule and a paused device mean
// the same thing to a household and two copies of a wire body is exactly how
// one screen ends up answering "say how long for" and the other not.
export const PAUSE_CHOICES: { id: string; label: string; body: PauseBody }[] = [
  { id: "m30", label: "30 minutes", body: { minutes: 30 } },
  { id: "h1", label: "1 hour", body: { minutes: 60 } },
  { id: "tomorrow", label: "Until tomorrow", body: { untilTomorrow: true } },
  { id: "open", label: "Until I say", body: { open: true } },
];
// SchedulePatch is one device's bedtime (D12): the two windows the intent's
// mon-fri and sat-sun keys already render. A window is "07:00-20:00", and ""
// means allow all day — the server deletes the key rather than storing a
// zero-length window, which intent.Validate would refuse anyway. Only the
// fields that moved are ever sent.
//
// The device is NOT one of them. internal/api/rules.go's scheduleFieldNames
// lists enabled, weekdays and weekends and answers 400 — there is no field
// called "deviceId" — to a body carrying anything else, because the route's
// own address is the identity and a body naming a second device cannot exist.
// The id therefore reaches patchDeviceSchedule and never a patch.
export type SchedulePatch = { enabled?: boolean; weekdays?: string; weekends?: string };
export type DNSQuery = {
  id: number; at: string; deviceId: number | null; deviceName: string; clientIp: string;
  name: string; qtype: string; verdict: string; listKey: string; listName: string; outcome: string;
};
export type DNSQueryPage = { items: DNSQuery[]; next: number };
// One row of GET /threats/hits: a connection the router dropped because it
// was aimed at a listed address. It carries the device's name as well as its
// id and the feed's name as well as its key, so the screen that lists them
// needs no second request to say who and which list.
export type ThreatHit = {
  id: number; at: string; deviceId: number | null; deviceName: string;
  kind: string; direction: string; src: string; dst: string;
  dstPort: number; proto: string; feed: string; feedName: string;
};
export type ThreatHitPage = { items: ThreatHit[]; next: number };
export type DNSSummary = {
  window: string; total: number; blocked: number;
  devices: { deviceId: number; name: string; total: number; blocked: number }[];
  topBlocked: { name: string; count: number; listKey: string }[];
};
// The payload of the "protect" SSE kind: internal/feeds' Summary.
export type ProtectSummary = {
  at: string;
  lists: { key: string; entries: number; lastFetch: string; error: string }[];
  threats: { key: string; entries: number; lastFetch: string; error: string }[];
  budget: { used: number; max: number };
  v4Entries: number;
  v6Entries: number;
};

// TakeoverHost is which side of the router Amberwall's computer is on, as the
// take-over's first look found it (internal/takeover's HostSide, launch-safety
// spec T0): side is "lan", "wan" or "routed", and "" when the router's
// answers didn't say. interface is the interface the address row that holds
// the computer names, by the name it has now; port is the port the computer
// is plugged into, when the router could tell (Any MikroTik spec D2) — a
// computer on the router's Wi-Fi, or one whose port a read failed to name,
// has none.
export type TakeoverHost = {
  side: string; subnet?: string; routerAddress?: string; upstreamSubnet?: string;
  interface?: string; port?: string; mac?: string; onWifi?: boolean; ssid?: string;
};

// TakeoverHardware is the router's own hardware, read at the look (Any
// MikroTik spec D1): the part the offered settings carry.
export type TakeoverHardware = {
  board?: string;
  ports?: string[];
  radios?: Record<string, { interface: string; band: string }>;
};

export type TakeoverPreflight = {
  // serial is the router's own serial number (omitempty on the Go side; a
  // CHR has none): the router ID Amberwall binds is made from it (O1).
  board: string; model: string; serial?: string; version: string; channel: string; deviceMode: string;
  // The router's own hardware, read at the look (Any MikroTik spec D1): the
  // part the offered settings carry.
  hardware?: TakeoverHardware;
  hostIp: string; managementFromWan: boolean; blocker?: string; blockerHelp?: string;
  // Where Amberwall's computer is (T0); whether the router's admin user was
  // already off before the take-over (T1); and the found card's lines, which
  // the server writes: notes, said muted, and warnings, said in the warning
  // style (T1).
  host?: TakeoverHost; adminOffBefore?: boolean; notes?: string[]; warnings?: string[];
  // The household's tick on the first screen: they understand this model is
  // untested and want the set-up anyway (Any MikroTik spec D3). It is kept
  // here, in the job's facts, so it belongs to this one look at the router:
  // a new take-over starts without it, and there is no store migration.
  untestedAccepted?: boolean;
  // The name the router answered to before Amberwall (omitempty on the Go
  // side, and blank when the router would not say). No screen shows it — a
  // restore is confirmed against it server-side — but this type claims to
  // match takeover.Preflight field for field, and a claim with a hole in it
  // is worth less than no claim.
  identity?: string;
  // Where the internet comes in, and each port's link (Any MikroTik spec
  // D2): read by the first screen; the screens come in Tasks 19-21.
  internet?: { port?: string; state: string; path?: string[] };
  links?: Record<string, boolean>;
};
// jobId is the take-over row the message belongs to (internal/takeover, P11).
// One SSE stream serves the whole daemon, so an event has to say which job it
// is about.
export type TakeoverProgress = { jobId: number; step: string; status: string; message?: string; classification?: string };
export type TakeoverStatus = {
  id: number; active: boolean; state: string; step: string; startedAt: string;
  facts?: TakeoverPreflight; intent?: string; error?: string; classification?: string;
  // This job's router is a model Amberwall has not been tested on (Any
  // MikroTik spec D3): the first screen warns and asks for the tick, and
  // every way on posts the acceptance first.
  untested?: boolean;
  messages: TakeoverProgress[]; needsPassword: boolean;
  // M5c spec §3.9: the first step's offer to restore the settings Amberwall
  // kept (only at "preflight", and never with a blocker), and what doesn't
  // fit this router in the settings the set-up holds (only at "configured").
  restore?: RestoreOffer; problems?: Problem[];
  // What the household should know about the settings, placed at a field's
  // path as a problem is, in every state; none of them refuses anything
  // (launch-safety spec T1's renumber warning).
  warnings?: Problem[];
  // Only on a take-over that is done: the before-Amberwall backup it left on
  // the router is locked with a password the server keeps, which
  // `docker exec amberwall /amberwalld router credentials` prints (launch-safety
  // spec T12, the Docker form since docs spec §6.7 N2).
  backupLocked?: boolean;
  // An out-of-date look (Any MikroTik spec D5): every step the job could still take is refused server-side; the wizard's Check again stops the set-up and returns to sign-in.
  factsOutOfDate?: boolean;
  // The set-up's progress shows the router has been cleared, by this attempt or an earlier one (A1): the server refuses the stop, so the steps before the reset say why instead of offering Stop this set-up.
  routerCleared?: boolean;
  // The reset cuts the computer running Amberwall off from the router by design: it was on the Wi-Fi the reset replaces, the settings move its network off its address, or another router on the internet cable uses the same range as the main network (P7). An unreachable ending's error is then the household's sentence, which the failure step shows in place of the reset-button words.
  cutOff?: boolean;
};
// RestoreOffer is the settings "Restore your saved settings" puts back: the
// version, when it was saved, and one sentence per thing the restore leaves
// out, because no field on the settings screen could clear it.
export type RestoreOffer = { version: number; savedAt: string; left?: string[] };
// warnings is the renumber warning again, for the review step to say above
// the confirmation phrase (launch-safety spec T1).
export type TakeoverReview = { dryRun: string; script: string; routerBackup: string; phrase: string; warnings?: string[] };

// AuditItem is spec §6's per-check result. The JSON keys are always present
// (internal/reconcile.AuditItem has no omitempty) except `instruction`, which
// this type leaves optional only because a passing/none-kind row's fixture is
// otherwise identical to the wire shape — every real response still sends it.
export type AuditItem = {
  id: string; title: string; level: string; reason: string; fixKind: string; instruction?: string;
};
// AuditReport is one run of the hardening audit: CheckedAt is Go's zero time
// ("0001-01-01T00:00:00Z") before the very first check has ever run. The four
// counts partition the items: notChecked is the warns the audit could not
// check, and warn is the rest of them.
export type AuditReport = {
  checkedAt: string; items: AuditItem[]; pass: number; warn: number; notChecked: number; fail: number; error?: string;
};
// AuditFixResult is POST /audit/fix/{id}'s answer: exactly one of draft
// (apply-kind, reviewed on Maintain), started (maintenance-kind, already
// under way) or text (instruction-kind, nothing changed) goes with `kind`.
export type AuditFixResult = { kind: string; draft?: Draft; started?: boolean; text?: string };

export class ApiError extends Error {
  status: number;
  // code is the machine-readable refusal the server sends beside a message
  // (D21 is the first: connect's 409 answers "not-set-up" when the router
  // holds none of Amberwall's own rows, where the same status also answers
  // "a connect or re-pin is already in progress"). Absent for every error
  // that is only a sentence.
  code?: string;
  // problems is every problem of a refusal (M5c spec §2.4): the settings
  // that break the rules, or that the router cannot be given, each with its
  // path and its sentence. message is only the first of them, so a screen
  // says them all through errMsg or placeRefusal (errMsg.ts). Empty for
  // every error that is only a sentence.
  problems: Problem[];
  // detail is the error behind the sentence, masked by the server, when
  // Amberwall could not reach the router, sign in to it or finish talking to
  // it (launch-safety spec T8). A screen shows it under "Technical details"
  // (technicalDetail, errMsg.ts). Absent for every other error.
  detail?: string;
  constructor(status: number, message: string, code?: string, problems: Problem[] = [], detail?: string) {
    super(message);
    this.status = status;
    this.code = code;
    this.problems = problems;
    this.detail = detail;
  }
}

function csrf(): string {
  const m = document.cookie.match(/(?:^|; )aw_csrf=([^;]*)/);
  return m ? decodeURIComponent(m[1]) : "";
}

async function req<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET") headers["X-CSRF-Token"] = csrf();
  const resp = await fetch("/api/v1" + path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!resp.ok) {
    let msg = resp.statusText;
    let code: string | undefined;
    let problems: Problem[] = [];
    let detail: string | undefined;
    try {
      const e = (await resp.json()) as { error?: string; code?: string; problems?: Problem[]; detail?: string };
      if (e.error) msg = e.error;
      code = e.code;
      if (Array.isArray(e.problems)) problems = e.problems;
      detail = e.detail;
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(resp.status, msg, code, problems, detail);
  }
  if (resp.status === 204) return undefined as T;
  return (await resp.json()) as T;
}

// --- M4b: the VPN (spec §10, §11) ---

// VPNPeer is one peer as the screen draws it (reconcile's PeerView, field for
// field). lastHandshake is omitempty on the Go side and ABSENT, not null,
// for a peer that has never handshaken — spec §11's three states hang on
// exactly that absence, which is why it is optional rather than nullable.
// createdAt is omitempty too: absent for a peer whose document gives no
// readable time (finding 37).
export type VPNPeer = {
  key: string; name: string; address: string; allowLan: boolean;
  lastHandshake?: string; rx: number; tx: number; statusAge: number;
  createdAt?: string;
};
// The screen's read model (reconcile's VPNView, field for field). natKind is
// the kind of NAT the router's internet address sits behind (launch-safety
// spec O6): "carrier" for carrier-grade NAT, "private" for an address behind
// another router or modem, and "" for a public address and for none found.
// carrierNatKnown says whether any address was found at all, so an unknown
// address is {"", false} — indistinguishable from a public one by natKind
// alone, and the reason the messages render only off natKind, never off
// carrierNatKnown. wanAddress is the address found, "" when none was; the
// private message names it.
export type VPNView = {
  enabled: boolean; endpointMode: string; endpointHost: string; listenPort: number;
  subnet: string; natKind: "carrier" | "private" | ""; carrierNatKnown: boolean; wanAddress: string;
  peers: VPNPeer[];
  // True while an enable draft is parked and the router still holds the VPN
  // off: the view reads the working document, but peer actions read the
  // current one, so the screen shows the pending change instead of an
  // "Add a device" every action would refuse.
  enablePending: boolean;
};
// PeerCreated is what POST /vpn/peers answers exactly once (spec §10):
// config carries the peer's private key and nothing anywhere stores it
// (decision 2). The screen holds the text in component state, clears it when
// the panel closes and on unmount, and never puts it in storage, a URL, a
// log or a global — the server sends it with Cache-Control: no-store, and
// the client must not undo that with a copy of its own.
export type PeerCreated = { key: string; name: string; config: string };

// --- M5c: settings that need attention (spec §2.5) ---

// Problem is one setting a rule finds fault with, as the server words it: the
// field, named by the keys on the way to it (devices[old-tv].notes), and the
// household sentence. A refusal's problems have the same shape (spec §2.4).
export type Problem = { path: string; message: string };
// Attention is GET /intent/attention: the settings in the current version
// that need attention, an empty list when none do.
export type Attention = { problems: Problem[] };
// IntentChoices is GET /intent/choices (spec §2.8): the time zones, the
// countries, and each band's channel centres (in MHz) and channel widths the
// selects offer, each one the router knows and the rules accept (PW-51). A
// document can hold a value that is not offered; a select keeps it on show.
// extraChannels is country, then band, to the centres that country adds
// (A3), which the rules accept in that country only.
// channelWidths is country, then band, then centre, to the widths that
// country allows on a channel that can't take all of its band's: on that
// channel the rules accept those alone, and on any other the band's.
export type IntentChoices = {
  timeZones: string[];
  countries: string[];
  channels: Record<string, number[]>;
  widths: Record<string, string[]>;
  extraChannels: Record<string, Record<string, number[]>>;
  channelWidths: Record<string, Record<string, Record<string, string[]>>>;
};

export const api = {
  // Unauthenticated (P16): the first-run gate reads this instead of probing
  // POST /auth/setup with empty credentials.
  authState: () => req<{ setupDone: boolean }>("GET", "/auth/state"),
  // S1: the first account needs the setup code Amberwall printed when it
  // started.
  setup: (username: string, password: string, setupCode: string) =>
    req<User>("POST", "/auth/setup", { username, password, setupCode }),
  login: (username: string, password: string, totp?: string) =>
    req<{ user: User }>("POST", "/auth/login", { username, password, totp }),
  logout: () => req<void>("POST", "/auth/logout"),
  me: () => req<User>("GET", "/auth/me"),
  status: () => req<Status>("GET", "/status"),
  devices: (query = "") => req<Device[]>("GET", "/devices" + query),
  device: (id: number) => req<DeviceDetail>("GET", `/devices/${id}`),
  patchDevice: (id: number, patch: Record<string, unknown>) => req<Device>("PATCH", `/devices/${id}`, patch),
  merge: (id: number, into: number) => req<Device>("POST", `/devices/${id}/merge`, { into }),
  unmerge: (id: number) => req<Device>("DELETE", `/devices/${id}/merge`),
  groups: () => req<Group[]>("GET", "/groups"),
  createGroup: (name: string, icon: string) => req<Group>("POST", "/groups", { name, icon }),
  deleteGroup: (id: number) => req<void>("DELETE", `/groups/${id}`),
  alarms: (query = "") => req<Alarm[]>("GET", "/alarms" + query),
  ack: (id: number) => req<Alarm>("POST", `/alarms/${id}/ack`),
  events: () => req<{ id: number; at: string; type: string; payload: unknown }[]>("GET", "/events"),
  channels: () => req<Channel[]>("GET", "/notify/channels"),
  createChannel: (c: Omit<Channel, "id">) => req<Channel>("POST", "/notify/channels", c),
  patchChannel: (id: number, patch: Partial<Channel>) => req<Channel>("PATCH", `/notify/channels/${id}`, patch),
  deleteChannel: (id: number) => req<void>("DELETE", `/notify/channels/${id}`),
  testChannel: (id: number) => req<void>("POST", `/notify/channels/${id}/test`),
  router: () => req<RouterInfo>("GET", "/router"),
  // confirmNotSetUp is D21's "Connect anyway": without it the server refuses
  // (409, code "not-set-up") a router carrying none of Amberwall's own rows,
  // rather than bootstrapping a router it has never set up. fingerprint is
  // the router's web certificate fingerprint as pasted, or "": the server
  // reads it, and uses it only to clear the key Amberwall left on a router
  // that takes only a key for Amberwall's account (409 "fingerprint-needed"
  // without it).
  connect: (host: string, username: string, password: string, fingerprint = "", confirmNotSetUp = false) =>
    req<RouterInfo>("POST", "/router/connect", { host, username, password, fingerprint, confirmNotSetUp }),
  // M5c (spec §3.6): the Router screen's Check again. The route keeps its
  // old name; it now checks, and never trusts what the router did not confirm.
  checkAgain: () => req<TrustCheck>("POST", "/router/repin"),
  // disconnect forgets the router in Amberwall (the router.* settings go, the
  // collectors stop). It does not undo anything on the router itself.
  disconnect: () => req<void>("DELETE", "/router"),
  users: () => req<User[]>("GET", "/users"),
  createUser: (username: string, password: string) => req<User>("POST", "/users", { username, password }),
  deleteUser: (id: number) => req<void>("DELETE", `/users/${id}`),
  changePassword: (oldPw: string, newPw: string) =>
    req<void>("POST", "/users/self/password", { old: oldPw, new: newPw }),
  totpSetup: () => req<{ secret: string; uri: string }>("POST", "/auth/totp/setup"),
  totpVerify: (code: string) => req<void>("POST", "/auth/totp/verify", { code }),
  totpDisable: (password: string) => req<void>("DELETE", "/auth/totp", { password }),
  adopt: (req_: { intent: string; hostIp: string; certName?: string; sshKeyFile?: string }) =>
    req<AdoptResult>("POST", "/router/adopt", req_),
  rendered: () => req<{ script: string }>("GET", "/router/rendered"),
  routerExport: (reveal = false) =>
    req<{ export: string; revealed: boolean }>("GET", "/router/export" + (reveal ? "?reveal=1" : "")),
  snapshotUrl: (which: "export" | "backup", job?: number) =>
    `/api/v1/takeover/snapshot/${which}?reveal=1` + (job !== undefined && job > 0 ? `&job=${job}` : ""),
  ssidShare: (key: string, reveal = false) =>
    req<SSIDShare>("GET", `/network/ssids/${key}/share` + (reveal ? "?reveal=1" : "")),
  // ?overrides=include asks for the pause and resume versions the list leaves
  // out by default (decision 1): every pause records a version and so does its
  // resume, and a week of school-night pauses buries the configuration changes
  // a household came to read. An override is still a real version — its diff
  // and its rollback work exactly as any other's — so this only ever decides
  // what is on screen. The CURRENT version is never hidden, whatever its
  // source (internal/api's hiddenOverride).
  versions: (overrides = false) => req<Version[]>("GET", "/versions" + (overrides ? "?overrides=include" : "")),
  version: (id: number) => req<Version>("GET", `/versions/${id}`),
  // versionIntentUrl is the "save a copy" download. It carries ?reveal=1 the
  // way snapshotUrl does, and for the same reason: the copy is the
  // household's own backup and has to re-import, so it needs the passphrases
  // the route now masks by default (ruling R57). A download link cannot run a
  // confirmed fetch first, so the confirmation lives on the click.
  versionIntentUrl: (id: number) => `/api/v1/versions/${id}/intent?reveal=1`,
  versionDiff: (id: number, against?: number) =>
    req<{ lines: PreviewLine[] }>("GET", `/versions/${id}/diff` + (against ? `?against=${against}` : "")),
  rollback: (id: number) => req<RollbackResult>("POST", `/versions/${id}/rollback`),
  draft: () => req<Draft>("GET", "/draft"),
  putDraft: (intent: string) => req<Draft>("PUT", "/draft", { intent }),
  deleteDraft: () => req<void>("DELETE", "/draft"),
  preview: () => req<Preview>("POST", "/draft/preview"),
  apply: (liveHash: string, force = false) => req<{ started: boolean }>("POST", "/draft/apply", { liveHash, force }),
  applyCurrent: () => req<ApplyState>("GET", "/apply/current"),
  attention: () => req<Attention>("GET", "/intent/attention"),
  intentChoices: () => req<IntentChoices>("GET", "/intent/choices"),
  network: () => req<NetworkView>("GET", "/network"),
  patchNetwork: (p: NetworkPatch) => req<Draft>("PATCH", "/network", p),
  protect: () => req<ProtectView>("GET", "/protect"),
  patchProtect: (p: ProtectPatch) => req<Draft>("PATCH", "/protect", p),
  patchProtectLog: (p: { enabled?: boolean; retentionDays?: number }) => req<LogView>("PATCH", "/protect/log", p),
  retention: () => req<RetentionSettings>("GET", "/settings/retention"),
  patchRetention: (p: Partial<RetentionSettings>) => req<RetentionSettings>("PATCH", "/settings/retention", p),
  updates: () => req<UpdatesSettings>("GET", "/settings/updates"),
  patchUpdates: (p: { checkDaily: boolean }) => req<UpdatesSettings>("PATCH", "/settings/updates", p),
  dnsQueries: (query = "") => req<DNSQueryPage>("GET", "/dns/queries" + query),
  threatHits: (query = "") => req<ThreatHitPage>("GET", "/threats/hits" + query),
  dnsSummary: (query = "") => req<DNSSummary>("GET", "/dns/summary" + query),
  dnsAllow: (domain: string) => req<Draft>("POST", "/dns/queries/allow", { domain }),
  dnsBlock: (domain: string) => req<Draft>("POST", "/dns/queries/block", { domain }),
  refreshFeeds: () => req<{ started: boolean }>("POST", "/feeds/refresh"),
  drift: () => req<DriftReport>("GET", "/drift"),
  checkDrift: () => req<DriftReport>("POST", "/drift/check"),
  reassert: (removeAdditions: boolean) => req<Draft>("POST", "/drift/reassert", { removeAdditions }),
  // M5b (spec §6.5): no body. It drafts the current version's own choices
  // and never removes additions.
  finish: () => req<Draft>("POST", "/drift/finish"),
  ignoreDrift: (item: DriftItem, note: string) =>
    req<{ id: number }>("POST", "/drift/ignore", { menu: item.menu, key: item.key, fingerprint: item.fingerprint, note }),
  unignoreDrift: (id: number) => req<void>("DELETE", `/drift/ignore/${id}`),
  takeover: () => req<TakeoverStatus>("GET", "/takeover"),
  startTakeover: (host: string, user: string, password: string) =>
    req<TakeoverStatus>("POST", "/takeover", { host, user, password }),
  // M5c spec §3.9: no body. The answer is the set-up, moved on to its settings.
  restoreSavedTakeover: () => req<TakeoverStatus>("POST", "/takeover/restore-saved"),
  putTakeoverIntent: (intent: string) => req<TakeoverStatus>("PUT", "/takeover/intent", { intent }),
  // password is the router's admin password, typed again for a job Amberwall
  // has no sign-in for since it restarted (needsPassword). It is sent only
  // when there is one; without it the review sends no body at all.
  reviewTakeover: (password?: string) =>
    req<TakeoverReview>("POST", "/takeover/review", password ? { password } : undefined),
  // The same review, sent by the confirm step's Check it again. again tells
  // the server so: that step has no More settings, so a failure is worded for
  // it. password is the review's, on the same terms.
  reviewTakeoverAgain: (password?: string) =>
    req<TakeoverReview>("POST", "/takeover/review", password ? { password, again: true } : { again: true }),
  // wifiAcknowledged is the confirm step's tick (launch-safety spec T7): the
  // household will reconnect the computer running Amberwall to the new Wi-Fi
  // themselves. The server refuses a computer on the router's Wi-Fi without
  // it, 409 wifi-not-acknowledged, and ignores it for a wired one. Before
  // either, it refuses a review older than half an hour, 409 review-expired
  // (launch-safety spec T3), and the confirm step offers to check it again.
  // password is the review's, on the same terms.
  confirmTakeover: (phrase: string, wifiAcknowledged: boolean, password?: string) =>
    req<{ started: boolean }>("POST", "/takeover/confirm",
      password ? { phrase, wifiAcknowledged, password } : { phrase, wifiAcknowledged }),
  // jobId is the set-up the page shows (status.id), and the server refuses
  // any other with 409 job-changed.
  recoverTakeover: (jobId: number, action: "restore" | "retry" | "check" | "finish", password?: string) =>
    req<TakeoverStatus>("POST", "/takeover/recover",
      password ? { jobId, action, password } : { jobId, action }),
  // The first screen's tick, posted before any way on for an untested model
  // (Any MikroTik spec D3). No body; the answer is the Status, carrying the
  // tick in the facts.
  acceptUntested: () => req<TakeoverStatus>("POST", "/takeover/accept-untested"),
  abandonTakeover: () => req<void>("DELETE", "/takeover"),
  // P3: hide a failed or put-back set-up, keeping its credentials and its
  // before-copy. 204 when closed, 404 when there is no set-up, 409 when it
  // has not ended. jobId is the set-up the page shows (status.id), and the
  // server refuses any other with 409 job-changed.
  closeTakeover: (jobId: number) => req<void>("POST", "/takeover/close", { jobId }),
  audit: () => req<AuditReport>("GET", "/audit"),
  checkAudit: () => req<AuditReport>("POST", "/audit/check"),
  fixAudit: (id: string) => req<AuditFixResult>("POST", `/audit/fix/${id}`),
  rules: () => req<RulesView>("GET", "/rules"),
  createRule: (p: RulePatch) => req<RulesResult>("POST", "/rules", p),
  patchRule: (key: string, p: RulePatch) => req<RulesResult>("PATCH", `/rules/${key}`, p),
  deleteRule: (key: string) => req<RulesResult>("DELETE", `/rules/${key}`),
  // 202: the apply runs behind the answer and is reported on the "apply"
  // stream, exactly as every other apply is — this answer is only the
  // router-facing half (internal/api/rules.go's pauseResponse), and the
  // screen reads the state back from GET /rules rather than from here.
  pauseRule: (key: string, body: PauseBody) =>
    req<{ paused: boolean; until: string | null }>("POST", `/rules/${key}/pause`, body),
  resumeRule: (key: string) =>
    req<{ paused: boolean; until: string | null }>("DELETE", `/rules/${key}/pause`),
  // The device page's instant half (D3), answering the same envelope the two
  // rules routes above do: internal/api/rules.go's pauseResponse, 202 and all.
  // A device the intent has never heard of resumes as "not paused" without an
  // apply at all (handleDeviceResume), which is already true of it.
  pauseDevice: (id: number, body: PauseBody) =>
    req<{ paused: boolean; until: string | null }>("POST", `/devices/${id}/pause`, body),
  resumeDevice: (id: number) =>
    req<{ paused: boolean; until: string | null }>("DELETE", `/devices/${id}/pause`),
  // The device page's parked half (D3): a bedtime is configuration, so this
  // parks a draft like /rules, /network and /protect do, and answers the same
  // {draft, addressed} envelope (api.ts's RulesResult) — addressed is always
  // 0, because the only address a bedtime can cause is one validation already
  // required of a device a rule scope reaches.
  patchDeviceSchedule: (id: number, p: SchedulePatch) =>
    req<RulesResult>("PATCH", `/devices/${id}/schedule`, p),
  // The VPN (M4b, spec §10). enable parks a draft like every other
  // configuration change and answers the pending-change summary; addPeer and
  // removePeer are the instant path (decision 7), and addPeer's answer is
  // the one-time config — the only place a private key crosses this API.
  vpn: () => req<VPNView>("GET", "/vpn"),
  enableVpn: (p: { endpointMode: string; endpointHost?: string }) => req<Draft>("POST", "/vpn/enable", p),
  // disableVpn parks its draft like enableVpn does: peers stay in the
  // document and the router keeps its key, so a disable/re-enable cycle
  // never invalidates a config already handed out (spec §5).
  disableVpn: () => req<Draft>("POST", "/vpn/disable"),
  addPeer: (name: string, allowLan: boolean) => req<PeerCreated>("POST", "/vpn/peers", { name, allowLan }),
  removePeer: (key: string) => req<void>("DELETE", `/vpn/peers/${key}`),
};
// wifiQR builds the Wi-Fi provisioning string phones read
// (WIFI:T:<auth>;S:<ssid>;P:<passphrase>;H:<hidden>;;). Special characters in
// either field are escaped with a backslash, per that format — an SSID
// containing a semicolon otherwise silently truncates the payload.
export function wifiQR(name: string, passphrase: string, security: string, hidden: boolean): string {
  // The backslash itself must be escaped too (fix round 1, Important 2): a
  // literal "\" in either field is what the format's own escape character
  // is, and without this a name or password containing one produced an odd
  // number of backslashes in front of whatever followed it — silently
  // changing whether that next character read as an escape or not.
  const esc = (s: string) => s.replace(/([\\;,:"])/g, "\\$1");
  const auth = security === "none" ? "nopass" : "WPA";
  return `WIFI:T:${auth};S:${esc(name)};P:${esc(passphrase)};${hidden ? "H:true;" : ""};`;
}

// openStream subscribes to the SSE feed; returns a close function.
export function openStream(handlers: {
  onStatus?: (s: Status) => void;
  onDevices?: (d: unknown) => void;
  onAlarms?: (a: Alarm) => void;
  onApply?: (p: ApplyProgress) => void;
  onApplyRestored?: (p: ApplyProgress) => void;
  onDrift?: (d: DriftReport) => void;
  onVersions?: (v: Version) => void;
  onTakeover?: (p: TakeoverProgress) => void;
  onAudit?: (a: AuditReport) => void;
  onProtect?: (s: ProtectSummary) => void;
}): () => void {
  const es = new EventSource("/api/v1/stream");
  if (handlers.onStatus) es.addEventListener("status", (ev) => handlers.onStatus!(JSON.parse((ev as MessageEvent).data)));
  if (handlers.onDevices) es.addEventListener("devices", (ev) => handlers.onDevices!(JSON.parse((ev as MessageEvent).data)));
  if (handlers.onAlarms) es.addEventListener("alarms", (ev) => handlers.onAlarms!(JSON.parse((ev as MessageEvent).data)));
  if (handlers.onApply || handlers.onApplyRestored) {
    es.addEventListener("apply", (ev) => {
      const p: ApplyProgress = JSON.parse((ev as MessageEvent).data);
      if (p.restored) handlers.onApplyRestored?.(p);
      else handlers.onApply?.(p);
    });
  }
  if (handlers.onDrift) es.addEventListener("drift", (ev) => handlers.onDrift!(JSON.parse((ev as MessageEvent).data)));
  if (handlers.onVersions) es.addEventListener("versions", (ev) => handlers.onVersions!(JSON.parse((ev as MessageEvent).data)));
  if (handlers.onTakeover) es.addEventListener("takeover", (ev) => handlers.onTakeover!(JSON.parse((ev as MessageEvent).data)));
  if (handlers.onAudit) es.addEventListener("audit", (ev) => handlers.onAudit!(JSON.parse((ev as MessageEvent).data)));
  if (handlers.onProtect) es.addEventListener("protect", (ev) => handlers.onProtect!(JSON.parse((ev as MessageEvent).data)));
  return () => es.close();
}
