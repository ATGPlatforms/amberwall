import type { Page } from "@playwright/test";

const me = { id: 1, name: "ajay", totpEnabled: false };
const otherUser = { id: 2, name: "sam", totpEnabled: false };
// Exported for Wave B1's focus pins: the devices-pause mock re-answers the
// stream and must carry the same status event body this serves.
export const status = {
  router: { configured: true, reachable: true, lastPollAt: new Date().toISOString() },
  wan: { state: "up", interface: "ether1", rxBps: 1_250_000, txBps: 125_000 },
  health: { cpu: 7, memFree: 700_000_000, memTotal: 1_073_741_824, uptimeSeconds: 86_400, temperature: 38 },
  devices: { online: 5, total: 12 },
  alarms: { new: 1 },
  // Task 17: the Dashboard tile's second sentence, from the same status the
  // screen already reads.
  threats: { blockedLastDay: 12, devicesLastDay: 2 },
  // Task 13: the Dashboard's Talking-now card and the daemon's own sentence
  // read both of these off the status the screen already polls.
  usage: { topTalkers: [{ deviceId: 1, name: "Ajay's laptop", upBps: 1200, downBps: 8_400_000 }],
    today: { up: 640_000_000, down: 3_100_000_000, routerUp: 700_000_000, routerDown: 3_600_000_000 } },
  amberwall: { problem: "" },
};
export const device = {
  id: 1, mac: "AA:BB:CC:DD:EE:01", name: "Ajay's laptop", icon: "", vendor: "Apple, Inc.", hostname: "laptop",
  groupId: null, firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(), online: true,
  randomized: false, mergedInto: null, notes: "", notifyPresence: false, presenceOnlineS: null, presenceOfflineS: null,
  // M4a (spec §9): GET /devices carries `paused` so the list can mark a
  // paused device without a request each.
  paused: false,
};

// M4a: what GET /devices/{id} adds to the device it carries (spec §9), and
// what both device-detail bodies below have to repeat. A bedtime with one row
// on and one off, so the axe scan covers both states of the Bedtime card at
// once.
const deviceControl = {
  managed: true,
  reservedIp: "192.168.88.40",
  paused: false,
  pausedUntil: null,
  schedule: { enabled: true, allow: { "mon-fri": ["07:00-20:00"] } },
};

// Task 17's Rules screen, populated in every state a card can render: one
// rule the counters have reported, one they never have, and one paused with
// a deadline — so the scan covers every sentence rather than the empty state.
// Each rule carries its parts beside its phrasing, because that is what the
// view really sends and what the edit form seeds itself from: a fixture
// missing them would let an edit form render from undefined in the browser
// while every vitest file stayed green.
const rulesView = {
  rules: [
    { key: "no-tiktok", name: "No TikTok", enabled: true, action: "block",
      target: "tiktok.com and everything under it", scope: "the Kids group", schedule: "",
      targetRaw: { type: "domain", value: "tiktok.com", includeSubdomains: true },
      scheduleRaw: null, scopeKind: "group", scopeId: 1,
      hits: 1204, paused: false, pausedUntil: null, reachesNobody: false, countable: true },
    { key: "homework", name: "Minecraft at homework time", enabled: true, action: "block",
      target: "ports 25565 over TCP", scope: "Ajay's laptop", schedule: "16:00 to 18:00, weekdays",
      targetRaw: { type: "port", value: "25565", protocol: "tcp" },
      scheduleRaw: { days: ["mon", "tue", "wed", "thu", "fri"], from: "16:00", to: "18:00" },
      scopeKind: "device", scopeId: 1,
      hits: null, paused: false, pausedUntil: null, reachesNobody: false, countable: true },
    { key: "lab-range", name: "The lab range", enabled: false, action: "block",
      target: "192.168.4.0/24", scope: "every device", schedule: "",
      targetRaw: { type: "cidr", value: "192.168.4.0/24" },
      scheduleRaw: null, scopeKind: "all", scopeId: null,
      hits: 0, paused: true, pausedUntil: new Date(Date.now() + 3600000).toISOString(), reachesNobody: false,
      countable: true },
  ],
  pending: true,
};

// O5 of the launch-safety spec: a website allow saved with times and for one
// group before O5 refused both keeps them, and its card says under each that
// it isn't used. mockAPI's own rules never hold an allow, so neither line
// would ever be scanned. Layered the way mockProtectLogOff is: registered
// after mockAPI, so its own more specific route for exactly /api/v1/rules is
// tried first.
export async function mockRulesWebsiteAllow(page: Page) {
  const kept = {
    key: "school-site", name: "The school's site", enabled: true, action: "allow",
    target: "school.example and everything under it", scope: "the Kids group", schedule: "16:00 to 18:00, weekdays",
    targetRaw: { type: "domain", value: "school.example", includeSubdomains: true },
    scheduleRaw: { days: ["mon", "tue", "wed", "thu", "fri"], from: "16:00", to: "18:00" },
    scopeKind: "group", scopeId: 1,
    hits: null, paused: false, pausedUntil: null, reachesNobody: false, countable: false,
  };
  await page.route(
    (url) => url.pathname === "/api/v1/rules",
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ ...rulesView, rules: [...rulesView.rules, kept] }),
      }),
  );
}
const routerInfo = {
  configured: true, managed: true, host: "192.168.88.1", user: "amberwall",
  // Launch-safety spec O1: the router connected is the one Amberwall set up.
  // GET /router always carries the key, as it carries managed.
  differentRouter: false,
  // Real 64-hex SHA-256 fingerprints, the length the router actually sends.
  // The fixtures held "aa11"/"bb22" until the whole-branch review noticed
  // the /router page scrolled sideways on every real visit while every e2e
  // stayed green: a check that runs against short strings cannot catch long
  // ones (Wave A, F7).
  restFingerprint: "1f1d51a2672faa0260260feadc28cb1bf131c58e279edc6975248b44df970f9b",
  sshFingerprint: "1ebdf5f2ed5dfe6953c85ca5e1c67c639a7863ebd7151a74cbc4c749423c7c3b",
  reachable: true, lastPollAt: new Date().toISOString(),
  collectors: [{ name: "interfaces", state: "running", lastSuccess: new Date().toISOString(), lastError: "" }],
  // M5c (spec §3.4, §3.6): a confirmed change of the web certificate three
  // days ago, so every scan of the page covers its "Previously" line, and the
  // router's identity confirmed since.
  previousRestFingerprint: "74b0493e2ee94198435a01a7ae587164b16bb77614a2accff7040aac4552eab6",
  restFingerprintChangedAt: new Date(Date.now() - 3 * 86_400_000).toISOString(),
  trust: { state: "ok", checkedAt: new Date().toISOString() },
  // Task 15: the router page's Health card renders from this block, which the
  // real GET /router carries (M3c spec §11). Every subsystem is well, so the
  // scan covers the dot-plus-word rows rather than the muted empty ones.
  health: {
    syslog: { accepted: 1200, droppedSource: 0, droppedRate: 0, droppedOversize: 0, droppedGateway: 0, lastLineAt: new Date().toISOString() },
    lookups: { buffered: 2, dropped: 0 },
    blocked: { buffered: 0, dropped: 0 },
    usage: { buffered: 12, dropped: 0, connections: 312, unreadable: 0, intervalSeconds: 10, lastPollAt: new Date().toISOString(), stale: false },
    rollups: [{ name: "usage_1h", through: new Date().toISOString(), lastError: "" }],
    feeds: { total: 8, freshLastDay: 8, failing: [] },
    lists: [{ menu: "/ip/firewall/address-list", list: "aw-threat-feodo", wanted: 5, present: 5, lastOk: new Date().toISOString(), failures: 0, failingSince: "0001-01-01T00:00:00Z", error: "" }],
    problem: "",
  },
};
// Real /notify/channels responses never carry the write-only "url" a channel
// was created with (it can hold a webhook secret) — only id/name/routing
// come back, unlike the create-request shape in api.ts's Channel type.
const channel = { id: 1, name: "My phone", routing: {} };

// protectView is GET /protect's own fixture, named so mockProtectLogOff
// (below) can reuse it with one field overridden rather than duplicating a
// ~75-line object the axe scan already depends on staying in sync with
// mockAPI's own.
const protectView = {
  // failing/lastFailure/lookups are D28's: false/null/"" while the router's
  // encrypted lookups are working, which is what every other card here
  // assumes too.
  upstream: { mode: "doh", provider: "quad9", url: "", bootstrap: [], servers: [],
    failing: false, lastFailure: null, lookups: "" },
  adlists: [
    { key: "hagezi-light", name: "HaGeZi Light", url: "https://raw.githubusercontent.com/hagezi/dns-blocklists-legacy/main/hosts/light.txt",
      enabled: true, curated: true,
      description: "Ads, trackers and telemetry from the busiest sites, with their subdomains listed too.",
      hostEntries: 79491, roughEntries: 79491, routerNames: 79491, routerMatches: 412,
      lastFetch: new Date().toISOString(), lastOk: new Date().toISOString(), error: "" },
    { key: "oisd-small", name: "OISD Small", url: "https://small.oisd.nl/domainswild2",
      enabled: false, curated: true,
      description: "Blocks the main names ad and tracker networks answer on, without their subdomains.",
      hostEntries: 0, roughEntries: 60585, routerNames: null, routerMatches: null,
      lastFetch: "0001-01-01T00:00:00Z", lastOk: "0001-01-01T00:00:00Z", error: "" },
    { key: "my-own-list", name: "my-own-list", url: "https://lists.example/mine.txt",
      enabled: true, curated: false, description: "A list you added.",
      hostEntries: 0, roughEntries: 0, routerNames: 0, routerMatches: 0,
      lastFetch: new Date(Date.now() - 600000).toISOString(),
      lastOk: new Date(Date.now() - 7200000).toISOString(),
      error: "the address answered 502 Bad Gateway" },
  ],
  switches: { safeSearch: true, forceLocalDns: true, blockDnsBypass: true },
  blockedDomains: [{ domain: "ads.example.com", includeSubdomains: true },
    // Task 12's review (finding 39): a real-length name in "Remove <name>",
    // appended so the first entry keeps its place (page-overflow.spec.ts).
    { domain: "telemetryeventsingestion.clientanalytics.example.com", includeSubdomains: true }],
  allowedDomains: [{ domain: "needed.example.net", includeSubdomains: true }],
  resolvers: { v4Entries: 250, v6Entries: 250, lastFetch: new Date().toISOString(), error: "" },
  // 23289 KiB is what feeds.CacheKiB reports for HaGeZi Light's own
  // 79 491 names, and 23 MB is what the readiness string above expects.
  // approximate: the custom list below has never fetched, so one of the
  // enabled lists' sizes is still the catalogue's guess — which is what
  // puts "about" in front of the number (spec §4).
  // pending: the router is not running this size yet, which is what puts
  // "after the next apply" on the card (D12).
  cache: { kib: 23289, approximate: true, pending: true },
  log: { enabled: true, retentionDays: 7, storedRows: 1200 },
  // The Threats card's own view, populated in every state it renders
  // (Task 16, and Task 17's own axe guard above): a fetched feed with
  // the router's numbers beside it, a fetched one without, one that has
  // never fetched, one the fetch failed for, and one the budget cut
  // short — so the axe scan covers every sentence rather than the empty
  // state. `used` is exactly the rows of the feeds that loaded
  // (5 + 1,605 + 3,039), the way a real sync's budget is spent.
  threats: {
    feeds: [
      { key: "feodo", name: "Feodo Tracker", description: "Command-and-control servers for banking malware, tracked by abuse.ch.",
        enabled: true, entries: 5, rows: 5, roughEntries: 5,
        lastFetch: new Date().toISOString(), error: "", cutShort: false, overBudget: false,
        onRouter: 5, routerDrops: { packets: 12, since: new Date(Date.now() - 7200000).toISOString() } },
      { key: "spamhaus-drop", name: "Spamhaus DROP", description: "Networks Spamhaus says are wholly controlled by criminals.",
        enabled: true, entries: 1707, rows: 1605, roughEntries: 1707,
        lastFetch: new Date().toISOString(), error: "", cutShort: false, overBudget: false,
        onRouter: 1605, routerDrops: null },
      { key: "dshield", name: "DShield", description: "The twenty networks scanning the most of the internet in the last three days.",
        enabled: false, entries: 0, rows: 0, roughEntries: 20,
        lastFetch: "0001-01-01T00:00:00Z", error: "", cutShort: false, overBudget: false,
        onRouter: null, routerDrops: null },
      { key: "cins-army", name: "CINS Army", description: "Addresses seen attacking other networks, scored and published by CINS.",
        enabled: false, entries: 0, rows: 0, roughEntries: 15000,
        lastFetch: "0001-01-01T00:00:00Z", error: "the address did not answer in time",
        cutShort: false, overBudget: false, onRouter: null, routerDrops: null },
      { key: "firehol-level1", name: "FireHOL level 1", description: "A merged list of the best-known attack sources, with almost no false alarms.",
        enabled: true, entries: 4661, rows: 3039, roughEntries: 4661,
        lastFetch: new Date().toISOString(), error: "", cutShort: true, overBudget: false,
        onRouter: 3039, routerDrops: { packets: 0, since: new Date(Date.now() - 3600000).toISOString() } },
    ],
    budget: { used: 4649, max: 60000 },
    logHits: true,
    portScanDetection: true,
    lists: [
      { menu: "/ip/firewall/address-list", list: "aw-threat-feodo", wanted: 5, present: 5,
        lastSync: new Date().toISOString(), lastOk: new Date().toISOString(), method: "rest", error: "" },
      { menu: "/ip/firewall/address-list", list: "aw-doh-resolvers", wanted: 2014, present: 2014,
        lastSync: new Date().toISOString(), lastOk: new Date().toISOString(), method: "import", error: "" },
    ],
    lastDay: { outbound: 7, inbound: 3, bypass: 2, devices: 2 },
  },
  pending: true,
};

// mockProtectLogOff layers a /protect response with the lookup log switched
// off on top of mockAPI's own (an M3a gap): "Amberwall is not
// keeping a log of lookups." with the filters and rows gone was never
// scanned, because mockAPI's own /protect route only ever answers with the
// log on. Registered after mockAPI, the same layering mockDeviceDetailExtras
// uses, so its own more specific route for exactly /api/v1/protect is tried
// first.
export async function mockProtectLogOff(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/protect",
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ ...protectView, log: { ...protectView.log, enabled: false } }),
      }),
  );
}

// takeoverPreflight/takeoverIntent are the same fixture shape Takeover.test.tsx
// uses, so the axe scan below covers the populated "What we found" card (the
// dl of facts and the Continue button) rather than the empty sign-in screen.
// The card's notes and warnings are mockTakeoverNotes's.
const takeoverPreflight = {
  board: "hAP ax^3", model: "C53UiG+5HPaxD2HPaxD", serial: "TESTSERIAL013", version: "7.24.1", channel: "stable",
  deviceMode: "advanced",
  hardware: { board: "hAP ax^3", ports: ["ether1", "ether2", "ether3", "ether4", "ether5"],
    radios: { "2g": { interface: "wifi2", band: "2ghz-ax" }, "5g": { interface: "wifi1", band: "5ghz-ax" } } },
  hostIp: "10.73.31.204", managementFromWan: true,
};
const takeoverIntent = `schemaVersion: 3
router: {hardware: {board: hAP ax^3, ports: [ether1, ether2, ether3, ether4, ether5], radios: {2g: {interface: wifi2, band: 2ghz-ax}, 5g: {interface: wifi1, band: 5ghz-ax}}}, identity: amberwall-router, timezone: Europe/London}
wifi:
  ssids:
    - {key: home, name: Amberwall, passphrase: amber-cedar-harbour-maple-42, security: wpa2-wpa3, network: main, bands: ["2g","5g"]}
    - {key: guest, name: Amberwall Guest, passphrase: velvet-orchid-pebble-yarrow-17, security: wpa2, network: guest, bands: ["2g","5g"]}
`;

// The part and settings of a wired board (Any MikroTik spec D4): no radios
// at all, so the found card says the router connects by cable and the
// settings and done steps say what it connects over. The settings' document
// carries no wifi section, the way the server's Defaults for a radio-less
// board comes out. The router line stays on ONE line: src/yamlLite.ts takes
// a flow value on a single line only.
const wiredHardware = { board: "hEX SQ", ports: ["ether1", "ether2", "ether3", "ether4", "ether5"], radios: {} };
const wiredIntent = `schemaVersion: 3
router: {hardware: {board: hEX SQ, ports: [ether1, ether2, ether3, ether4, ether5]}, identity: amberwall-router, timezone: Europe/London}
wan: {interface: ether1, type: dhcp, ipv6: {enabled: false, prefixDelegation: true}}
`;

// takeoverDoneStatus is the finished job GET /takeover reports once the wizard
// reaches its last step — the same shape Takeover.test.tsx's own "done" tests
// use, so this fixture is already proven to parse (mockTakeoverDone below).
const takeoverDoneStatus = {
  id: 1, active: true, state: "done", step: "audit", startedAt: new Date().toISOString(),
  facts: takeoverPreflight, intent: takeoverIntent,
  messages: [{ jobId: 1, step: "audit", status: "ok", message: "14 checks passed, 2 worth fixing, 1 need fixing" }],
  needsPassword: false,
  // The before-Amberwall backup is locked (launch-safety spec T12), so the
  // scan reads the card's sentence and its <code> too.
  backupLocked: true,
};

// Task 22: the audit report GET /audit answers, with one item of each of
// spec §6's three levels — the pass/warn/fail counts are independent numbers
// on the real report (not derived from `items`), so they are set to match the
// three items below exactly, keeping the card's summary line and its list in
// agreement the way a real report always is.
const auditReport = {
  checkedAt: new Date().toISOString(),
  items: [
    { id: "admin-disabled", title: "The router's built-in admin account is switched off",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
    { id: "syslog-arriving", title: "The router is telling Amberwall what it is doing",
      level: "warn", reason: "nothing has arrived in 30 hours", fixKind: "maintenance", instruction: "" },
    { id: "services-restricted", title: "Only the services you need are switched on, and only from your network",
      level: "fail", reason: "telnet is switched on and reachable from anywhere", fixKind: "apply", instruction: "" },
  ],
  pass: 1, warn: 1, fail: 1, notChecked: 0,
};

// Task 10: the VPN screen's fixture, populated in every way the screen can
// render: the VPN on (so the endpoint card, the peer list and the add-device
// card show), one peer of each of §11's three states — connected now, last
// connected, never — and an internet address that is KNOWN and carrier-grade
// NAT, so the carrier message renders in the scan too (launch-safety spec O6:
// natKind, with the address it was found from). The never peer carries no
// lastHandshake key at all, matching the Go side's omitempty.
// Every peer was added weeks ago (createdAt, finding 37), so the never peer
// is past the ten-minute wait for a first connection.
//
// endpointHost with a cloud mode is the name the engine DISCOVERED from
// /ip/cloud (M4b spec §7) — before the fix-wave poller existed, no cloud-mode
// VPN could ever produce a host and this fixture described a state the
// product could not reach. It now depicts the discovered-name state the API
// actually answers, never a document-stored host.
const vpnView = {
  enabled: true, endpointMode: "mikrotik-cloud", endpointHost: "abc123.sn.mynetname.net",
  listenPort: 13231, subnet: "10.44.0.0/24", natKind: "carrier", carrierNatKnown: true, wanAddress: "100.64.0.5",
  enablePending: false,
  peers: [
    { key: "pub-peer-1", name: "Ada's phone", address: "10.44.0.2", allowLan: true,
      createdAt: "2026-08-27T00:00:00Z",
      lastHandshake: new Date(Date.now() - 30_000).toISOString(), rx: 1_204, tx: 9_860, statusAge: 12 },
    { key: "pub-peer-2", name: "The laptop", address: "10.44.0.3", allowLan: false,
      createdAt: "2026-08-27T00:00:00Z",
      lastHandshake: new Date(Date.now() - 2 * 3_600_000 - 60_000).toISOString(), rx: 0, tx: 4_120, statusAge: 15 },
    { key: "pub-peer-3", name: "The tablet", address: "10.44.0.4", allowLan: true,
      createdAt: "2026-08-27T00:00:00Z",
      rx: 0, tx: 0, statusAge: -1 },
  ],
};

// A fixture that overrides a streamed read must ride the stream too: the
// SSE's onStatus replaces the status wholesale, so a /status-only override
// is clobbered by the stream's default body mid-test — the same race class
// as the FakeEventSource.last vehicle spec §10 queues, which cost this
// project two milestones. One call registers both, after mockAPI so it
// wins for its paths alone.
export async function syncedStatus(page: Page, fixture: unknown) {
  await page.route("**/api/v1/status", async (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(fixture) }),
  );
  await page.route("**/api/v1/stream", async (route) =>
    route.fulfill({ status: 200, contentType: "text/event-stream",
      body: `event: status\ndata: ${JSON.stringify(fixture)}\n\n` }),
  );
}

// The whole view GET /network answers with — hoisted verbatim from
// mockAPI's route (Task 23) so Wave B1's SSID-write mock can re-answer it
// with one SSID name turned over. mockAPI answers this same object.
const networkView = {
  wan: { interface: "ether1", type: "dhcp", address: "", gateway: "", dns: [], pppoeUser: "",
    ipv6: true, prefixDelegation: true },
  networks: [
    { key: "main", name: "Home", kind: "main", subnet: "192.168.88.0/24", gateway: "192.168.88.1",
      rangeStart: "192.168.88.100", rangeEnd: "192.168.88.254", leaseTime: "1d",
      ports: ["ether2", "ether3"], mdnsRelay: false },
    { key: "guest", name: "Guests", kind: "guest", subnet: "192.168.20.0/24", gateway: "192.168.20.1",
      rangeStart: "192.168.20.100", rangeEnd: "192.168.20.254", leaseTime: "4h",
      ports: [], mdnsRelay: false },
  ],
  radios: [
    { band: "2g", enabled: true, channelWidth: "20/40mhz", channel: "auto", txPower: "auto",
      country: "United Kingdom" },
    { band: "5g", enabled: true, channelWidth: "20/40/80mhz", channel: "auto", txPower: "auto",
      country: "United Kingdom" },
  ],
  // The port the internet is on is never one of these.
  ports: [{ name: "ether2", takenBy: "Home" }, { name: "ether3", takenBy: "Home" },
    { name: "ether4", takenBy: "" }, { name: "ether5", takenBy: "" }],
  ssids: [
    { key: "home", name: "MyHome", security: "wpa2-wpa3", network: "main", networkKind: "main",
      bands: ["2g", "5g"], hidden: false, clientIsolation: false, enabled: true, guest: false },
    { key: "guest", name: "MyHome-Guest", security: "wpa2", network: "guest", networkKind: "guest",
      bands: ["2g", "5g"], hidden: false, clientIsolation: true, enabled: true, guest: true },
  ],
  pending: true,
};

// mockAPI answers every /api/v1 call the six screens make; loggedIn controls
// whether auth/me succeeds. Lists are non-empty so every screen renders its
// populated state (rows, routing selects, a removable second account) —
// axe scans an empty list and a populated one for very different markup.
export async function mockAPI(page: Page, opts: { loggedIn: boolean }) {
  let loggedIn = opts.loggedIn;
  // Docs spec DL2 (⚑5): every page fetches /healthz for the footer's
  // version. Answer with a long development version, so the sweeps measure
  // the footer at its widest, and the version-less words are never what the
  // scan sees.
  await page.route("**/healthz", (route) =>
    route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({ status: "ok", version: "0.1.0-123-g1a2b3c4-dirty", commit: "1a2b3c4" }) }));
  await page.route("**/api/v1/**", async (route) => {
    const url = new URL(route.request().url());
    const path = url.pathname.replace("/api/v1", "");
    const method = route.request().method();
    const json = (status: number, body: unknown) =>
      route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
    if (path === "/auth/me") return loggedIn ? json(200, me) : json(401, { error: "unauthorized" });
    // P16: /auth/setup's fixed 409 below already stands for "this
    // household's account exists" — true regardless of loggedIn.
    if (path === "/auth/state") return json(200, { setupDone: true });
    if (path === "/auth/setup") return json(409, { error: "setup is already complete" });
    if (path === "/auth/login" && method === "POST") {
      loggedIn = true;
      await route.fulfill({ status: 200, contentType: "application/json",
        headers: { "Set-Cookie": "aw_csrf=e2e-token; Path=/" }, body: JSON.stringify({ user: me }) });
      return;
    }
    if (path === "/status") return json(200, status);
    if (path === "/stream") {
      return route.fulfill({ status: 200, contentType: "text/event-stream",
        body: `event: status\ndata: ${JSON.stringify(status)}\n\n` });
    }
    // Task 17: the device page's own Threats section reads this too, so the
    // detail carries what the router has blocked for it. Task 14: the Usage
    // and Destinations cards read the device's own totals and its top
    // destinations off the same response, so this carries those too.
    if (path.startsWith("/devices/1")) {
      return json(200, { device: { ...device, ...deviceControl }, ips: [{ ip: "192.168.88.50", validFrom: device.firstSeen, validTo: null }], wifi: null, presence: [],
        threats: { blockedLastDay: 4, bypassLastDay: 2, lastAt: new Date().toISOString() },
        usage: { now: { upBps: 1200, downBps: 8_400_000, at: new Date().toISOString() }, today: { up: 640_000_000, down: 3_100_000_000 }, week: { up: 4_100_000_000, down: 22_000_000_000 }, month: { up: 15_000_000_000, down: 88_000_000_000 }, lookupLogOff: false },
        destinations: [{ name: "video.example", address: "", port: 443, proto: "tcp", up: 12_000_000, down: 2_100_000_000, conns: 14 }, { name: "", address: "203.0.113.9", port: 8443, proto: "tcp", up: 3_000_000, down: 22_000_000, conns: 2 },
          // Finding 39: real lengths, for page-overflow.spec.ts. Appended, so
          // every existing row keeps its place.
          { name: "firebasecrashlyticssymbols.googleapis.com", address: "", port: 443, proto: "tcp", up: 1_000_000, down: 9_000_000, conns: 1 },
          { name: "", address: "2001:0db8:85a3:0000:0000:8a2e:0370:7334", port: 443, proto: "udp", up: 500_000, down: 4_000_000, conns: 1 }] });
    }
    if (path.startsWith("/devices")) return json(200, [device]);
    if (path.startsWith("/alarms")) {
      return json(200, [{ id: 1, type: "new_device", at: new Date().toISOString(), state: "new",
        dedupeKey: "x", deviceId: 1, payload: { hostname: "laptop" } }]);
    }
    if (path.startsWith("/groups")) return json(200, []);
    // Task 21: the Protect screen's fixture is deliberately populated in
    // every way the screen can render: a fetched list, one never fetched,
    // one failing, a custom one that can be removed, both name lists, a
    // resolver count, and a log with one row of each verdict — so the axe
    // scan covers every branch of the markup rather than the empty state.
    if (path === "/protect") return json(200, protectView);
    // Task 20/21: the device page reads its own lookups on mount, so the
    // /devices/1 axe scan covers a populated Lookups section, and the
    // Protect screen's own log card reads the same two routes with every
    // verdict the classifier can produce — so the axe scans cover every
    // branch of LookupRows/verdictWord rather than just the empty state.
    // Both are also what the Dashboard tile stands on.
    if (path === "/dns/summary") {
      return json(200, {
        window: "24h", total: 9, blocked: 4,
        devices: [{ deviceId: 1, name: "Ajay's laptop", total: 9, blocked: 4 }],
        topBlocked: [{ name: "ads.example", count: 3, listKey: "hagezi-light" },
          // Finding 39: a real-length name, appended (page-overflow.spec.ts).
          { name: "firebaseremoteconfigrealtime.googleapis.com", count: 1, listKey: "hagezi-light" }],
      });
    }
    if (path === "/dns/queries") {
      const at = new Date().toISOString();
      const row = (id: number, name: string, verdict: string, listKey: string, listName: string) => ({
        id, at, deviceId: 1, deviceName: "Ajay's laptop", clientIp: "192.168.88.50",
        name, qtype: "A", verdict, listKey, listName, outcome: "resolved",
      });
      return json(200, {
        items: [
          row(6, "ads.example", "blocked", "hagezi-light", "HaGeZi Light"),
          row(5, "mine.example", "blocked", "blocked-domain", ""),
          row(4, "news.example", "allowed", "", ""),
          row(3, "needed.example.net", "allowed", "allowed-domain", ""),
          row(2, "www.bing.com", "rewritten", "safe-search", ""),
          row(1, "nas.home", "local", "", ""),
          // Finding 39: a real-length name, appended so the first row stays
          // the first (adjacency.spec.ts) and no existing name moves.
          row(0, "storecatalogrevocation.storequality.microsoft.com", "allowed", "", ""),
        ],
        next: 0,
      });
    }
    // Task 17: the device page's own Threats section, populated with the two
    // kinds that have no list of their own — a bypass attempt (feed "dot") and
    // a port scan (feed "") — beside one that does, so the axe scan covers
    // every word the rows can say.
    if (path === "/threats/hits") {
      const at = new Date().toISOString();
      return json(200, {
        items: [
          { id: 3, at, deviceId: 1, deviceName: "Ajay's laptop", kind: "threat", direction: "out",
            src: "192.168.88.50", dst: "203.0.113.9", dstPort: 443, proto: "TCP",
            feed: "feodo", feedName: "Feodo Tracker" },
          { id: 2, at, deviceId: 1, deviceName: "Ajay's laptop", kind: "bypass", direction: "out",
            src: "192.168.88.50", dst: "1.1.1.1", dstPort: 853, proto: "TCP", feed: "dot", feedName: "" },
          { id: 1, at, deviceId: null, deviceName: "", kind: "threat", direction: "in",
            src: "203.0.113.9", dst: "192.0.2.1", dstPort: 22, proto: "TCP",
            feed: "firehol-level1", feedName: "FireHOL level 1" },
        ],
        next: 0,
      });
    }
    if (path.startsWith("/notify/channels")) return json(200, [channel]);
    // D21: the Router screen's Disconnect card issues this; answering 204 keeps
    // a stray click in a scan from leaving a 404 error line on the screen. It
    // is registered before the GET below, which does not check the method.
    if (path === "/router" && method === "DELETE") return route.fulfill({ status: 204, body: "" });
    // M5c (spec §3.6): the Router screen's Check again answers what the
    // check found, as the real route does — here, the pinned certificate.
    // A catch-all {} would be an answer with no state.
    if (path === "/router/repin") return json(200, { state: "matches" });
    if (path === "/router") return json(200, routerInfo);
    // Task 15: the Settings retention card reads the six numbers on mount and
    // PATCHes the one field a household changed; the real route answers the
    // stored six either way (M3c spec §9).
    if (path === "/settings/retention") {
      return json(200, { lookupsDays: 7, lookupRollupsDays: 90, usageMinutesDays: 30, usageHoursDays: 365, usageDaysDays: 0, destinationsDays: 90 });
    }
    // Task 11 (M4b spec §9): the update-check switch reads its state on
    // mount and PATCHes the flip; the real route answers the stored value
    // either way. Off here, as everywhere until a household turns it on.
    if (path === "/settings/updates") {
      if (method === "PATCH") return json(200, { checkDaily: true });
      return json(200, { checkDaily: false });
    }
    if (path === "/users") return json(200, [me, otherUser]);
    if (path === "/events") return json(200, []);
    if (path === "/versions") {
      return json(200, [{ id: 1, at: new Date().toISOString(), user: "ajay", source: "adopt", state: "applied",
        guard: "", liveHash: "abc", current: true, summary: ["Adopted the router as it is"], probe: {} }]);
    }
    if (path === "/router/rendered") {
      return json(200, { script: [
        // A real-shaped /export terse block: the lines the router actually
        // writes are far longer than any phone column (the review measured
        // +1,187 px of page overflow from this pre before the sheet wrapped
        // pre and code).
        "/interface/wifi set [ find default-name=wifi1 ] configuration.mode=ap configuration.ssid=Amberwall security.authentication-types=wpa2-psk,wpa3-psk security.ft=over-ds channel.band=5ghz-ax .skip-dfs-channels=10min-cac disabled=no",
        "/interface/wifi security set [ find default-name=wifi1-security ] authentication-types=wpa2-psk,wpa3-psk passphrase=•••••••• ft=over-ds ft-over-ds=yes",
        "/ip/firewall/filter set [ find list=aw-block ] action=drop log=no comment=aw:protect:block",
      ].join("\n") });
    }
    if (path === "/router/export") {
      return json(200, { export: [
        "# 2026-09-22 08:00:00 by RouterOS 7.16.1",
        "/interface/wifi set [ find default-name=wifi1 ] configuration.mode=ap configuration.ssid=Amberwall security.authentication-types=wpa2-psk,wpa3-psk channel.band=5ghz-ax .skip-dfs-channels=10min-cac disabled=no",
        "/interface/wifi security set [ find default-name=wifi1-security ] authentication-types=wpa2-psk,wpa3-psk passphrase=••••••••",
        "/ip address add address=192.168.88.1/24 interface=bridge network=192.168.88.0 comment=aw:net:main",
      ].join("\n"), revealed: false });
    }
    // A real draft (not the 404 "no pending change" M1 had) so the Maintain
    // axe scan covers the populated pending-change card, not just its
    // absence — an empty screen would otherwise be trivially axe-clean.
    if (path === "/draft") return json(200, { at: new Date().toISOString(), user: "ajay", source: "network", baseVersion: 1, intent: "schemaVersion: 1\n" });
    if (path === "/draft/preview") {
      // The real derivation's most likely draft (m5a Task 7): a Wi-Fi
      // password change — one op, and a change list the write-only filter
      // empties. The tray's count and Maintain's lines both ride on this.
      // Its warning names seven devices on that network: five links in
      // running text, then "and 2 more" (M5c spec §4.5). Maintain's axe scan
      // and its 44 px floor both cover that line.
      return json(200, {
        opCount: 1,
        lines: [{ text: "Change Wi-Fi password 'MyHome'", detail: "/interface/wifi/security set aw:wifi:sec:home passphrase=***", kind: "set" }],
        ops: ["/interface/wifi/security set aw:wifi:sec:home passphrase=***"],
        changes: [],
        findings: [{
          level: "risky", rule: "wifi-reconnect",
          message: "the Wi-Fi password for 'MyHome' would change; every device on it would drop off until it is given the new password",
          devices: [
            { id: 1, name: "Ajay's laptop" }, { id: 3, name: "Kitchen speaker" }, { id: 4, name: "Ring doorbell" },
            { id: 5, name: "Living room TV" }, { id: 6, name: "Sam's phone" }, { id: 7, name: "Printer" },
            { id: 8, name: "Games console" },
          ],
        }],
        guard: "safe-mode",
        guardText: "Protected by safe mode — if anything goes wrong, the router undoes every change by itself.",
        liveHash: "abc", drift: [],
      });
    }
    if (path === "/apply/current") return json(200, { running: false, startedAt: "", version: 0, progress: { phase: "", index: 0, total: 0 } });
    // Two items, so the populated drift card the Maintain axe scan sees is the
    // real one — "Ignore this", the "also remove additions" checkbox and "Put
    // the router back" included. The first is D24's shape: a row identified by
    // a name property rather than by an aw: key carries its own name beside
    // the sentence the server wrote for it.
    if (path === "/drift") {
      return json(200, {
        checkedAt: new Date().toISOString(),
        items: [
          {
            menu: "/ip/service", kind: "changed", name: "telnet", fingerprint: "e2e-drift-2",
            live: { disabled: "no" }, want: { disabled: "yes" }, ignored: false,
            summary: "router service 'telnet' was edited outside Amberwall",
          },
          {
            menu: "/ip/firewall/filter", kind: "untagged", fingerprint: "e2e-drift-1",
            live: { chain: "forward", action: "accept" }, ignored: false,
            summary: "Someone added a protection rule outside Amberwall",
          },
        ],
        ignores: [],
        // M5b (spec §6.3): earlier changes that never reached the router, so
        // the Maintain axe scan covers their card too. The draft above is
        // waiting, so the card says so instead of offering its button.
        leftovers: [
          { menu: "/ip/firewall/filter", ref: "aw:fw:in:drop", op: "set", sentence: "Change block unwanted Internet traffic rule: turn on" },
          { menu: "/ip/firewall/filter", ref: "aw:rule:no-tiktok-kids", op: "set",
            sentence: "Change protection rule 'No TikTok for kids': time → at any time" },
        ],
        hash: "e2e-drift-hash",
      });
    }
    // M5c (spec §2.5): two settings in the current version that need
    // attention, so the Maintain axe scan covers that card too.
    if (path === "/intent/attention") {
      return json(200, {
        problems: [
          { path: "devices[old-tv].notes",
            message: "The note on 'Old TV' has a hidden character in it, such as a tab or a line break: type it again without one." },
          { path: "router.timezone",
            message: "The time zone 'London' isn't one the router knows: use a name from its list, like Europe/London, or UTC." },
        ],
      });
    }
    // M5c (spec §2.8, PW-51): the lists the take-over's time zone and
    // country selects and the radio cards' selects offer, cut short: the
    // fixtures' own place, which is also where the take-over's suggestion
    // checks put the browser (launch-safety spec T9), UTC, and the longest
    // name each real list holds, the widest option a select of them can
    // have. Every channel is named the same width ("5825 MHz"), and each
    // band's widths are all of them, which a channel takes unless its
    // country limits it.
    if (path === "/intent/choices") {
      return json(200, {
        timeZones: ["America/Argentina/ComodRivadavia", "Europe/London", "UTC"],
        countries: ["Saint Helena, Ascension and Tristan da Cunha", "United Kingdom"],
        channels: { "2g": [2412, 2437, 2472], "5g": [5180, 5500, 5825] },
        widths: { "2g": ["20mhz", "20/40mhz"], "5g": ["20mhz", "20/40mhz", "20/40/80mhz"] },
        // The one country that adds channels, and its real two (A3).
        extraChannels: { "United Kingdom": { "5g": [5845, 5865] } },
        // The one country that limits a channel's widths, and its real three.
        channelWidths: { "United Kingdom": { "5g": {
          "5825": ["20mhz", "20/40mhz"], "5845": ["20mhz", "20/40mhz"], "5865": ["20mhz"] } } },
      });
    }
    // Task 22: one item of each of spec §6's three levels, so both the
    // Maintain and take-over-done axe scans cover a populated security card
    // (its dot-plus-word rows and the "Fix this" button), not just the
    // never-checked empty state.
    if (path === "/audit") return json(200, auditReport);
    // The whole view GET /network answers with (Task 23), so the Network axe
    // scan covers all four kinds of card the screen now renders: the internet
    // connection, two networks (one with wired ports, one with a free port to
    // offer and a taken one to refuse), both radios, and two SSIDs — the guest
    // one so the guest on/off switch renders too. pending is true so the
    // "Review & apply" card is scanned as well. (Hoisted to the networkView
    // const so Wave B1's SSID-write mock can re-answer it with one field
    // turned over; the answers here are unchanged.)
    if (path === "/network") return json(200, networkView);
    // Every method answers the read view, writes included: no e2e test saves
    // a rule, so the rules-patch envelope the screen reads after one — draft,
    // addressed, nextJoin (api.ts's RulesResult) — is not modelled here. The
    // copy those fields feed is covered in Rules.test.tsx.
    if (path === "/rules") return json(200, rulesView);
    // Task 10: the VPN screen's read model, populated by vpnView above.
    // Every method answers the read view, writes included — no e2e test adds
    // a device, so the one-time config response is not modelled here; the
    // QR panel's copy is covered in VPN.test.tsx.
    if (path === "/vpn") return json(200, vpnView);
    // P12's "Stop this set-up". handleTakeoverAbandon answers 204 with no body
    // (internal/api/takeover.go:131-138) and api.abandonTakeover is a req<void>,
    // so answering the status JSON here would test a shape the server never sends.
    if (path === "/takeover" && method === "DELETE") {
      return route.fulfill({ status: 204, body: "" });
    }
    // P3's "Close this set-up": handleTakeoverClose answers 204 with no body.
    if (path === "/takeover/close" && method === "POST") return route.fulfill({ status: 204, body: "" });
    // A job already at "preflight" with a blocker-free facts/intent pair, so
    // the Takeover axe scan covers the populated "What we found" card, not
    // the empty sign-in screen.
    if (path === "/takeover") {
      return json(200, {
        id: 1, active: true, state: "preflight", step: "preflight", startedAt: new Date().toISOString(),
        facts: takeoverPreflight, intent: takeoverIntent,
        messages: [{ jobId: 1, step: "preflight", status: "ok" }], needsPassword: false,
      });
    }
    return json(200, {});
  });
}

// Task 10 fix round 1: the VPN's OFF state — the endpoint fieldset of radios,
// the conditionally revealed hostname input, and the carrier-NAT warning —
// was never scanned, because mockAPI's own /vpn route only ever answers with
// the VPN on. Layered the same way mockProtectLogOff and mockTakeoverDone
// are: registered after mockAPI, so its own more specific route for exactly
// /api/v1/vpn is tried first. natKind stays a known "carrier" so the carrier
// message renders in the scan; the "axe: /vpn off" test reveals the hostname
// input before scanning.
export async function mockVpnOff(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/vpn",
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ ...vpnView, enabled: false, endpointMode: "", endpointHost: "", peers: [] }),
      }),
  );
}

// Launch-safety spec O6: the router's internet address is a private one, so
// another router or modem stands in front of it, and the screen says what
// opens it: a port forward of the WireGuard port to the address, or bridge
// mode. mockAPI's own view is carrier-grade NAT, so this message would never
// be scanned or measured. 10.73.31.114 is the bench router's address behind
// the home router (bench 2026-09-27). Layered the same way mockVpnOff is:
// registered after mockAPI, so its more specific route for exactly
// /api/v1/vpn is tried first.
export async function mockVpnBehindARouter(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/vpn",
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ ...vpnView, natKind: "private", wanAddress: "10.73.31.114" }),
      }),
  );
}

// Wave A: a fresh load onto a parked enable draft. VPN.tsx summons the tray
// from the view's own flag (`v.enablePending`), not only from an in-session
// action, so this is the state a household sees after enabling remote access
// and reloading. Layered the same way mockVpnOff is: registered after
// mockAPI, so its more specific route for exactly /api/v1/vpn is tried first.
export async function mockVpnEnablePending(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/vpn",
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ ...vpnView, enablePending: true }),
      }),
  );
}

// Task 10: layers the peer WRITES over mockAPI's own /vpn answers, whose
// comment is explicit that no e2e test had ever added a device — every
// method answered the read view, writes included, so a replace's POST would
// hand back a VPNView with no config and the one-time panel would render
// nothing. The config's PublicKey line is the real wire length (~88 chars of
// base64): the line vpn.spec.ts relies on to prove the config's box wraps
// instead of scrolling the page. Registered after mockAPI, so its two more
// specific routes win.
const createdConfig = [
  "[Interface]",
  "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
  "Address    = 10.44.0.2/32",
  "DNS        = 10.44.0.1",
  "",
  "[Peer]",
  "PublicKey           = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
  "Endpoint            = abc123.sn.mynetname.net:13231",
  "AllowedIPs          = 0.0.0.0/0",
  "PersistentKeepalive = 25",
].join("\n");

export async function mockVpnPeerWrite(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/vpn/peers",
    (route) =>
      route.fulfill({
        status: 201,
        contentType: "application/json",
        body: JSON.stringify({ key: "pub-new", name: "Ada's phone", config: createdConfig }),
      }),
  );
  await page.route(
    (url) => url.pathname.startsWith("/api/v1/vpn/peers/"),
    (route) => route.fulfill({ status: 204, body: "" }),
  );
}

// mockTakeoverDone layers the wizard's finished last step over mockAPI's own
// /takeover response (which otherwise never gets past "preflight"). Task 17's
// review hand-off: the done step's own cards — the Wi-Fi QR codes, "If you
// ever lose Amberwall" (T6) and the before/after snapshot downloads, and now
// the security card — had never been axe-scanned, because the shared fixture
// had nothing that could reach "done". Registered after mockAPI, so its own
// more specific route for exactly /api/v1/takeover is tried first (same
// layering mockDeviceDetailExtras below uses).
export async function mockTakeoverDone(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(takeoverDoneStatus) }),
  );
}

// The same done step for a router with no radios (Any MikroTik spec D4):
// no Wi-Fi dl and no QR figures — the step says what the router connects
// over instead. takeoverDoneStatus's shape, with the wired part and the
// radio-less settings. Registered after mockAPI, so its own route for
// exactly /api/v1/takeover wins, as mockTakeoverDone's does.
export async function mockTakeoverNoRadiosDone(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          ...takeoverDoneStatus,
          facts: { ...takeoverPreflight, board: wiredHardware.board, hardware: wiredHardware },
          intent: wiredIntent,
        }),
      }),
  );
}

// Wave A: the wizard's review step, reached the way a household reaches it —
// the network step's Continue (PUT /takeover/intent, then POST
// /takeover/review) — because the script disclosure only renders there, and
// its lines are far longer than any phone column (F7's +1,085 px was
// measured on this pre). The GET /takeover answer turns over from the
// network step to the review step when the intent PUT lands, the way the
// server's own state machine turns the page. Registered after mockAPI, so
// its routes win.
const takeoverReview = {
  dryRun: [
    "/interface/wifi set [ find default-name=wifi1 ] configuration.mode=ap configuration.ssid=Amberwall security.authentication-types=wpa2-psk,wpa3-psk channel.band=5ghz-ax .skip-dfs-channels=10min-cac disabled=no",
    "/interface/wifi security set [ find default-name=wifi1-security ] authentication-types=wpa2-psk,wpa3-psk passphrase=•••••••• ft=over-ds",
    "/interface/wifi set [ find default-name=wifi2 ] configuration.mode=ap configuration.ssid=Amberwall Guest security.authentication-types=wpa2-psk disabled=no",
  ].join("\n"),
  script: [
    "/interface/wifi security set [ find default-name=wifi1-security ] authentication-types=wpa2-psk,wpa3-psk passphrase=amber-cedar-harbour-maple-42 ft=over-ds ft-over-ds=yes",
    "/interface/wifi set [ find default-name=wifi1 ] configuration.mode=ap configuration.ssid=Amberwall channel.band=5ghz-ax .skip-dfs-channels=10min-cac disabled=no comment=aw:wifi:cfg:home:5g",
    "/interface/wifi security add authentication-types=wpa2-psk passphrase=velvet-orchid-pebble-yarrow-17 name=aw-wifi-sec-guest comment=aw:wifi:sec:guest",
    "/interface/wifi set [ find default-name=wifi2 ] configuration.mode=ap configuration.ssid=Amberwall Guest security=aw-wifi-sec-guest disabled=no comment=aw:wifi:cfg:guest:5g",
    "/system/reboot",
  ].join("\n"),
  routerBackup: "backup-before-amberwall-2026-09-22-0800.rsc",
  phrase: "take over",
};

export async function mockTakeoverReview(page: Page) {
  let reviewed = false;
  const status = (state: string, step: string) => ({
    id: 1, active: true, state, step, startedAt: new Date().toISOString(),
    facts: takeoverPreflight, intent: takeoverIntent, messages: [], needsPassword: false,
  });
  await page.route(
    (url) => url.pathname === "/api/v1/takeover/intent",
    (route) => {
      reviewed = true;
      return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(status("configured", "network")) });
    },
  );
  await page.route(
    (url) => url.pathname === "/api/v1/takeover/review",
    (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(takeoverReview) }),
  );
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(reviewed ? status("reviewed", "review") : status("configured", "network")),
      }),
  );
}

const group = { id: 1, name: "Living room", icon: "" };
const secondDevice = {
  id: 2, mac: "11:22:33:44:55:66", name: "Aadith's iPad (randomized private address)", icon: "", vendor: "Apple", hostname: "Aadiths-iPad",
  groupId: null, firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(), online: false,
  randomized: true, mergedInto: null, notes: "", notifyPresence: false, presenceOnlineS: null, presenceOfflineS: null,
};

// mockDeviceDetailExtras layers a real group, a second device (a merge
// candidate) and one presence-history entry on top of mockAPI's responses,
// for the DeviceDetail (/devices/1) axe scan only — so its group select,
// merge-into dropdown and presence list all render populated rows instead
// of their "No group" / "Choose device…" / "Nothing yet" empty states.
// Routes registered later are tried first, so callers that never call this
// (the other five axe screens, the smoke test) see mockAPI's plain
// responses, unchanged.
export async function mockDeviceDetailExtras(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/groups",
    (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify([group]) }),
  );
  await page.route(
    (url) => url.pathname === "/api/v1/devices" && url.searchParams.get("merged") === "0",
    (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify([device, secondDevice]) }),
  );
  await page.route(
    (url) => url.pathname === "/api/v1/devices/1",
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          device: { ...device, ...deviceControl },
          ips: [{ ip: "192.168.88.50", validFrom: device.firstSeen, validTo: null }],
          wifi: null,
          presence: [{ deviceId: device.id, state: "online", at: device.lastSeen }],
          // This layer overrides mockAPI's own /devices/1 body, so it has to
          // carry the Threats section's numbers too (Task 17) — and, for the
          // same reason, Task 14's Usage totals and Destinations rows, which
          // render nothing at all from a body that has neither.
          threats: { blockedLastDay: 4, bypassLastDay: 2, lastAt: new Date().toISOString() },
          usage: { now: { upBps: 1200, downBps: 8_400_000, at: new Date().toISOString() }, today: { up: 640_000_000, down: 3_100_000_000 }, week: { up: 4_100_000_000, down: 22_000_000_000 }, month: { up: 15_000_000_000, down: 88_000_000_000 }, lookupLogOff: false },
          destinations: [{ name: "video.example", address: "", port: 443, proto: "tcp", up: 12_000_000, down: 2_100_000_000, conns: 14 }, { name: "", address: "203.0.113.9", port: 8443, proto: "tcp", up: 3_000_000, down: 22_000_000, conns: 2 }],
        }),
      }),
  );
}

// mockDevicePaused layers a paused device over the two /devices/1 bodies
// above, for the Pause card's other state: "Paused until …" with a Resume
// button, where the scans above see the four durations. Registered after
// mockDeviceDetailExtras, so its own route wins.
export async function mockDevicePaused(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/devices/1",
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          device: { ...device, ...deviceControl, paused: true, pausedUntil: new Date(Date.now() + 1800000).toISOString() },
          ips: [{ ip: "192.168.88.50", validFrom: device.firstSeen, validTo: null }],
          wifi: null,
          presence: [{ deviceId: device.id, state: "online", at: device.lastSeen }],
          threats: { blockedLastDay: 4, bypassLastDay: 2, lastAt: new Date().toISOString() },
          usage: { now: { upBps: 1200, downBps: 8_400_000, at: new Date().toISOString() }, today: { up: 640_000_000, down: 3_100_000_000 }, week: { up: 4_100_000_000, down: 22_000_000_000 }, month: { up: 15_000_000_000, down: 88_000_000_000 }, lookupLogOff: false },
          destinations: [{ name: "video.example", address: "", port: 443, proto: "tcp", up: 12_000_000, down: 2_100_000_000, conns: 14 }],
        }),
      }),
  );
}

// ─── Wave B1: the real-browser focus pins (focus.spec.ts) ──────────────────
// Three write paths a keyboard-only pin needs, layered the way
// mockVpnEnablePending and mockTakeoverReview are: registered after mockAPI,
// so their more specific routes win, and each stateful flip turns over the
// way the server's own state machine does — a read after a write answers the
// written state, never the old one.

// §5a, the Devices row pause: POST /devices/1/pause answers 202 — the apply
// runs behind it, reported on the "apply" stream event — so the stream route
// turns over with it: the next EventSource reconnect carries the terminal
// apply, exactly as the daemon's own feed would, and GET /devices reads back
// paused so the row's control is named "Resume …" only after the state has
// really landed.
export async function mockDevicesPauseFlow(page: Page) {
  let paused = false;
  await page.route("**/api/v1/devices/1/pause", (route) => {
    paused = true;
    return route.fulfill({ status: 202, contentType: "application/json",
      body: JSON.stringify({ paused: true, until: new Date(Date.now() + 1800000).toISOString() }) });
  });
  await page.route((url) => url.pathname === "/api/v1/devices", (route) =>
    route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify(paused
        ? [{ ...device, paused: true, pausedUntil: new Date(Date.now() + 1800000).toISOString() }]
        : [device]) }));
  await page.route((url) => url.pathname === "/api/v1/stream", (route) => {
    const apply = paused
      ? `\n\nevent: apply\ndata: ${JSON.stringify({ phase: "done", index: 1, total: 1 })}\n\n`
      : "";
    return route.fulfill({ status: 200, contentType: "text/event-stream",
      body: `event: status\ndata: ${JSON.stringify(status)}\n\n${apply}` });
  });
}

// §5b, the Protect lookups log switch: the OFF write is a host setting
// applied at once (D3), so PATCH /protect/log flips what the next GET
// /protect answers — the card re-reads after the save (saveLog → load) and
// the checkbox may only read unchecked once the server has it.
export async function mockProtectLogSave(page: Page) {
  let logOn = true;
  await page.route("**/api/v1/protect/log", (route) => {
    logOn = false;
    return route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({ enabled: false, retentionDays: 7, storedRows: 1200 }) });
  });
  await page.route((url) => url.pathname === "/api/v1/protect", (route) =>
    route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({ ...protectView, log: { ...protectView.log, enabled: logOn } }) }));
}

// §5c, the Network screen's main Wi-Fi name save: PATCH /network parks the
// draft (the Draft envelope mockAPI's own write answers would carry) and the
// next GET /network reads the written name back, so the Save button's
// useDirty baseline moves and it reads not-dirty — aria-disabled="true" —
// only after the server really has it.
export async function mockNetworkSsidWrite(page: Page) {
  let homeName = "MyHome";
  await page.route("**/api/v1/network", (route) => {
    if (route.request().method() === "PATCH") {
      const body = route.request().postDataJSON() as { ssid?: { name?: string } };
      if (typeof body?.ssid?.name === "string") homeName = body.ssid.name;
      return route.fulfill({ status: 200, contentType: "application/json",
        body: JSON.stringify({ at: new Date().toISOString(), user: "ajay", source: "network",
          baseVersion: 1, intent: "schemaVersion: 1\n" }) });
    }
    return route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({
        ...networkView,
        ssids: networkView.ssids.map((s) => (s.key === "home" ? { ...s, name: homeName } : s)),
      }) });
  });
}

// ─── Wave B2: the Settings focus pins ───────────────────────────────────────

// A populated Groups card for the Settings (c) pin: one group, removable.
// The DELETE turns the read over the way the server's own state machine
// would — the reload after the confirmed delete answers no groups, so the
// row (and the Remove button the dialog restored focus to) is really gone.
export async function mockSettingsGroup(page: Page) {
  let hasGroup = true;
  await page.route("**/api/v1/groups", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(hasGroup ? [{ id: 1, name: "Living room", icon: "" }] : []),
    }),
  );
  await page.route((url) => url.pathname === "/api/v1/groups/1", (route) => {
    hasGroup = false;
    return route.fulfill({ status: 204, body: "" });
  });
}

// ─── M5c: the router's identity ─────────────────────────────────────────────

// The Router screen while the router's identity is unconfirmed (spec §3.6),
// for a cause that offers the way out, so a scan covers the card and its Set
// up again. Layered the same way mockVpnOff is: registered after mockAPI, so
// its own route for exactly /api/v1/router is tried first; anything but a
// read falls back to mockAPI's.
export async function mockRouterUnconfirmed(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/router",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({
              ...routerInfo,
              trust: { state: "unconfirmed", cause: "hostkey_changed",
                presented: "22743c1d47f4bf0ec9156c831b73cbad3ae92b9cef6ee020906c18a7436c38db",
                checkedAt: new Date().toISOString() },
            }),
          })
        : route.fallback(),
  );
}

// ─── Launch-safety spec O1: a different router ─────────────────────────────

// The router connected is not the one Amberwall set up (spec O1), so
// Amberwall only reads from it: GET /router says so, with the serial of the
// router Amberwall set up for Maintain's frozen banner, and the pending
// change's review is refused with 409 different-router, as the real route
// refuses it. Discard works: the DELETE answers 204, and the change is gone
// after it. Layered the way mockRouterUnconfirmed is: registered after
// mockAPI, so its own routes are tried first; anything else falls back to
// mockAPI's.
export async function mockDifferentRouter(page: Page) {
  let discarded = false;
  await page.route(
    (url) => url.pathname === "/api/v1/router",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({ ...routerInfo, managed: false, differentRouter: true, setUpSerial: "TESTSERIAL013" }),
          })
        : route.fallback(),
  );
  await page.route(
    (url) => url.pathname === "/api/v1/draft/preview",
    (route) =>
      route.fulfill({
        status: 409,
        contentType: "application/json",
        body: JSON.stringify({
          error: "This isn't the router Amberwall set up, so Amberwall only reads from it. To manage it, set it up " +
            "from scratch, or adopt it on Maintain. Your settings are kept.",
          code: "different-router",
        }),
      }),
  );
  await page.route(
    (url) => url.pathname === "/api/v1/draft",
    (route) => {
      if (route.request().method() === "DELETE") {
        discarded = true;
        return route.fulfill({ status: 204, body: "" });
      }
      if (discarded) {
        return route.fulfill({ status: 404, contentType: "application/json",
          body: JSON.stringify({ error: "there is no pending change" }) });
      }
      return route.fallback();
    },
  );
}

// ─── Launch-safety spec T11: a router newer than any tested ────────────────

// The router runs a RouterOS newer than any Amberwall has been tested with
// (spec T11), so GET /router carries the daemon's warning, which the Router
// screen shows. Layered the way mockRouterUnconfirmed is: registered after
// mockAPI, so its own route for exactly /api/v1/router is tried first;
// anything but a read falls back to mockAPI's.
export async function mockRouterVersionWarning(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/router",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({
              ...routerInfo,
              versionWarning: "This router runs RouterOS 7.25. Amberwall has been tested with versions up to " +
                "7.24.5. Newer versions usually work.",
            }),
          })
        : route.fallback(),
  );
}

// ─── Any MikroTik spec D3: the experimental board ───────────────────────────

// The Router screen's lasting line for a board Amberwall has not been
// tested on: the engine's last read carries the board and its experimental
// flag, both on the wire (internal/api/status.go, both omitempty), and the
// line adds no control. Layered the way mockRouterVersionWarning is:
// registered after mockAPI, so its own route for exactly /api/v1/router is
// tried first; anything but a read falls back to mockAPI's.
export async function mockRouterExperimental(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/router",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({ ...routerInfo, board: "hEX SQ", experimental: true }),
          })
        : route.fallback(),
  );
}

// ─── M5c: reset and restore ─────────────────────────────────────────────────

// The take-over's first step offering the settings Amberwall kept (spec §3.9),
// beside a fresh start, so a scan covers the offer. Layered the way
// mockRouterUnconfirmed is: registered after mockAPI, so its own route for
// exactly /api/v1/takeover is tried first; anything but a read falls back to
// mockAPI's.
export async function mockTakeoverOffer(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({
              id: 1, active: true, state: "preflight", step: "preflight", startedAt: new Date().toISOString(),
              facts: takeoverPreflight, intent: takeoverIntent,
              restore: { version: 7, savedAt: "2026-08-28T12:00:00Z" },
              messages: [{ jobId: 1, step: "preflight", status: "ok" }], needsPassword: false,
            }),
          })
        : route.fallback(),
  );
}

// The same offer, with the restore's notes (Any MikroTik spec D3's
// fitSaved): the settings were kept for an ax3, and this router — a 2.4
// GHz-only board with four ports — has no 5 GHz radio and no ether5, so the
// restore leaves the guest network's 5 GHz band out and ether5 out of Home.
// One muted sentence each, said under the offer, in the server's words
// (internal/takeover/saved.go). Layered the way mockTakeoverOffer is.
export async function mockTakeoverRestoreLeft(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({
              id: 1, active: true, state: "preflight", step: "preflight", startedAt: new Date().toISOString(),
              facts: { ...takeoverPreflight, board: "hAP ac lite",
                hardware: { board: "hAP ac lite", ports: ["ether1", "ether2", "ether3", "ether4"],
                  radios: { "2g": { interface: "wifi2", band: "2ghz-ac" } } } },
              intent: takeoverIntent,
              restore: { version: 7, savedAt: "2026-08-28T12:00:00Z", left: [
                "Amberwall Guest won't come back on 5 GHz: this router has no 5 GHz radio.",
                "Port ether5 won't come back to Home: this router has no ether5.",
              ] },
              messages: [{ jobId: 1, step: "preflight", status: "ok" }], needsPassword: false,
            }),
          })
        : route.fallback(),
  );
}

// ─── Launch safety: the country and the time zone, asked ───────────────────

// The take-over's network step with neither chosen (launch-safety spec T9):
// the settings Start offers name no time zone, and no radio has a country,
// so both selects say "Not chosen yet", each with this browser's suggestion
// beside it. Continue answers with the server's own refusal of them, which
// the step says beside each select. Layered the way mockTakeoverOffer is:
// registered after mockAPI, so its own routes are tried first.
export async function mockTakeoverUnchosen(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/takeover/intent",
    (route) =>
      route.fulfill({
        status: 400,
        contentType: "application/json",
        body: JSON.stringify({
          error: "The router needs a time zone, like Europe/London.",
          problems: [
            { path: "router.timezone", message: "The router needs a time zone, like Europe/London." },
            { path: "wifi.radios[2g].country", message: "The 2.4 GHz radio needs the country the router is in, like United Kingdom." },
            { path: "wifi.radios[5g].country", message: "The 5 GHz radio needs the country the router is in, like United Kingdom." },
          ],
        }),
      }),
  );
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({
              id: 1, active: true, state: "configured", step: "preflight", startedAt: new Date().toISOString(),
              facts: takeoverPreflight, intent: takeoverIntent.replace(", timezone: Europe/London", ""),
              messages: [], needsPassword: false,
            }),
          })
        : route.fallback(),
  );
}

// ─── Launch safety: a router whose network is not 192.168.88.x ─────────────

// The take-over's first step for a computer on the router's own Wi-Fi, on a
// network the router already numbers 192.168.20.0/24 (launch-safety spec
// T1): the card says the server's note that the guest network moved out of
// the way, muted, and a warning in the warning style. The warning is T7's
// Wi-Fi one, which the server writes from T7 on. Layered the way
// mockTakeoverOffer is: registered after mockAPI, so its own route for
// exactly /api/v1/takeover is tried first; anything but a read falls back
// to mockAPI's.
export async function mockTakeoverNotes(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({
              id: 1, active: true, state: "preflight", step: "preflight", startedAt: new Date().toISOString(),
              facts: {
                ...takeoverPreflight, hostIp: "192.168.20.50", managementFromWan: false,
                host: { side: "lan", subnet: "192.168.20.0/24", routerAddress: "192.168.20.1",
                  mac: "3C:22:FB:00:00:01", onWifi: true, ssid: "Home" },
                notes: ["Amberwall chose 10.20.0.0/24 for the guest network, because 192.168.20.0/24 is already in use."],
                warnings: [
                  'The computer running Amberwall is connected to this router over Wi-Fi ("Home"). The set-up ' +
                    "restarts the router and replaces its Wi-Fi, so that computer will lose its connection part-way " +
                    "through. Plug it into one of the router's network ports with a cable before you start.",
                ],
              },
              intent: takeoverIntent,
              messages: [{ jobId: 1, step: "preflight", status: "ok" }], needsPassword: false,
            }),
          })
        : route.fallback(),
  );
}

// ─── Any MikroTik spec D3: the untested router and the gates ────────────────

// The found card for a model Amberwall has not been tested on (spec D3):
// the server computes the warning when it shows the card, never stores it
// (internal/takeover/job.go), and every way on posts the tick's acceptance
// first. The POST /takeover/accept-untested turns the GET over the way the
// renumber mock's PUT does: the answer after the tick carries
// untestedAccepted, and the tick is gone. The board is one Amberwall has
// not benched, and the part the offered settings carry has no radios — an
// untested board is under no table (spec D1), and this one is wired.
// Layered the way mockTakeoverNotes is: registered after mockAPI, so its
// own routes are tried first; anything but a read or the acceptance falls
// back to mockAPI's.
const untestedWarning =
  "Amberwall hasn't been tested on the hEX SQ. If setting it up fails, Amberwall offers to put back the settings " +
  "the router has now. If that fails too, the router's reset button returns it to MikroTik's own settings.";
export async function mockTakeoverUntested(page: Page) {
  let accepted = false;
  const status = () => ({
    id: 1, active: true, state: "preflight", step: "preflight", startedAt: new Date().toISOString(),
    untested: true,
    facts: { ...takeoverPreflight, board: "hEX SQ", hardware: wiredHardware,
      internet: { port: "ether1", state: "connected" },
      warnings: [untestedWarning], untestedAccepted: accepted },
    intent: wiredIntent,
    messages: [], needsPassword: false,
  });
  await page.route(
    (url) => url.pathname === "/api/v1/takeover/accept-untested",
    (route) => {
      accepted = true;
      return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(status()) });
    },
  );
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(status()) })
        : route.fallback(),
  );
}

// The five new gates (Any MikroTik spec D3), each the found status with the
// gate's blocker and the server's own sentence for it (internal/takeover/
// preflight.go, internet.go) — the same checks the server runs, so the
// sentences are copied, not invented. A gate's card offers Check again and
// nothing else, so each mock is a found read alone; anything else falls
// back to mockAPI's. Each board's part says what the gate's sentence does:
// a 128 MiB ac board, an old-wireless board whose Wi-Fi the finder leaves
// out, a one-port wired board, an LTE box, and a wired board whose internet
// arrives on a VLAN.
type TakeoverGateStatus = {
  id: number; active: boolean; state: string; step: string; startedAt: string;
  facts: {
    board: string; model: string; version: string; channel: string; deviceMode: string;
    hardware: { board: string; ports: string[]; radios: Record<string, { interface: string; band: string }> };
    hostIp: string; managementFromWan: boolean; blocker: string; blockerHelp: string;
  };
  intent: string;
  messages: { jobId: number; step: string; status: string }[];
  needsPassword: boolean;
};
function gateStatus(blocker: string, blockerHelp: string, board: string, ports: string[],
  radios: Record<string, { interface: string; band: string }>): TakeoverGateStatus {
  return {
    id: 1, active: true, state: "preflight", step: "preflight", startedAt: new Date().toISOString(),
    facts: { ...takeoverPreflight, board, hardware: { board, ports, radios }, blocker, blockerHelp },
    intent: takeoverIntent,
    messages: [{ jobId: 1, step: "preflight", status: "ok" }], needsPassword: false,
  };
}
function mockGate(page: Page, status: TakeoverGateStatus) {
  return page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(status) })
        : route.fallback(),
  );
}
export const mockTakeoverGateNotEnoughMemory = (page: Page) =>
  mockGate(page, gateStatus("not-enough-memory",
    "This router has 128 MiB of memory. Amberwall needs a router with 1 GB or more.",
    "hAP ac2",
    ["ether1", "ether2", "ether3", "ether4", "ether5"],
    { "2g": { interface: "wifi2", band: "2ghz-ac" }, "5g": { interface: "wifi1", band: "5ghz-ac" } }));
export const mockTakeoverGateOldWifi = (page: Page) =>
  mockGate(page, gateStatus("old-wifi",
    "This router's Wi-Fi uses MikroTik's older Wi-Fi software, which Amberwall can't set up. If MikroTik's newer " +
    "Wi-Fi package (wifi-qcom or wifi-qcom-ac) supports this model, install it in place of the old one. If you " +
    "don't use this router's Wi-Fi, uninstall the old 'wireless' package. Then check again.",
    "hAP ac",
    ["ether1", "ether2", "ether3", "ether4", "ether5"],
    {}));
export const mockTakeoverGateNothingForHome = (page: Page) =>
  mockGate(page, gateStatus("nothing-for-home",
    "This router has one Ethernet port and no Wi-Fi Amberwall can set up, so once the internet has that port, " +
    "there's nothing left for your home.",
    "hEX",
    ["ether1"],
    {}));
export const mockTakeoverGateInternetNotEthernet = (page: Page) =>
  mockGate(page, gateStatus("internet-not-ethernet",
    "This router's internet comes in over lte1, which is mobile data. Amberwall needs it to come in on an Ethernet port.",
    "wAP LTE kit",
    ["ether1", "ether2"],
    {}));
export const mockTakeoverGateInternetVlan = (page: Page) =>
  mockGate(page, gateStatus("internet-vlan",
    "This router's internet comes in on a VLAN (vlan2, on ether1). Amberwall can't set up an internet connection " +
    "that needs a VLAN yet.",
    "hEX",
    ["ether1", "ether2", "ether3", "ether4", "ether5"],
    {}));

// The finder's "couldn't tell" (Any MikroTik spec D2): no port found, and
// the link states the found card's Internet row names — the ports with a
// cable in. Layered the way the gates are: registered after mockAPI, so its
// own route for exactly /api/v1/takeover is tried first; anything but a
// read falls back to mockAPI's.
export async function mockTakeoverInternetUnknown(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({
              id: 1, active: true, state: "preflight", step: "preflight", startedAt: new Date().toISOString(),
              facts: { ...takeoverPreflight,
                internet: { state: "unknown" },
                links: { ether1: false, ether2: true, ether3: true, ether4: false, ether5: false } },
              intent: takeoverIntent,
              messages: [{ jobId: 1, step: "preflight", status: "ok" }], needsPassword: false,
            }),
          })
        : route.fallback(),
  );
}

// The renumber warning (launch-safety spec T1): Amberwall's computer is at
// 10.10.0.50 on the router's own 10.10.0.0/24, and the settings put the main
// network on 192.168.88.0/24, as Defaults does when it falls back from the
// range the router has. The network step says the warning under the main
// network's subnet, behind More settings, and the review step says it again
// above the confirmation phrase. The GET /takeover answer turns over to the
// review step when the settings land, as mockTakeoverReview's does.
const renumberWarning =
  "The computer running Amberwall is on this network now, at 10.10.0.50. After this change it needs a new " +
  "address, which it gets the next time it renews its lease. If Amberwall can't find the router after the " +
  "restart, unplug that computer's network cable for ten seconds, then press Check again. If you open " +
  "Amberwall by its address, that address changes too, and AW_BASE_URL, which notification links use, may " +
  "need updating. Under Docker, put the new address in .env as AW_BIND_ADDR, then run docker compose up -d.";
const renumberIntent = `${takeoverIntent}networks:
  - key: main
    name: Home
    kind: main
    vlan: 1
    subnet: 192.168.88.0/24
    gateway: 192.168.88.1
    dhcp: {rangeStart: 192.168.88.100, rangeEnd: 192.168.88.254, leaseTime: 1d}
    ports: [ether2, ether3, ether4, ether5]
    mdnsRelay: false
`;

export async function mockTakeoverRenumber(page: Page) {
  let reviewed = false;
  const status = (state: string, step: string) => ({
    id: 1, active: true, state, step, startedAt: new Date().toISOString(),
    facts: { ...takeoverPreflight, hostIp: "10.10.0.50", managementFromWan: false,
      host: { side: "lan", subnet: "10.10.0.0/24", routerAddress: "10.10.0.1" } },
    intent: renumberIntent, warnings: [{ path: "networks[main].subnet", message: renumberWarning }],
    messages: [], needsPassword: false,
  });
  await page.route(
    (url) => url.pathname === "/api/v1/takeover/intent",
    (route) => {
      reviewed = true;
      return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(status("configured", "network")) });
    },
  );
  await page.route(
    (url) => url.pathname === "/api/v1/takeover/review",
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ ...takeoverReview, warnings: [renumberWarning] }),
      }),
  );
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify(reviewed ? status("reviewed", "review") : status("configured", "network")),
          })
        : route.fallback(),
  );
}

// ─── Any MikroTik spec D2: the internet port ────────────────────────────────

// The internet port's move warning, as a reload of a configured job whose
// stored settings moved the port: the server places the warning at
// wan.interface in every state (internal/takeover/facts.go), and the
// network step says it under the field. Live, the server turns the page to
// review and repeats the warning above the phrase; this is the reload view
// of the same job, whose GET answers the settings step with the warning in
// place. Layered the way mockTakeoverRenumber is: registered after mockAPI,
// so its own route for exactly /api/v1/takeover is tried first; anything
// but a read falls back to mockAPI's.
const wanMoveWarning =
  "Your internet cable is in ether1 now. When the router restarts, move it to ether2. Until you do, the router has " +
  "no internet, and the set-up waits for it.";
const takeoverWanMovedIntent = `${takeoverIntent}wan:
  interface: ether2
  type: dhcp
  ipv6: {enabled: false, prefixDelegation: true}
`;
export async function mockTakeoverWanMoved(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({
              id: 1, active: true, state: "configured", step: "network", startedAt: new Date().toISOString(),
              facts: { ...takeoverPreflight, internet: { port: "ether1", state: "connected" } },
              intent: takeoverWanMovedIntent,
              warnings: [{ path: "wan.interface", message: wanMoveWarning }],
              messages: [], needsPassword: false,
            }),
          })
        : route.fallback(),
  );
}

// The internet port's refusal: the household picked the port the computer
// running Amberwall is plugged into, and PutIntent refuses it with the
// problem at wan.interface (internal/takeover/facts.go), which the step
// says beside the field. The PUT answers the refusal; the GET answers the
// settings step, with the computer's port in the facts. Layered the way
// mockTakeoverWanMoved is.
const wanRefusal =
  "The computer running Amberwall is plugged into ether2, so that can't be the internet port. Choose another, or " +
  "plug the computer into another port first.";
const takeoverWanRefusedIntent = `${takeoverIntent}wan:
  interface: ether1
  type: dhcp
  ipv6: {enabled: false, prefixDelegation: true}
`;
export async function mockTakeoverWanRefused(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/takeover/intent",
    (route) =>
      route.fulfill({
        status: 400,
        contentType: "application/json",
        body: JSON.stringify({ error: wanRefusal, problems: [{ path: "wan.interface", message: wanRefusal }] }),
      }),
  );
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({
              id: 1, active: true, state: "configured", step: "network", startedAt: new Date().toISOString(),
              facts: { ...takeoverPreflight,
                host: { side: "lan", subnet: "192.168.88.0/24", routerAddress: "192.168.88.1", port: "ether2" },
                internet: { port: "ether1", state: "connected" } },
              intent: takeoverWanRefusedIntent,
              messages: [], needsPassword: false,
            }),
          })
        : route.fallback(),
  );
}

// A router with no radios, at the settings step (Any MikroTik spec D4): the
// Wi-Fi fields are gone and the step says what the router connects over
// instead — every port but the internet's. Layered the way
// mockTakeoverWanMoved is.
export async function mockTakeoverNoRadios(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({
              id: 1, active: true, state: "configured", step: "network", startedAt: new Date().toISOString(),
              facts: { ...takeoverPreflight, board: wiredHardware.board, hardware: wiredHardware,
                internet: { port: "ether1", state: "connected" } },
              intent: wiredIntent,
              messages: [], needsPassword: false,
            }),
          })
        : route.fallback(),
  );
}

// An out-of-date look (Any MikroTik spec D5): the daemon has been updated
// since it looked at the router, so every step the job could still take is
// refused server-side, and the wizard's Check again is Stop setting up. The
// sentence stands above whichever step the job sat at; here, the first.
// Layered the way mockTakeoverWanMoved is.
export async function mockTakeoverOutOfDate(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({
              id: 1, active: true, state: "preflight", step: "preflight", startedAt: new Date().toISOString(),
              factsOutOfDate: true,
              facts: takeoverPreflight, intent: takeoverIntent,
              messages: [{ jobId: 1, step: "preflight", status: "ok" }], needsPassword: false,
            }),
          })
        : route.fallback(),
  );
}

// The failure step for a router that ran every line of its new settings,
// which Amberwall never finished checking (launch-safety spec T1): "Finish
// setting up" first, then "Put back what you had" and "Try again", under the
// admin password field the job needs for a restore. Finish runs the set-up
// on from the wait, so the reads after it answer the job running; the other
// two fall back to mockAPI's answer, {}, and the job stays as it was.
export async function mockTakeoverUnchecked(page: Page) {
  let finishing = false;
  const startedAt = new Date().toISOString();
  const job = {
    id: 1, active: false, state: "failed", step: "verify", startedAt,
    classification: "unchecked", error: "the router has an internet address",
    facts: takeoverPreflight, intent: takeoverIntent,
    messages: [{ jobId: 1, step: "verify", status: "failed" }], needsPassword: true,
  };
  const running = {
    id: 1, active: true, state: "running", step: "wait", startedAt,
    facts: takeoverPreflight, intent: takeoverIntent, messages: [], needsPassword: false,
  };
  await page.route(
    (url) => url.pathname === "/api/v1/takeover/recover",
    (route) => {
      if (route.request().postDataJSON()?.action !== "finish") return route.fallback();
      finishing = true;
      return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(running) });
    },
  );
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(finishing ? running : job) })
        : route.fallback(),
  );
}

// ─── Launch safety: Amberwall's computer on the router's Wi-Fi ─────────────

// A job whose computer is on the router's own Wi-Fi, as Review last read it
// (launch-safety spec T7). The found card's Wi-Fi warning is mockTakeoverNotes's.
const takeoverWifiFacts = {
  ...takeoverPreflight, hostIp: "192.168.88.20", managementFromWan: false,
  host: { side: "lan", subnet: "192.168.88.0/24", routerAddress: "192.168.88.1",
    mac: "3C:22:FB:00:00:01", onWifi: true, ssid: "Home" },
  warnings: [
    'The computer running Amberwall is connected to this router over Wi-Fi ("Home"). The set-up ' +
      "restarts the router and replaces its Wi-Fi, so that computer will lose its connection part-way " +
      "through. Plug it into one of the router's network ports with a cable before you start.",
  ],
};

// The confirm step, after a reload: the found card's warning again, and the
// tick box Set up my router waits for. Layered the way mockTakeoverNotes is:
// registered after mockAPI, so its own route for exactly /api/v1/takeover is
// tried first; anything but a read falls back to mockAPI's.
export async function mockTakeoverWifiConfirm(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({
              id: 1, active: true, state: "reviewed", step: "render", startedAt: new Date().toISOString(),
              facts: takeoverWifiFacts, intent: takeoverIntent, messages: [], needsPassword: false,
            }),
          })
        : route.fallback(),
  );
}

// The failure step for a router that has not come back, whose computer was on
// its Wi-Fi: the server says the reset cut that computer off (cutOff), so its
// sentence, which names the new network to join, is the panel's own. Layered
// the way mockTakeoverWifiConfirm is.
export async function mockTakeoverWifiUnreachable(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({
              id: 1, active: false, state: "failed", step: "wait", startedAt: new Date().toISOString(),
              classification: "unreachable", cutOff: true,
              error: 'Connect the computer running Amberwall to your new Wi-Fi network, "Amberwall", with the ' +
                "password you chose, then press Check again.",
              facts: takeoverWifiFacts, intent: takeoverIntent,
              messages: [{ jobId: 1, step: "wait", status: "failed" }], needsPassword: false,
            }),
          })
        : route.fallback(),
  );
}

// ─── Launch safety: a review that expired ──────────────────────────────────

// The confirm step for a review nobody confirmed in half an hour
// (launch-safety spec T3): Set up my router answers 409 review-expired, and
// the step offers Check it again in place of the phrase. Layered the way
// mockTakeoverWifiConfirm is. The review that Check it again runs is
// takeoverReview, and a confirm after it falls back to mockAPI's.
export async function mockTakeoverReviewExpired(page: Page) {
  let expired = true;
  await page.route(
    (url) => url.pathname === "/api/v1/takeover/confirm",
    (route) =>
      expired
        ? route.fulfill({
            status: 409,
            contentType: "application/json",
            body: JSON.stringify({ error: "This review has expired. Check it again.", code: "review-expired" }),
          })
        : route.fallback(),
  );
  await page.route(
    (url) => url.pathname === "/api/v1/takeover/review",
    (route) => {
      expired = false;
      return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(takeoverReview) });
    },
  );
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) =>
      route.request().method() === "GET"
        ? route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({
              id: 1, active: true, state: "reviewed", step: "render", startedAt: new Date().toISOString(),
              facts: takeoverPreflight, intent: takeoverIntent, messages: [], needsPassword: false,
            }),
          })
        : route.fallback(),
  );
}

// ─── Launch safety: a failure's Technical details ──────────────────────────

// The take-over's first step with a password the router does not take
// (launch-safety spec T8): GET /takeover has no job, so the sign-in form
// shows, and Look at my router answers 400 sign-in-refused with the error
// behind the sentence, which the step shows under Technical details, closed.
// Layered the way mockTakeoverReviewExpired is: anything else falls back to
// mockAPI's.
export async function mockTakeoverSignInRefused(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) => {
      const method = route.request().method();
      if (method === "GET") {
        return route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({ id: 0, active: false, state: "", step: "", startedAt: "", messages: [], needsPassword: false }),
        });
      }
      if (method === "POST") {
        return route.fulfill({
          status: 400,
          contentType: "application/json",
          body: JSON.stringify({
            error: "The router did not accept that user name and password. " +
              "A router fresh from a reset uses the password on its label. Older routers have none.",
            code: "sign-in-refused",
            detail: "takeover: could not sign in to the router: ssh: handshake failed: ssh: unable to authenticate, " +
              "attempted methods [none password], no supported methods remain",
          }),
        });
      }
      return route.fallback();
    },
  );
}

// ─── Launch safety: Login's sentences ──────────────────────────────────────

// A sign-in refused for want of the authenticator code (launch-safety spec
// S6c): Login's refusals are sentences now, with the old word as the code,
// and this one also opens the code field. Layered the way mockVpnOff is:
// registered after mockAPI, so its own route for exactly /api/v1/auth/login
// is tried first.
export async function mockLoginRefused(page: Page) {
  await page.route(
    (url) => url.pathname === "/api/v1/auth/login",
    (route) =>
      route.fulfill({
        status: 401,
        contentType: "application/json",
        body: JSON.stringify({ error: "Enter the 6-digit code from your authenticator app.", code: "totp_required" }),
      }),
  );
}
