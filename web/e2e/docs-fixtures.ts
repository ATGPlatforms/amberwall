// The guide's screenshots (docs spec §3.2): the shared mocks carry a
// real-looking LAN address and people's names, and a public picture
// carries neither. This module is the screenshots' own fixture set: every
// address in 192.168.88.0/24 or the documentation ranges, no people's names,
// made-up Wi-Fi names and passphrases, and fixed dates, so the six PNGs are
// honest and every regeneration renders the same text.
import type { Page } from "@playwright/test";

const fixed = "2026-10-10T09:15:00Z";

// A hAP ax^3 on RouterOS 7.24.1, reached over a cable from 192.168.88.20.
export const docsFacts = {
  board: "hAP ax^3", model: "C53UiG+5HPaxD2HPaxD", serial: "HAP88AX34567", version: "7.24.1", channel: "stable",
  deviceMode: "advanced",
  hardware: { board: "hAP ax^3", ports: ["ether1", "ether2", "ether3", "ether4", "ether5"],
    radios: { "2g": { interface: "wifi2", band: "2ghz-ax" }, "5g": { interface: "wifi1", band: "5ghz-ax" } } },
  hostIp: "192.168.88.20", managementFromWan: false,
  // The found step's Internet row reads this; the server always sends it
  // (preflight.go's json tag has no omitempty), so a fixture without it
  // shows a row no router ever leaves blank.
  internet: { port: "ether1", state: "connected" },
  // The server always sends host too (hostside.go): this computer, on a
  // cable into ether2. The internet side is TEST-NET-3 (RFC 5737) and the MAC
  // is from RFC 7042's documentation range. The wizard reads only
  // host.onWifi, which a computer on a cable leaves out.
  host: { side: "lan", subnet: "192.168.88.0/24", routerAddress: "192.168.88.1", upstreamSubnet: "203.0.113.0/24", interface: "bridge", port: "ether2", mac: "00:00:5E:00:53:20" },
};

// A home network and a guest one: Wi-Fi names nobody uses, and passphrases
// the generator could have made (four of its words and two digits,
// internal/intent/defaults.go).
export const docsIntent = `schemaVersion: 3
router: {hardware: {board: hAP ax^3, ports: [ether1, ether2, ether3, ether4, ether5], radios: {2g: {interface: wifi2, band: 2ghz-ax}, 5g: {interface: wifi1, band: 5ghz-ax}}}, identity: amberwall-router, timezone: Europe/London}
wifi:
  ssids:
    - {key: home, name: Harbour House, passphrase: kestrel-cedar-lantern-maple-64, security: wpa2-wpa3, network: main, bands: ["2g","5g"]}
    - {key: guest, name: Harbour Guest, passphrase: quartz-meadow-thistle-ember-29, security: wpa2, network: guest, bands: ["2g","5g"]}
`;

// The network step's own intent: the same, with no time zone. Amberwall makes
// up neither a country nor a time zone (internal/intent/defaults.go), so both
// start at "Not chosen yet", each with the browser's own offer. The
// passphrases are in clear because the answer that brings the wizard to this
// step carries them; a GET after a reload masks them (maskSecrets,
// internal/takeover/job.go), and the boxes then show dots.
export const docsNetworkIntent = `schemaVersion: 3
router: {hardware: {board: hAP ax^3, ports: [ether1, ether2, ether3, ether4, ether5], radios: {2g: {interface: wifi2, band: 2ghz-ax}, 5g: {interface: wifi1, band: 5ghz-ax}}}, identity: amberwall-router}
wifi:
  ssids:
    - {key: home, name: Harbour House, passphrase: kestrel-cedar-lantern-maple-64, security: wpa2-wpa3, network: main, bands: ["2g","5g"]}
    - {key: guest, name: Harbour Guest, passphrase: quartz-meadow-thistle-ember-29, security: wpa2, network: guest, bands: ["2g","5g"]}
`;

// The job's messages in the server's own words and order
// (internal/takeover/job.go, internal/store/takeover.go): after the
// preflight's one write, each step writes "running", then "ok", and every
// write is kept. Most of them carry no words.
const foundMessages = [{ jobId: 1, step: "preflight", status: "ok", message: "" }];
const reviewMessages = [
  ...foundMessages,
  { jobId: 1, step: "snapshot", status: "running", message: "" },
  { jobId: 1, step: "snapshot", status: "ok", message: "kept a copy as aw-before-20261010-092000" },
  { jobId: 1, step: "render", status: "running", message: "" },
  { jobId: 1, step: "render", status: "ok", message: "the router can read the new configuration" },
];
const runningMessages = [
  ...reviewMessages,
  { jobId: 1, step: "reset", status: "running", message: "clearing the router" },
  { jobId: 1, step: "reset", status: "ok", message: "the router is restarting" },
  { jobId: 1, step: "wait", status: "running", message: "this takes about a minute" },
];
const doneMessages = [
  ...runningMessages,
  { jobId: 1, step: "wait", status: "ok", message: "the router is back" },
  { jobId: 1, step: "verify", status: "running", message: "" },
  { jobId: 1, step: "verify", status: "ok", message: "" },
  { jobId: 1, step: "cleanup", status: "running", message: "" },
  { jobId: 1, step: "cleanup", status: "ok", message: "" },
  { jobId: 1, step: "record", status: "running", message: "" },
  { jobId: 1, step: "record", status: "ok", message: "saved as change 1" },
  { jobId: 1, step: "audit", status: "running", message: "" },
  { jobId: 1, step: "audit", status: "ok", message: "18 checks passed, 1 worth fixing, 0 need fixing" },
];

// GET /takeover at each phase the guide pictures, in the shape the server
// answers (the same fields the shared fixtures use, none of their names).
// docsSignIn is a job the household stopped: the wizard reads "abandoned"
// as a fresh start, which is the sign-in step.
export const docsSignIn = { id: 1, active: false, state: "abandoned", step: "preflight", startedAt: fixed, messages: [] };
export const docsFound = {
  id: 1, active: true, state: "preflight", step: "preflight", startedAt: fixed,
  facts: docsFacts, intent: docsIntent,
  messages: foundMessages, needsPassword: false,
};
// The network step: saving the intent moves the state, not the step, so the
// step is still the preflight's (only persistStep sets it).
export const docsNetwork = {
  id: 1, active: true, state: "configured", step: "preflight", startedAt: fixed,
  facts: docsFacts, intent: docsNetworkIntent,
  messages: foundMessages, needsPassword: false,
};
export const docsReview = {
  id: 1, active: true, state: "reviewed", step: "render", startedAt: fixed,
  facts: docsFacts, intent: docsIntent,
  messages: reviewMessages, needsPassword: false,
};
export const docsRunning = {
  id: 1, active: true, state: "running", step: "wait", startedAt: fixed,
  facts: docsFacts, intent: docsIntent,
  messages: runningMessages, needsPassword: false,
};
export const docsDone = {
  id: 1, active: true, state: "done", step: "audit", startedAt: fixed,
  facts: docsFacts, intent: docsIntent,
  messages: doneMessages, needsPassword: false,
  // The before-Amberwall backup is locked, so the done step's card says the
  // docker exec command prints its password — the copy the guide shows.
  backupLocked: true,
};

// GET /intent/choices, the network step's own read: IntentChoices' own
// shape (api.ts), with the zones, the countries and the band tables the
// selects offer. The channels are the hAP ax^3's two bands, in the ranges
// the United Kingdom allows.
export const docsChoices = {
  timeZones: ["Europe/London", "Europe/Dublin"],
  countries: ["United Kingdom", "Ireland"],
  channels: { "2g": [2412, 2437, 2462], "5g": [5180, 5200, 5220, 5240, 5260, 5280, 5300, 5320, 5500, 5520, 5540, 5560, 5580, 5600, 5620, 5640, 5660, 5680, 5700, 5720, 5745, 5765, 5785, 5805, 5825] },
  widths: { "2g": ["20MHz"], "5g": ["20MHz", "40MHz", "80MHz"] },
  extraChannels: {},
  channelWidths: {},
};

// The done step's own audit answer: AuditChecks' nineteen items in its order
// (internal/reconcile/audit.go), for a router the guide's steps just set up,
// with a fixed checkedAt and nothing from the shared mocks (which carry a
// telnet failure no take-over would leave behind). AW_BIND_ADDR is set, as
// the install says, so Amberwall's third fact passes. The two that warn are
// the ones the guide's install leaves for later.
export const docsAudit = {
  checkedAt: "2026-10-10T11:58:00Z",
  items: [
    { id: "admin-disabled", title: "The router's built-in admin account is switched off",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
    { id: "service-user-restricted", title: "Amberwall's own router account can only be used from your network",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
    { id: "no-other-full-users", title: "Nobody else has full control of the router",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
    { id: "services-restricted", title: "Only the services you need are switched on, and only from your network",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
    { id: "ssh-strong-crypto", title: "The router refuses weak encryption for remote access",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
    { id: "discovery-services-off", title: "The router's discovery and speed-test services are off",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
    { id: "neighbour-discovery-lan", title: "The router only announces itself on your own network",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
    { id: "firewall-matches", title: "The firewall matches what Amberwall set up",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
    { id: "no-untagged-wan-accept", title: "Nothing has been let in from the internet behind Amberwall's back",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
    { id: "wifi-security", title: "Your Wi-Fi uses modern encryption and guests are kept apart",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
    { id: "syslog-arriving", title: "The router is telling Amberwall what it is doing",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
    { id: "rest-certificate", title: "Amberwall's connection to the router is still trusted",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
    { id: "ca-bundle", title: "The router has the certificates encrypted DNS needs",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
    { id: "encrypted-dns-working", title: "Lookups leave the router encrypted",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
    { id: "device-mode-guard", title: "The router allows Amberwall to protect a large change",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
    { id: "routerboard-firmware", title: "The router's firmware matches its software",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
    { id: "routeros-update", title: "The router's software is up to date",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
    { id: "amberwall-hardening", title: "Amberwall itself is set up safely",
      level: "warn",
      reason: "Not everyone who signs in to Amberwall uses two-step sign-in; Amberwall is using a certificate it made for itself, so your browser warns about it.",
      fixKind: "instruction",
      instruction: "Turn on two-step sign-in for everyone from Settings. Give Amberwall your own certificate with AW_TLS_CERT and AW_TLS_KEY." },
    { id: "internet-address-outside-networks", title: "The router's internet address is outside your own networks",
      level: "pass", reason: "", fixKind: "none", instruction: "" },
  ],
  pass: 18, warn: 1, fail: 0, notChecked: 0,
};

// mockDocsTakeover layers one phase's /takeover answer over mockAPI's own,
// exactly the way mockTakeoverDone does: registered after it, so the route
// for exactly /api/v1/takeover wins. The choices route rides along, for the
// network step's own read.
export async function mockDocsTakeover(page: Page, answer: unknown) {
  await page.route(
    (url) => url.pathname === "/api/v1/takeover",
    (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(answer) }),
  );
  await page.route(
    (url) => url.pathname === "/api/v1/intent/choices",
    (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(docsChoices) }),
  );
  // The done step's audit card reads its own report, not the shared mock's
  // (a telnet failure right after a take-over would be a lie).
  await page.route(
    (url) => url.pathname === "/api/v1/audit",
    (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(docsAudit) }),
  );
  // The done step offers a change the set-up parked as it finished, and the
  // guide's picture is of a set-up that parked none: the shared mock's
  // preview is a change that is always waiting.
  await page.route(
    (url) => url.pathname === "/api/v1/draft/preview",
    (route) => route.fulfill({ status: 404, contentType: "application/json",
      body: JSON.stringify({ error: "there is no pending change" }) }),
  );
}
