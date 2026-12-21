import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import QRCode from "qrcode";
import {
  api, ApiError, openStream, wifiQR,
  type AuditReport, type IntentChoices, type TakeoverHardware, type TakeoverPreflight, type TakeoverProgress,
  type TakeoverReview, type TakeoverStatus,
} from "../api";
import { AuditCard } from "../components/AuditCard";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { ConfirmLink } from "../components/ConfirmLink";
import { FocusOnMount } from "../components/FocusOnMount";
import { PendingBanner, usePendingCount } from "../components/PendingBanner";
import { StatusDot } from "../components/StatusDot";
import { TechnicalDetails } from "../components/TechnicalDetails";
import { Choices } from "../forms/Choices";
import { browserCountry, browserTimeZone } from "../forms/browserPlace";
import { NetworkForm, problems, type NetworkFormValue, type PortChoice } from "../forms/NetworkForm";
import { RadioForm, type RadioFormValue } from "../forms/RadioForm";
import { SSIDForm, type SSIDFormValue } from "../forms/SSIDForm";
import { problems as wanProblems, WanForm, type WanFormValue } from "../forms/WanForm";
import { errMsg, placeRefusal, technicalDetail } from "../errMsg";
import {
  classificationDetail, classificationTitle, fmtDate, isTerminalApplyPhase, ROUTER_PASSWORD_HELP, stepLabel,
} from "../format";
import { asStr, findByKey, isArr, isMap, parseYamlDocument, stringifyYaml, type YMap, type YNode } from "../yamlLite";

// PASSWORD_MASK is the exact placeholder GET /takeover substitutes for a
// passphrase the server already holds (internal/takeover, Task 10). It is
// never shown to a person as if it were a real password — but it is shown,
// deliberately, as the literal masked text: a plain-text field showing eight
// dots still reads as "this is hidden, type a new one to change it" (review
// finding, Critical).
const PASSWORD_MASK = "••••••••";

// radioSummary turns the part's radio map into the one-line sentence spec §4
// step 1 shows — no RouterOS interface names ("wifi1"), just the bands a
// person can recognise from their phone's Wi-Fi settings.
function radioSummary(hw: TakeoverHardware | undefined): string {
  const names: string[] = [];
  if (Object.keys(hw?.radios ?? {}).includes("2g")) names.push("2.4 GHz");
  if (Object.keys(hw?.radios ?? {}).includes("5g")) names.push("5 GHz");
  if (names.length === 0) return "No Wi-Fi radio — this router connects by cable only";
  return "Wi-Fi on " + names.join(" and ");
}

// hasRadios is whether the router has a Wi-Fi radio, by the part's radio map
// as radioSummary reads it. A router with none has no Wi-Fi for a device to
// rejoin, so the review and the wait say nothing about Wi-Fi.
function hasRadios(hw: TakeoverHardware | undefined): boolean {
  return Object.keys(hw?.radios ?? {}).length > 0;
}

// internetLine is the finder's answer in one line (Any MikroTik spec D2):
// the port it followed the internet to, the settings that name it without
// a route, or "couldn't tell" with the ports that have a cable in. The
// ports are named in natural order — ether2 before ether10, the way a
// household counts sockets (review R21) — not the map's sorted-key order
// the JSON arrives in.
function internetLine(facts: TakeoverPreflight): string {
  const net = facts.internet;
  if (!net) return "";
  if (net.state === "connected" && net.port) return `Comes in on ${net.port}`;
  if (net.state === "configured" && net.port) return `Set up on ${net.port}, but not connected now`;
  const live = Object.entries(facts.links ?? {})
    .filter(([, up]) => up)
    .map(([name]) => name)
    .sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  if (live.length === 0) return "Amberwall couldn't tell.";
  return `Amberwall couldn't tell. Ports with a cable in: ${live.join(", ")}.`;
}

// SHARE_CONFIRM is the share reveal's confirmation, word for word — Network's
// own SHARE_CONFIRM quotes this screen verbatim, and both now show it as the
// house dialog (ConfirmDialog) instead of window.confirm.
const SHARE_CONFIRM =
  "This shows this Wi-Fi network's password on screen as a code anyone nearby could photograph, " +
  "and records that you did. Continue?";

// PAGE_OUT_OF_DATE and REVIEW_EXPIRED are the server's own jobChangedMessage
// and reviewExpiredMessage in internal/api/takeover.go, word for word, said
// here because the wizard finds these states itself after the Wi-Fi refusal
// rather than in a refusal's body (G2); the two copies change together.
const PAGE_OUT_OF_DATE =
  "Nothing was done, because this page was out of date: its set-up has been closed, or a new one has started, " +
  "perhaps in another window.";
const REVIEW_EXPIRED = "This review has expired. Check it again.";

// StepHeading is the focus hand-off between phases: the wizard moves between
// steps by unmounting one screen and mounting the next — the exact shape that
// dropped focus to <body> on VPN (Task 10) and on Maintain's force-apply
// (Task 13) — so the new step's heading takes the focus the moment it
// appears. The heading is inert (tabIndex -1, no handler), the same contract
// as PeerQR's focusable heading: the focus is a reading position, never an
// activation risk. Steps whose landing is an outcome sentence instead —
// running's live line, the failure step's result — use FocusOnMount and a
// plain h2, so exactly one thing takes the focus per phase change.
function StepHeading({ children }: { children: ReactNode }) {
  const ref = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    ref.current?.focus();
  }, []);
  return <h2 ref={ref} tabIndex={-1}>{children}</h2>;
}

// NetworkFields is the handful of settings the network step offers, read out
// of the wider document by findByKey/asStr (web/src/yamlLite.ts) and written
// back in place by applyNetworkFields — everything else in the tree (dns,
// protect, rules, vpn, security…) passes through stringifyYaml untouched.
type NetworkFields = {
  ssidName: string; ssidPassword: string;
  guestPresent: boolean; guestOn: boolean; guestName: string; guestPassword: string;
  country: string; timezone: string;
};

const emptyNetworkFields: NetworkFields = {
  ssidName: "", ssidPassword: "", guestPresent: false, guestOn: false,
  guestName: "", guestPassword: "", country: "", timezone: "",
};

function readNetworkFields(tree: YMap): NetworkFields {
  const wifi = tree.get("wifi");
  const ssids = isMap(wifi) ? wifi.get("ssids") : undefined;
  const home = findByKey(ssids, "home");
  const guest = findByKey(ssids, "guest");
  const router = tree.get("router");
  const radios = isMap(wifi) ? wifi.get("radios") : undefined;
  let country = "";
  if (isMap(radios)) {
    for (const band of radios.values()) {
      if (isMap(band)) {
        const c = asStr(band.get("country"));
        if (c) {
          country = c;
          break;
        }
      }
    }
  }
  return {
    ssidName: asStr(home?.get("name")),
    ssidPassword: asStr(home?.get("passphrase")),
    guestPresent: guest !== undefined,
    guestOn: guest ? guest.get("enabled") !== false : false,
    guestName: asStr(guest?.get("name")),
    guestPassword: asStr(guest?.get("passphrase")),
    country,
    timezone: asStr(isMap(router) ? router.get("timezone") : undefined),
  };
}

// safeReadFields never throws: a document this screen's parser cannot make
// sense of shows blank fields rather than crashing the whole wizard — the
// server's own validation on PutIntent is the real backstop.
function safeReadFields(intentText: string | undefined): NetworkFields {
  if (!intentText) return emptyNetworkFields;
  try {
    return readNetworkFields(parseYamlDocument(intentText));
  } catch {
    return emptyNetworkFields;
  }
}

function applyNetworkFields(tree: YMap, f: Omit<NetworkFields, "guestPresent">): void {
  const wifi = tree.get("wifi");
  const ssids = isMap(wifi) ? wifi.get("ssids") : undefined;
  const home = findByKey(ssids, "home");
  if (home) {
    home.set("name", f.ssidName);
    home.set("passphrase", f.ssidPassword);
  }
  const guest = findByKey(ssids, "guest");
  if (guest) {
    guest.set("name", f.guestName);
    guest.set("passphrase", f.guestPassword);
    guest.set("enabled", f.guestOn);
  }
  const router = tree.get("router");
  if (isMap(router)) router.set("timezone", f.timezone);
  const radios = isMap(wifi) ? wifi.get("radios") : undefined;
  if (isMap(radios)) {
    for (const band of radios.values()) {
      if (isMap(band)) band.set("country", f.country);
    }
  }
}

// ── "More settings" (Task 16) ───────────────────────────────────────────
//
// The same document, read into the four shared forms of web/src/forms/ and
// written back the same way readNetworkFields/applyNetworkFields do it: in
// place, key by key, so the sections none of these forms models (dns,
// protect, rules, vpn, security, every network's vlan…) survive the round
// trip untouched. The key names are intent's own yaml tags
// (internal/intent/doc.go), not this screen's guesses:
//
//   WanForm      wan.interface, wan.type, wan.static.{address,gateway},
//                wan.pppoe.{username,password}, wan.ipv6.{enabled,prefixDelegation}
//   NetworkForm  networks[].{key,name,kind,subnet,gateway,ports,mdnsRelay}
//                and networks[].dhcp.{rangeStart,rangeEnd,leaseTime}
//   RadioForm    wifi.radios.<band>.{enabled,channelWidth,channel,txPower,country}
//   SSIDForm     wifi.ssids[].{key,name,passphrase,security,bands,hidden,
//                clientIsolation,enabled}, with "is this a guest network?"
//                taken from the kind of the network it names, as
//                intent.Validate reads it.
//
// Both write-only secrets — a Wi-Fi passphrase and the PPPoE password — are
// read as blank and written only when they are not blank, so "leave blank to
// keep the current one" is true of the document as well as of the field.
type MoreSettings = {
  wan: WanFormValue | null; // null when the document carries no wan section at all
  networks: NetworkFormValue[];
  radios: RadioFormValue[];
  ssids: SSIDFormValue[];
};

const emptyMoreSettings: MoreSettings = { wan: null, networks: [], radios: [], ssids: [] };

function asBool(v: YNode | undefined, dflt = false): boolean {
  return typeof v === "boolean" ? v : dflt;
}

// asText is asStr for a field the document may carry as a bare number.
// Every one of these is a string in intent's own schema, but a fixed Wi-Fi
// channel (5180) or transmit power (20) written by hand is a YAML number,
// and reading it as "" would quietly throw the setting away when the
// document is written back.
function asText(v: YNode | undefined): string {
  if (typeof v === "string") return v;
  if (typeof v === "number") return String(v);
  return "";
}

function asList(v: YNode | undefined): string[] {
  return isArr(v) ? v.map(asText).filter((s) => s !== "") : [];
}

// childMap is the one place this screen may add a node the document did not
// have: the `static` or `pppoe` section a connection type needs when the
// user switches to it from one that never had it.
function childMap(parent: YMap, key: string): YMap {
  const cur = parent.get(key);
  if (isMap(cur)) return cur;
  const made: YMap = new Map();
  parent.set(key, made);
  return made;
}

function readMoreSettings(tree: YMap): MoreSettings {
  const wanNode = tree.get("wan");
  let wan: WanFormValue | null = null;
  if (isMap(wanNode)) {
    const stat = wanNode.get("static");
    const pppoe = wanNode.get("pppoe");
    const ipv6 = wanNode.get("ipv6");
    const type = asText(wanNode.get("type"));
    wan = {
      iface: asText(wanNode.get("interface")),
      type: type === "static" || type === "pppoe" ? type : "dhcp",
      address: isMap(stat) ? asText(stat.get("address")) : "",
      gateway: isMap(stat) ? asText(stat.get("gateway")) : "",
      pppoeUser: isMap(pppoe) ? asText(pppoe.get("username")) : "",
      pppoePassword: "",
      ipv6: isMap(ipv6) ? asBool(ipv6.get("enabled")) : false,
      prefixDelegation: isMap(ipv6) ? asBool(ipv6.get("prefixDelegation")) : false,
    };
  }
  const networks: NetworkFormValue[] = [];
  const netsNode = tree.get("networks");
  if (isArr(netsNode)) {
    for (const n of netsNode) {
      if (!isMap(n)) continue;
      const dhcp = n.get("dhcp");
      networks.push({
        key: asText(n.get("key")),
        name: asText(n.get("name")),
        kind: asText(n.get("kind")),
        subnet: asText(n.get("subnet")),
        gateway: asText(n.get("gateway")),
        rangeStart: isMap(dhcp) ? asText(dhcp.get("rangeStart")) : "",
        rangeEnd: isMap(dhcp) ? asText(dhcp.get("rangeEnd")) : "",
        leaseTime: isMap(dhcp) ? asText(dhcp.get("leaseTime")) : "",
        ports: asList(n.get("ports")),
        mdnsRelay: asBool(n.get("mdnsRelay")),
      });
    }
  }
  const wifi = tree.get("wifi");
  const radios: RadioFormValue[] = [];
  const radiosNode = isMap(wifi) ? wifi.get("radios") : undefined;
  if (isMap(radiosNode)) {
    for (const [band, r] of radiosNode) {
      if (!isMap(r)) continue;
      radios.push({
        band,
        // An absent `enabled` is a radio that is on: intent's own zero value
        // for a rendered radio is written out, but a hand-edited document
        // that leaves it out means "as it comes".
        enabled: asBool(r.get("enabled"), true),
        channelWidth: asText(r.get("channelWidth")),
        // Read as they are written, blank included: turning a document's ""
        // into "auto" here would send back a change nobody made.
        channel: asText(r.get("channel")),
        txPower: asText(r.get("txPower")),
        country: asText(r.get("country")),
      });
    }
  }
  const ssids: SSIDFormValue[] = [];
  const ssidsNode = isMap(wifi) ? wifi.get("ssids") : undefined;
  if (isArr(ssidsNode)) {
    for (const s of ssidsNode) {
      if (!isMap(s)) continue;
      const net = networks.find((n) => n.key === asText(s.get("network")));
      ssids.push({
        key: asText(s.get("key")),
        name: asText(s.get("name")),
        passphrase: "",
        security: asText(s.get("security")),
        bands: asList(s.get("bands")),
        hidden: asBool(s.get("hidden")),
        clientIsolation: asBool(s.get("clientIsolation")),
        enabled: s.get("enabled") !== false, // omitted means on (intent's *bool)
        guest: net?.kind === "guest",
      });
    }
  }
  return { wan, networks, radios, ssids };
}

// safeReadMoreSettings is safeReadFields' twin for the collapsed section: a
// document this screen's parser cannot make sense of shows no extra cards
// rather than crashing the wizard.
function safeReadMoreSettings(intentText: string | undefined): MoreSettings {
  if (!intentText) return emptyMoreSettings;
  try {
    return readMoreSettings(parseYamlDocument(intentText));
  } catch {
    return emptyMoreSettings;
  }
}

function applyMoreSettings(tree: YMap, m: MoreSettings): void {
  const wanNode = tree.get("wan");
  if (m.wan && isMap(wanNode)) {
    wanNode.set("type", m.wan.type);
    if (m.wan.type === "static") {
      const stat = childMap(wanNode, "static");
      stat.set("address", m.wan.address);
      stat.set("gateway", m.wan.gateway);
    }
    if (m.wan.type === "pppoe") {
      const pppoe = childMap(wanNode, "pppoe");
      pppoe.set("username", m.wan.pppoeUser);
      if (m.wan.pppoePassword) pppoe.set("password", m.wan.pppoePassword);
    }
    const ipv6 = childMap(wanNode, "ipv6");
    ipv6.set("enabled", m.wan.ipv6);
    ipv6.set("prefixDelegation", m.wan.prefixDelegation);
    // The section belonging to a type that is no longer chosen is left
    // exactly as it was found: this screen edits, it does not tidy up.
  }
  const netsNode = tree.get("networks");
  for (const n of m.networks) {
    const node = findByKey(netsNode, n.key);
    if (!node) continue;
    node.set("name", n.name);
    node.set("subnet", n.subnet);
    node.set("gateway", n.gateway);
    const dhcp = childMap(node, "dhcp");
    dhcp.set("rangeStart", n.rangeStart);
    dhcp.set("rangeEnd", n.rangeEnd);
    dhcp.set("leaseTime", n.leaseTime);
    node.set("ports", [...n.ports]);
    node.set("mdnsRelay", n.mdnsRelay);
  }
  const wifi = tree.get("wifi");
  const radiosNode = isMap(wifi) ? wifi.get("radios") : undefined;
  if (isMap(radiosNode)) {
    for (const r of m.radios) {
      const node = radiosNode.get(r.band);
      if (!isMap(node)) continue;
      node.set("enabled", r.enabled);
      // A <select> with nothing to select is the shape of a document that
      // never carried this key; writing the blank back would invent a value
      // the person never chose (same for an SSID's security mode below).
      if (r.channelWidth) node.set("channelWidth", r.channelWidth);
      // Only when it differs from what the document has, and never as a
      // blank: "one I choose" with nothing chosen is automatic, and a
      // document's own blank is left exactly as it was found.
      if (r.channel !== asText(node.get("channel"))) node.set("channel", r.channel || "auto");
      if (r.txPower !== asText(node.get("txPower"))) node.set("txPower", r.txPower || "auto");
      node.set("country", r.country);
    }
  }
  const ssidsNode = isMap(wifi) ? wifi.get("ssids") : undefined;
  for (const s of m.ssids) {
    const node = findByKey(ssidsNode, s.key);
    if (!node) continue;
    node.set("name", s.name);
    if (s.passphrase) node.set("passphrase", s.passphrase);
    if (s.security) node.set("security", s.security);
    node.set("bands", [...s.bands]);
    node.set("hidden", s.hidden);
    node.set("clientIsolation", s.clientIsolation);
    // Only a guest network has an on/off switch, so only a guest network's
    // `enabled` is ever written — the same rule applyNetworkFields follows.
    if (s.guest) node.set("enabled", s.enabled);
  }
}

// moveWanPort is the internet port's move in the document (Any MikroTik
// spec D2): the wan block names the new port, and the new port leaves
// whatever network had it. The old port joins the main network only when it
// can: a port this router lacks stays gone (restored settings can name one,
// and putting it back would be refused at networks[main].ports, leaving
// every pick refused — review R16), and a port some network already lists
// stays where it is (the household ticked it there, and the server refuses
// a port on two networks — review R17). cablePort, the port the internet
// cable is in now ("" when none was found), joins no network: until the
// cable moves, a network on it would have the router hand out addresses on
// its internet side. So it never joins main, and every network drops it.
function moveWanPort(tree: YMap, from: string, to: string, routerPorts: string[], cablePort: string): void {
  const wan = tree.get("wan");
  if (isMap(wan)) wan.set("interface", to);
  const netsNode = tree.get("networks");
  const nets = isArr(netsNode) ? netsNode.filter(isMap) : [];
  const joinsMain = from !== cablePort && routerPorts.includes(from)
    && !nets.some((n) => asList(n.get("ports")).includes(from));
  for (const net of nets) {
    const ports = asList(net.get("ports")).filter((p) => p !== to && p !== cablePort);
    if (asStr(net.get("key")) === "main" && joinsMain && !ports.includes(from)) ports.push(from);
    net.set("ports", ports);
  }
}

// ── The done step's Wi-Fi QR codes (Task 17) ────────────────────────────
//
// ClearSSID is one network's sharing details with its passphrase, read
// straight out of a parsed document — the shape wifiQR needs. readSSIDsWithSecrets
// is readMoreSettings' SSID loop narrowed to exactly those fields, kept
// separate because a mask placeholder must survive the read as-is here (the
// done step decides what a masked passphrase means, not this function).
type ClearSSID = { key: string; name: string; passphrase: string; security: string; hidden: boolean };

function readSSIDsWithSecrets(tree: YMap): ClearSSID[] {
  const wifi = tree.get("wifi");
  const ssidsNode = isMap(wifi) ? wifi.get("ssids") : undefined;
  const out: ClearSSID[] = [];
  if (isArr(ssidsNode)) {
    for (const s of ssidsNode) {
      if (!isMap(s)) continue;
      out.push({
        key: asText(s.get("key")),
        name: asText(s.get("name")),
        passphrase: asStr(s.get("passphrase")),
        security: asText(s.get("security")),
        hidden: asBool(s.get("hidden")),
      });
    }
  }
  return out;
}

// SSIDListing is one network's non-secret facts: enough to decide whether to
// draw a code or offer a reveal button, and to label either one. Unlike
// ClearSSID, this reads whatever GET /takeover most recently returned, which
// is masked everywhere except the instant Start first offers it (R11) — but
// a masked document still carries every SSID's name, key, security and
// enabled flag in clear, so the done step iterates over this, never over
// clearIntent, to decide *which* networks to show at all.
type SSIDListing = { key: string; name: string; security: string; hidden: boolean; enabled: boolean };

function readSSIDListing(tree: YMap): SSIDListing[] {
  const wifi = tree.get("wifi");
  const ssidsNode = isMap(wifi) ? wifi.get("ssids") : undefined;
  const out: SSIDListing[] = [];
  if (isArr(ssidsNode)) {
    for (const s of ssidsNode) {
      if (!isMap(s)) continue;
      out.push({
        key: asText(s.get("key")),
        name: asText(s.get("name")),
        security: asText(s.get("security")),
        hidden: asBool(s.get("hidden")),
        enabled: s.get("enabled") !== false,
      });
    }
  }
  return out;
}

// safeReadSSIDListing is readSSIDListing guarded the way safeReadFields
// guards readNetworkFields: a document this screen's parser cannot make
// sense of shows no networks at all rather than crashing the done step.
function safeReadSSIDListing(intentText: string | undefined): SSIDListing[] {
  if (!intentText) return [];
  try {
    return readSSIDListing(parseYamlDocument(intentText));
  } catch {
    return [];
  }
}

// The nine steps, in the fixed order spec §4 walks them (mirrors
// internal/takeover.Steps — this screen never invents its own order).
const WIZARD_STEPS = ["preflight", "snapshot", "render", "reset", "wait", "verify", "cleanup", "record", "audit"];

function stepStatuses(status: TakeoverStatus, progress: TakeoverProgress | null): Record<string, string> {
  const m: Record<string, string> = {};
  for (const msg of status.messages) m[msg.step] = msg.status;
  if (progress) m[progress.step] = progress.status;
  return m;
}

function toneFor(s: string | undefined): "ok" | "bad" | "warn" | "muted" {
  if (s === "ok") return "ok";
  if (s === "failed") return "bad";
  if (s === "running") return "warn";
  return "muted"; // "skipped", or not reached yet
}

function labelFor(s: string | undefined): string {
  if (s === "ok") return "Done";
  if (s === "failed") return "Stopped";
  if (s === "running") return "Working";
  if (s === "skipped") return "Skipped";
  return "Waiting";
}

// The wizard is a view of the server's job, never a state machine of its
// own: the reset drops the network, so a reload — or opening the same URL on
// another device — must land on exactly the step the server is on.
// Everything below is derived from GET /takeover plus the takeover SSE
// event. `edited` is the one piece of state the server does not also carry:
// while the job sits in "preflight" it distinguishes "just showing what was
// found" from "the user clicked Continue and is now editing it", a purely
// local, disposable choice that a reload always resets (landing back on
// "found", never mid-edit) — never a fact the server needs to know.
//
// "no job" is keyed off an empty `state`, not `active` (review finding,
// Important 1): Status.Active is `!finished()` on the server, so a job that
// has reached done/failed/restored/abandoned is deliberately returned with
// `active: false` — that is how a reload lands back on the done or failure
// screen instead of losing it. Checking `!active` would treat every one of
// those four real, finished jobs as "no job at all" and send the wizard back
// to the sign-in screen.
export type Phase = "signin" | "found" | "network" | "review" | "running" | "done" | "failed";

export function phaseOf(st: TakeoverStatus | null, edited: boolean): Phase {
  if (!st || st.state === "") return "signin";
  switch (st.state) {
    case "preflight":
      return edited ? "network" : "found";
    case "configured":
      return "network";
    case "reviewed":
      return "review";
    case "running":
      return "running";
    case "done":
      return "done";
    // Ruling R25: "abandoned" is the user's own click on this same screen
    // (DELETE /takeover) and spec §5 has no screen for it, so it is a fresh
    // start, same as no job at all — never the failure step.
    case "abandoned":
      return "signin";
    default:
      return "failed"; // failed | restored take the failure step
  }
}

// SettingsTextLink is the before-Amberwall text download, on the done step's
// copy card and on a failed card (P3). The failed card has no full-backup
// link: the backup is locked, and only a done take-over's `router
// credentials` prints its password.
function SettingsTextLink({ job }: { job: number }) {
  return (
    <ConfirmLink
      href={api.snapshotUrl("export", job)}
      download
      className="aw-btn aw-btn-quiet"
      title="Save a copy of the old settings?"
      body="This downloads a copy of your router's old settings, including its old passwords, and records that you did."
      confirmLabel="Download it"
      cancelLabel="Not now"
      confirmVariant="primary"
    >
      Download the settings as text
    </ConfirmLink>
  );
}

export function Takeover() {
  const [status, setStatus] = useState<TakeoverStatus | null>(null);
  const [review, setReview] = useState<TakeoverReview | null>(null);
  const [progress, setProgress] = useState<TakeoverProgress | null>(null);
  const [intent, setIntent] = useState(""); // the working YAML the network step edits
  const [edited, setEdited] = useState(false);
  const [phrase, setPhrase] = useState("");
  // The confirm step's tick box for a computer on the router's Wi-Fi
  // (launch-safety spec T7).
  const [wifiAcknowledged, setWifiAcknowledged] = useState(false);

  // The server's sentence for a review nobody confirmed in half an hour
  // (launch-safety spec T3), "" until Confirm meets one. The confirm step says
  // it and offers Check it again in place of the phrase. The next review that
  // passes takes it away, Check it again's or the settings step's.
  const [expired, setExpired] = useState("");
  // pw is the router's admin password as typed into whichever step shows a
  // field for it: the failure step's, or the network and review steps'
  // (passwordField). The press that signs in sends it, and it is then cleared.
  const [pw, setPw] = useState("");
  // err is the step's line, and errDetail the error behind it, shown under
  // "Technical details" (launch-safety spec T8). setErr sets both, so a line
  // said without a detail, or cleared, takes the old detail away with it.
  const [err, setErrLine] = useState("");
  const [errDetail, setErrDetail] = useState("");
  const setErr = (line: string, detail = "") => {
    setErrLine(line);
    setErrDetail(detail);
  };
  const [busy, setBusy] = useState(false);
  // The tick on the first screen (Any MikroTik spec D3): the household
  // understands this model is untested. It is kept in the job's facts, so a
  // reload shows it and a new take-over starts without it.
  const [untestedOk, setUntestedOk] = useState(false);
  useEffect(() => {
    setUntestedOk(status?.facts?.untestedAccepted === true);
  }, [status?.facts?.untestedAccepted]);
  // Wave B2 §1: the failure step's outcome slot is keyed per attempt —
  // "retry", "restore" and "finish" start a new one; "check" re-reads, and its
  // button survives its own action, so re-keying there would steal a focus
  // the household legitimately holds (rule a). The stop confirmation is an
  // inline group that replaces the button that asked: the open lands on the
  // safe answer ("Keep going"), and closing it hands the focus back to the
  // opener. Set in the handler, served by the effect once mounted. An expired
  // review checked again hands the focus to the phrase it is confirmed with
  // (launch-safety spec T3), as Check it again goes with the expiry. A
  // refusal at a network's subnet hands it to that card's Subnet field, by
  // NetworkForm's id, once More settings is open.
  const [attempt, setAttempt] = useState(0);
  const stopOpener = useRef<HTMLButtonElement>(null);
  const keepGoing = useRef<HTMLButtonElement>(null);
  const phraseInput = useRef<HTMLInputElement>(null);
  const focusRequest = useRef<"" | "stop" | "keep" | "phrase" | `nw-${string}-subnet`>("");
  useEffect(() => {
    if (focusRequest.current === "stop") stopOpener.current?.focus();
    else if (focusRequest.current === "keep") keepGoing.current?.focus();
    else if (focusRequest.current === "phrase") phraseInput.current?.focus();
    else if (focusRequest.current !== "") document.getElementById(focusRequest.current)?.focus();
    focusRequest.current = "";
  });

  // The job this tab is following: the id GET /takeover returned, or the one
  // POST /takeover answered with when this tab started the set-up. A ref, not
  // state, because the SSE subscription below is opened once on mount, so a
  // handler closing over `status` would read the mount-time null for ever.
  const jobRef = useRef(0);
  useEffect(() => {
    jobRef.current = status?.id ?? 0;
  }, [status?.id]);

  // Whether the stop confirmation is open (P12). An inline two-button row
  // rather than a dialog: P12 names both answers — Confirm and Keep going —
  // in the household's own words, and the row stays beside the step instead
  // of covering it.
  const [stopping, setStopping] = useState(false);
  // Whether the failed card's close dialog is open (P3). Closing hides the
  // set-up and returns the wizard to sign-in; nothing on the router changes.
  const [closing, setClosing] = useState(false);
  // Whether a close request is in flight (C14). A ref, not state, so a second
  // press landing before React re-renders sees it at once.
  const closeInFlight = useRef(false);

  // The sign-in form. Unlike Connect.tsx's one-shot connect, this screen
  // keeps the typed credentials in memory for as long as the wizard might
  // need to retry preflight ("Check again" on a blocker) — cleared the
  // moment the user moves past "found", since nothing after that point ever
  // needs the router's admin password again (spec §12: Amberwall creates its
  // own account and certificate on the first sign-in and uses those from
  // then on). The address starts at 192.168.88.1, where a MikroTik router on
  // its factory settings answers, as the field's value rather than a
  // placeholder: what the field shows is what Look at my router sends.
  const [host, setHost] = useState("192.168.88.1");
  const [user, setUser] = useState("admin");
  const [password, setPassword] = useState("");

  const [ssidName, setSsidName] = useState("");
  const [ssidPassword, setSsidPassword] = useState("");
  const [guestOn, setGuestOn] = useState(true);
  const [guestName, setGuestName] = useState("");
  const [guestPassword, setGuestPassword] = useState("");
  const [country, setCountry] = useState("");
  const [timezone, setTimezone] = useState("");
  // The internet port the essentials offer (Any MikroTik spec D2): the port
  // the finder found, or the one the offered settings name, seeded when the
  // step is entered and mirrored both ways with More settings' wan card.
  const [wanPort, setWanPort] = useState("");
  // A refusal's problems with the country and the time zone, said beside
  // their selects (launch-safety spec T9), keyed "country" and "timezone".
  // The selects themselves are where a suggestion hands the focus once it
  // has chosen, because the suggestion goes. The internet port's are keyed
  // "wan", and a network's subnet's "subnet:<key>", for that network's card.
  const [placed, setPlaced] = useState<Record<string, string>>({});
  // Whether More settings is open: the household's own toggle, and a refusal
  // at a network's subnet, which opens it to say so under the field.
  const [moreOpen, setMoreOpen] = useState(false);
  const countrySelect = useRef<HTMLSelectElement>(null);
  const zoneSelect = useRef<HTMLSelectElement>(null);

  // Everything behind "More settings". The essentials above it edit some of
  // the same values (the home and guest Wi-Fi names, the guest switch, the
  // country), so each change is mirrored into the other view rather than
  // left to be silently overwritten when the document is written back.
  const [more, setMore] = useState<MoreSettings>(emptyMoreSettings);
  const mapSSIDs = (fn: (s: SSIDFormValue) => SSIDFormValue) =>
    setMore((m) => ({ ...m, ssids: m.ssids.map(fn) }));
  const changeSsidName = (name: string) => {
    setSsidName(name);
    mapSSIDs((s) => (s.key === "home" ? { ...s, name } : s));
  };
  const changeGuestName = (name: string) => {
    setGuestName(name);
    mapSSIDs((s) => (s.key === "guest" ? { ...s, name } : s));
  };
  const changeGuestOn = (on: boolean) => {
    setGuestOn(on);
    mapSSIDs((s) => (s.key === "guest" ? { ...s, enabled: on } : s));
  };
  // One country for the whole router, as the essentials field has always
  // assumed: it writes to every radio, so a radio card that changes it
  // changes them all.
  const changeCountry = (c: string) => {
    setCountry(c);
    setMore((m) => ({ ...m, radios: m.radios.map((r) => ({ ...r, country: c })) }));
  };
  const setWan = (v: WanFormValue) => {
    setMore((m) => ({ ...m, wan: v }));
    setWanPort(v.iface);
  };
  // The essentials' internet port and More settings' wan card are two views
  // of one setting, mirrored as they change (the way changeCountry mirrors
  // into every radio card): a pick here lands in the cards, a pick in the
  // cards' own field lands here.
  const changeWanPort = (p: string) => {
    setWanPort(p);
    setMore((m) => (m.wan ? { ...m, wan: { ...m.wan, iface: p } } : m));
  };
  const updateNetwork = (v: NetworkFormValue) =>
    setMore((m) => ({ ...m, networks: m.networks.map((n) => (n.key === v.key ? v : n)) }));
  const updateRadio = (v: RadioFormValue) => {
    const was = more.radios.find((r) => r.band === v.band);
    const countryChanged = was !== undefined && was.country !== v.country;
    setMore((m) => ({
      ...m,
      radios: m.radios.map((r) => (r.band === v.band ? v : countryChanged ? { ...r, country: v.country } : r)),
    }));
    if (countryChanged) setCountry(v.country);
  };
  const updateSSID = (v: SSIDFormValue) => {
    mapSSIDs((s) => (s.key === v.key ? v : s));
    if (v.key === "home") {
      setSsidName(v.name);
      if (v.passphrase) setSsidPassword(v.passphrase);
    }
    if (v.key === "guest") {
      setGuestName(v.name);
      setGuestOn(v.enabled);
      if (v.passphrase) setGuestPassword(v.passphrase);
    }
  };
  // The Wi-Fi networks a radio takes off the air with it, for its card's
  // alert: a network switched off is off the air already (M5c spec §4.8).
  const ssidsOn = (band: string) => more.ssids.filter((s) => s.enabled && s.bands.includes(band)).map((s) => s.name);
  // The wired sockets the network cards may hand out, and who has each one
  // already. The internet port is never among them: which socket the
  // internet arrives on is the essentials' own choice (the filter reads the
  // chosen port, which the field's pick mirrors into the wan card, so the
  // cards can never hand the internet's socket out again). Nor is the port
  // the internet cable is in while another port is picked (moveWanPort says
  // why), unless a network lists it already: then it stays on show, so the
  // household can untick it.
  const cablePort = status?.facts?.internet?.port ?? "";
  const portChoices: PortChoice[] = (status?.facts?.hardware?.ports ?? [])
    .filter((p) => p !== more.wan?.iface && (p !== cablePort || more.networks.some((n) => n.ports.includes(p))))
    .map((name) => ({ name, takenBy: more.networks.find((n) => n.ports.includes(name))?.name ?? "" }));

  // Computed here, ahead of the done step's own hooks below, because those
  // gate their work on it: drawing a QR code (or even parsing a document for
  // one) is wasted work on every phase but "done", and doing it regardless
  // risked exactly the kind of async, unawaited state update that shows up
  // as an act() warning on an unrelated phase's own test.
  const phase = phaseOf(status, edited);

  // ── The done step: Wi-Fi QR codes (Task 17) ─────────────────────────────
  const [codes, setCodes] = useState<Record<string, string>>({});
  const [shareErr, setShareErr] = useState("");
  // The done step's reveals wait for their answer in the house dialog
  // (spec §9's F5 pattern) rather than window.confirm: the dialog opens on
  // the safe answer, so a reflex Enter hides instead of revealing, and
  // nothing is requested until it is answered. revealingSsid holds the key
  // of the network whose code is being asked for.
  const [revealingSsid, setRevealingSsid] = useState<string | null>(null);

  // ── The done step's own security card (Task 22) ─────────────────────────
  // The wizard's own last step already ran this audit (WIZARD_STEPS above
  // ends in "audit"), so `loadAudit` here is a plain re-read, gated on
  // reaching "done" the same way the QR-drawing effect below is: nothing
  // before that phase has anything to show, and computing it anyway would be
  // a round trip no screen is showing yet.
  const [audit, setAudit] = useState<AuditReport | null>(null);
  // applyEpoch/applyError are AuditCard's terminal-apply seam, the same pair
  // Maintain keeps (ruling R48). A maintenance-kind fix started from the done
  // step's card runs an apply, and only a terminal phase from that apply can
  // tell the card what became of it.
  const [applyEpoch, setApplyEpoch] = useState(0);
  const [applyError, setApplyError] = useState<string | undefined>(undefined);
  // applyWords is that phase's own household sentence, as Maintain keeps it.
  const [applyWords, setApplyWords] = useState<string | undefined>(undefined);
  const loadAudit = () =>
    api.audit()
      .then((r) => { setAudit(r); setAuditErr(""); })
      .catch((ex) => { setAudit(null); setAuditErr(errMsg(ex)); });
  // F11: a failed read is said by the card, never as "has not checked your
  // router yet." — the wizard's own audit step checked moments ago.
  const [auditErr, setAuditErr] = useState("");
  // Wave D: an apply-kind fix from the done step's card parks a draft — the
  // count must hear about it now, or the tray and the desktop review button
  // stay hidden until the next navigation happens to re-read the preview.
  const { count, refresh } = usePendingCount();
  // The set-up may have parked a change as it finished (the old internet
  // port's, or the one for the computer running Amberwall, below): the
  // count's last read can be older than that.
  useEffect(() => {
    if (phase === "done") refresh();
  }, [phase, refresh]);

  // codes maps an SSID key to a data URL, drawn by the effect below from
  // clearIntent when it is held, or by drawSharedCode's confirmed fetch when
  // it is not. clearIntent is built from `intent` — the clear document
  // Start offered this tab once (R11), plus whatever the essentials and
  // "More settings" fields hold now, since Continue never writes its edits
  // back into `intent` itself — and falls back to status.intent as it is for
  // a tab that lands on "done" without ever holding a local working copy (a
  // job resumed on the very device that ran it, say — status.intent is
  // masked everywhere except the instant Start first offers it, R11).
  // Either source may still carry the •••••••• placeholder instead of a real
  // password; the drawing effect below skips exactly those, which is what
  // makes the per-network button appear for them instead of a code.
  const clearIntent = useMemo<{ wifi: { ssids: ClearSSID[] } } | null>(() => {
    // Nothing before the done step ever needs this, and computing it anyway
    // would draw a QR code from a document that is still being edited.
    if (phase !== "done") return null;
    const text = intent || status?.intent;
    if (!text) return null;
    try {
      const tree = parseYamlDocument(text);
      if (intent) {
        applyNetworkFields(tree, { ssidName, ssidPassword, guestOn, guestName, guestPassword, country, timezone });
        applyMoreSettings(tree, more);
      }
      return { wifi: { ssids: readSSIDsWithSecrets(tree) } };
    } catch {
      return null;
    }
  }, [phase, intent, status?.intent, ssidName, ssidPassword, guestOn, guestName, guestPassword, country, timezone, more]);

  // ssidList is the done step's non-secret roster: every network to show a
  // code or a button for, read from status.intent alone so it survives a
  // reload exactly as fully as the masked GET /takeover response does. A
  // guest network currently switched off is left out, the same way the
  // Wi-Fi summary elsewhere on this screen only shows its details while it
  // is on.
  const ssidList = phase === "done" ? safeReadSSIDListing(status?.intent).filter((s) => s.enabled) : [];

  useEffect(() => {
    if (phase === "done") loadAudit();
  }, [phase]);

  // ── The network step's lists (M5c spec §2.8) ────────────────────────────
  // The time zones and the countries its two selects offer, read when the
  // step is reached. Until they arrive, and if the read fails, each select
  // shows only what the document holds, so nothing is chosen for the
  // household; a failed read says so beside them and offers them again.
  const [choices, setChoices] = useState<IntentChoices | null>(null);
  const [choicesErr, setChoicesErr] = useState("");
  const loadChoices = () => {
    setChoicesErr("");
    api.intentChoices().then(setChoices).catch((ex) => setChoicesErr(errMsg(ex)));
  };
  useEffect(() => {
    if (phase === "network" && choices === null) loadChoices();
    // Read once per arrival at the step: choices is deliberately left out,
    // so a failed read waits for Try again instead of repeating by itself.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase]);

  useEffect(() => {
    if (!clearIntent) {
      setCodes({});
      return;
    }
    let live = true;
    (async () => {
      const drawn: Record<string, string> = {};
      for (const s of clearIntent.wifi.ssids) {
        if (!s.passphrase || s.passphrase === PASSWORD_MASK) continue;
        drawn[s.key] = await QRCode.toDataURL(wifiQR(s.name, s.passphrase, s.security, s.hidden), { width: 512, margin: 2 });
      }
      // Merged, not replaced (fix round 1, minor 8): clearIntent is
      // recomputed whenever status is (an SSE-driven refresh, say), and a
      // wholesale replace here would erase a code drawSharedCode already
      // obtained through its own confirmed reveal for a network clearIntent
      // itself has nothing to draw from.
      if (live) setCodes((c) => ({ ...c, ...drawn }));
    })();
    return () => {
      live = false;
    };
  }, [clearIntent]);

  // The reveal requests themselves run only from the dialogs' confirm. A
  // declined reveal has sent nothing and drawn nothing (the old
  // window.confirm checked first for exactly this reason; the dialog keeps
  // the property and adds the safe-answer focus).
  const drawSharedCode = async (key: string) => {
    setShareErr("");
    try {
      const s = await api.ssidShare(key, true);
      const url = await QRCode.toDataURL(wifiQR(s.name, s.passphrase, s.security, s.hidden), { width: 512, margin: 2 });
      setCodes((c) => ({ ...c, [key]: url }));
    } catch (ex) {
      setShareErr(errMsg(ex));
    }
  };

  // confirmDownload is gone: the two before-Amberwall downloads are
  // ConfirmLinks (Task 13's component, built for exactly this). A download
  // link cannot be confirmed by an async dialog mid-click, so ConfirmLink
  // always cancels the click, asks, and on a yes starts the download itself
  // as a detached anchor — the same href, the same download attribute.

  // loadStatus is the initial GET /takeover, reused by the mount effect and
  // by the "Try again" button on a failed first load (review finding,
  // Important 3) — a load that fails must not leave the screen stuck on
  // "Loading…" forever with the error swallowed in `err` and never shown.
  // Its catch calls the two setters itself, not setErr: the mount effect
  // below runs it with no dependencies, which only React's own setters keep
  // honest.
  const loadStatus = () =>
    api.takeover().then(setStatus).catch((ex) => {
      setErrLine(errMsg(ex));
      setErrDetail(technicalDetail(ex));
    });

  // M5c (W5): the read after each step's end is the only thing that moves
  // the wizard off "running" — phaseOf reads status.state alone, and nothing
  // polls — so a failed one is said in the running card, with a Try again
  // (F11). It used to be swallowed, leaving every step green on a screen
  // that never moved. A read that lands, by either road, takes the sentence
  // away, and Try again goes with it: when the household was on that button,
  // the live line takes the focus instead (`landing` re-keys it, because
  // FocusOnMount claims once per mount) — never <body>, and never taken
  // from anywhere else. refetchDetail is the error behind the sentence, shown
  // under "Technical details" (launch-safety spec T8).
  const [refetchErr, setRefetchErr] = useState("");
  const [refetchDetail, setRefetchDetail] = useState("");
  const [landing, setLanding] = useState(0);
  const refetchSlot = useRef<HTMLDivElement>(null);
  const refetchStatus = () =>
    api.takeover()
      .then((st) => {
        if (refetchSlot.current?.contains(document.activeElement)) setLanding((n) => n + 1);
        setRefetchErr("");
        setStatus(st);
      })
      .catch((ex) => {
        setRefetchErr(errMsg(ex));
        setRefetchDetail(technicalDetail(ex));
      });

  useEffect(() => {
    loadStatus();
    const close = openStream({
      onTakeover: (p) => {
        // P11: an event for a job this tab is not following is dropped. A tab
        // with no job of its own is following nothing, so another tab's job is
        // dropped too — drawing its steps here would move this tab off the
        // sign-in screen and onto a set-up it never started. The tab that did
        // start the job loses nothing either way: its own POST/GET answer
        // already carries the row's whole list.
        if (p.jobId && p.jobId !== jobRef.current) return;
        setProgress(p);
        if (p.status === "ok" || p.status === "failed") refetchStatus();
      },
      // Fix round 2, ruling R48: the done step's own security card used to
      // only ever read from its own GET /audit — a "Check now" click or a
      // post-apply audit run elsewhere never reached it, unlike Maintain's.
      onAudit: setAudit,
      // And the other half of that seam. A maintenance-kind fix started from
      // the card below runs an apply, and an apply that aborts runs no fresh
      // audit at all — so without this the card's "Amberwall is fixing this
      // now." had nothing that could ever clear it: no error, no Fix button,
      // for ever. Mirrors Maintain's own handler exactly.
      onApply: (p) => {
        if (!isTerminalApplyPhase(p.phase)) return;
        setApplyEpoch((e) => e + 1);
        setApplyError(p.phase === "done" ? undefined : (p.message ?? ""));
        setApplyWords(p.phase === "done" ? undefined : p.words);
      },
    });
    return close;
  }, []);

  // restoredSaved is whether this tab restored the saved settings into the
  // set-up it follows, for the done step's words (M5c spec §3.9, PW-70).
  // doRestore sets it when the server says yes, never on a refusal. A set-up
  // this tab starts has restored nothing yet, even after the household
  // stopped one it had restored, as the step's line tells them to for a
  // setting they can't change, so doStart clears it. A reload forgets it
  // too, and the done step then says what it always has.
  const [restoredSaved, setRestoredSaved] = useState(false);

  // doStart runs the preflight with whatever host/user/password are
  // currently typed — the sign-in form's submit and the blocker's "Check
  // again" are the same request, run again.
  const doStart = async () => {
    setBusy(true);
    setErr("");
    setRestoredSaved(false);
    try {
      setStatus(await api.startTakeover(host, user, password));
    } catch (ex) {
      setErr(errMsg(ex), technicalDetail(ex));
    } finally {
      setBusy(false);
    }
  };

  // checkBlocker is the blocked first step's Check again (whole-branch
  // review R20). With the sign-in details this tab still holds, the
  // preflight runs again with them. After a reload it holds none, and
  // posting an empty password only earns the server's "Amberwall needs the
  // router's admin password" — so the sign-in form shows instead (the same
  // local reset startAgain makes; Start over a blocked job runs), holding
  // whatever the page still knows.
  const checkBlocker = () => {
    if (password) {
      void doStart();
      return;
    }
    setErr("");
    startAgain();
  };

  // doRestore is the first step's "Restore your saved settings" (M5c spec
  // §3.9). The server makes the settings Amberwall kept the set-up's own and
  // moves it on to "configured", so its answer lands on the network step,
  // and the seeding effect below fills the fields from it: the Wi-Fi
  // passwords masked, as after a reload, and kept as saved unless they are
  // typed again. A refusal is said on the step's line, and the choice stays
  // open, with the fresh start beside it. Only a yes is remembered, for the
  // done step (restoredSaved, above).
  const doRestore = async () => {
    setBusy(true);
    setErr("");
    try {
      setStatus(await api.restoreSavedTakeover());
      setRestoredSaved(true);
    } catch (ex) {
      setErr(errMsg(ex), technicalDetail(ex));
    } finally {
      setBusy(false);
    }
  };

  // acceptUntestedThen is the way on for an untested model (Any MikroTik
  // spec D3): it posts the tick's acceptance first — the server refuses a
  // review and a confirm for a job that never posted it — and only then
  // goes on, sharing doStart's and doRestore's shape: busy while it runs,
  // a refusal on the step's line. The post happens once: once the answer
  // has put untestedAccepted in the facts, later Continues go straight on
  // (review R19) — each post writes an audit row nobody asked for. A router
  // that is not untested, or whose tick is missing (an aria-disabled
  // button's click is swallowed, but a keyboard submit is not), goes
  // nowhere from here.
  const acceptUntestedThen = async (go: () => Promise<void>) => {
    if (status?.untested && !untestedOk) return;
    setBusy(true);
    setErr("");
    try {
      if (status?.untested && status?.facts?.untestedAccepted !== true) {
        setStatus(await api.acceptUntested());
      }
      await go();
    } catch (ex) {
      setErr(errMsg(ex), technicalDetail(ex));
    } finally {
      setBusy(false);
    }
  };

  // enterNetwork seeds the editable fields from an intent the server has
  // offered — held in `status.intent` since Start's response (never
  // re-fetched, per the rule that generated passwords are shown in clear
  // exactly once), or from a GET /takeover response after a reload. It never
  // itself touches the server. The found step's buttons clear the step's line
  // through acceptUntestedThen (M5c spec §3.9); the seeding keeps it, so an
  // out-of-date page's sentence or a recovery's error stays on the settings
  // step (the review of #18, B4).
  const enterNetwork = (intentText: string) => {
    const fields = safeReadFields(intentText);
    const enteredMore = safeReadMoreSettings(intentText);
    setSsidName(fields.ssidName);
    setSsidPassword(fields.ssidPassword);
    setGuestOn(fields.guestOn);
    setGuestName(fields.guestName);
    setGuestPassword(fields.guestPassword);
    setCountry(fields.country);
    setTimezone(fields.timezone);
    setMore(enteredMore);
    // The internet port starts at the settings' own choice, when this router
    // has that port (Any MikroTik spec D2): a pick the household made before
    // a Review failed or expired, or one a restore brought back, stands.
    // Start's offer names the finder's port, so a fresh offer still shows it.
    // Otherwise the field starts at the port the finder found, or the port
    // the offered settings name.
    const routerPorts = status?.facts?.hardware?.ports ?? [];
    const stored = enteredMore.wan?.iface ?? "";
    setWanPort(routerPorts.includes(stored) ? stored : status?.facts?.internet?.port || stored || "");
    setIntent(intentText);
    setPassword("");
    setEdited(true);
  };

  // Seed the network step from `status.intent` the first time it renders
  // without a working copy — not only from the found step's own Continue
  // button (review finding, Important 2). A reload (or another device
  // opening the same URL) can land directly on `state === "configured"`,
  // where `phaseOf` always answers "network" regardless of `edited`; without
  // this, the form's fields — and the `intent` text Continue serialises back
  // from — would stay blank, and Continue would PUT an empty document. The
  // `!intent` guard means this only ever seeds once: it does nothing once a
  // working copy already exists, so it never overwrites an in-progress edit
  // just because `status` was refreshed for an unrelated reason.
  useEffect(() => {
    if (phase === "network" && !intent && status?.intent) {
      enterNetwork(status.intent);
    }
    // intent and enterNetwork are deliberately excluded: the !intent guard
    // above is what makes this seed only once, and re-running on every
    // intent edit (a keystroke, once seeded) would fight the household's
    // own typing rather than merely not reseeding it.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase, status?.intent]);

  // refreshNeedsPassword reads the status again after a refused press and
  // takes only needsPassword from it: a restart, or a kept sign-in the router
  // refused, can leave the set-up needing the admin password under a step that
  // read otherwise. The rest stays as the step has it, so the step stays where
  // it is: an expired review is back at "configured" on the server.
  const refreshNeedsPassword = () =>
    api.takeover().then(
      (st) => setStatus((s) => (s && s.needsPassword !== st.needsPassword ? { ...s, needsPassword: st.needsPassword } : s)),
      () => {},
    );

  // followWifiRefusal reads the status once after Confirm refused the Wi-Fi
  // tick (G2) and goes by what it finds. A different set-up, or none, means
  // the page was out of date: everything held for the old one goes, as
  // followCurrentSetUp does it, without reading twice (C13). The same review
  // step takes the read's newer warnings, which are computed the same way as
  // Review's. A review that expired meanwhile is back at "configured" on the
  // server: the step stays where it is and offers Check it again. Any other
  // state follows the set-up. A failed read does nothing more: the row holds
  // the Wi-Fi fact, so the next press is refused again and reads again.
  const followWifiRefusal = async () => {
    let fresh: TakeoverStatus;
    try {
      fresh = await api.takeover();
    } catch {
      return;
    }
    if ((fresh.id ?? 0) !== (status?.id ?? 0)) {
      resetToSignIn();
      setErr(PAGE_OUT_OF_DATE);
      setStatus(fresh);
      return;
    }
    if (fresh.state === "reviewed") {
      setStatus(fresh);
      setReview((r) => (r ? { ...r, warnings: (fresh.warnings ?? []).map((w) => w.message) } : r));
      return;
    }
    if (fresh.state === "configured") {
      setStatus((s) => (s && s.needsPassword !== fresh.needsPassword ? { ...s, needsPassword: fresh.needsPassword } : s));
      setErr("");
      setExpired(REVIEW_EXPIRED);
      return;
    }
    setErr("");
    setStatus(fresh);
  };

  const submitNetwork = async () => {
    setErr("");
    setPlaced({});
    // The network cards' own checks, run over every network before anything
    // is sent. This is where they matter most: the alternative is the
    // server's own field path ("networks[1].gateway: 10.0.0.1 is not inside
    // 192.168.20.0/24") in front of a household member who opened "More
    // settings" once. Per-keystroke alerts stay out — this is the one moment
    // a wrong subnet is worth interrupting for.
    for (const n of more.networks) {
      const found = problems(n, portChoices, n.name);
      if (found.length > 0) {
        setErr(found[0]);
        return;
      }
    }
    // And the internet connection, for exactly the same reason: picking "A
    // fixed address I was given" and pressing Continue used to write an empty
    // wan.static and show the server's own "wan.static.address: …" in front
    // of the same household member.
    //
    // The type is passed as its own `was` because the wizard's document is
    // the only truth here — there is no configured router behind it to hold
    // a provider password, and a blank one means "keep what the document
    // already has", which the server fills back in. Switching to a provider
    // sign-in with no password anywhere is still the server's refusal to
    // make, and it names that field in plain words.
    if (more.wan) {
      const found = wanProblems(more.wan, more.wan.type);
      if (found.length > 0) {
        setErr(found[0]);
        return;
      }
    }
    setBusy(true);
    try {
      const tree = parseYamlDocument(intent);
      applyNetworkFields(tree, { ssidName, ssidPassword, guestOn, guestName, guestPassword, country, timezone });
      // Second, so a value both views can edit ends up as the collapsed
      // section left it — the two are mirrored as they are typed, so this
      // order settles nothing they disagree about, it only fixes one.
      applyMoreSettings(tree, more);
      // The internet port's move (Any MikroTik spec D2), after the cards
      // have written their ports back: applyMoreSettings writes every
      // network's ports as the cards hold them, so the move has the last
      // word. Only an actual move writes anything — Continue with the port
      // the document already names must not edit it.
      const wanNode = tree.get("wan");
      const currentWan = isMap(wanNode) ? asStr(wanNode.get("interface")) : "";
      if (wanPort && currentWan && wanPort !== currentWan) {
        moveWanPort(tree, currentWan, wanPort, status?.facts?.hardware?.ports ?? [], cablePort);
      }
      const st = await api.putTakeoverIntent(stringifyYaml(tree) + "\n");
      setStatus(st);
      const rev = await api.reviewTakeover(pw || undefined);
      setReview(rev);
      setExpired("");
      setStatus(await api.takeover());
    } catch (ex) {
      // A problem is said beside the field it is about where this step has
      // one: the time zone, the internet port, the country (once for each
      // radio), and a network's Subnet in its More settings card, keyed by
      // the network's own key. More settings opens for that one, and the
      // focus goes to the first such field in the cards' order, since the
      // section may have been closed. Everything else stays on the step's
      // line: the VPN's range and a network without a key have no card here.
      const p = placeRefusal(ex, (path) => {
        if (path === "router.timezone") return "timezone";
        if (path === "wan.interface") return "wan";
        if (/^wifi\.radios\[[^\]]+\]\.country$/.test(path)) return "country";
        const card = more.networks.find((n) => path === `networks[${n.key}].subnet`);
        return card ? `subnet:${card.key}` : "";
      });
      setErr(p.line, technicalDetail(ex));
      setPlaced(p.fields);
      const refused = more.networks.find((n) => p.fields[`subnet:${n.key}`]);
      if (refused) {
        setMoreOpen(true);
        focusRequest.current = `nw-${refused.key}-subnet`;
      }
      await refreshNeedsPassword();
    } finally {
      setPw("");
      setBusy(false);
    }
  };

  const submitConfirm = async () => {
    setBusy(true);
    setErr("");
    try {
      await api.confirmTakeover(phrase, wifiAcknowledged, pw || undefined);
      setStatus(await api.takeover());
    } catch (ex) {
      // A review older than half an hour (launch-safety spec T3): the server
      // has taken its file off the router and the job back to its settings,
      // so the step offers to check them again.
      if (ex instanceof ApiError && ex.status === 409 && ex.code === "review-expired") setExpired(errMsg(ex));
      else setErr(errMsg(ex), technicalDetail(ex));
      // Confirm's own look at the router found the computer on its Wi-Fi
      // after the review (G2): the row now holds that look's facts, so read
      // the status and go by what it finds: a newer set-up lets go of the old
      // one and says why; the same one shows the box and the warning with the
      // read's newer warnings, or Check it again if its review expired.
      if (ex instanceof ApiError && ex.status === 409 && ex.code === "wifi-not-acknowledged")
        await followWifiRefusal();
      else await refreshNeedsPassword();
    } finally {
      setPw("");
      setBusy(false);
    }
  };

  // checkAgain is the expired review's way on: the review the settings step's
  // Continue runs, of the settings the job already holds, sent as this step's
  // so that a failure is worded for a step without More settings. The phrase
  // and the tick stay as they were typed, and the focus goes to the phrase.
  const checkAgain = async () => {
    setBusy(true);
    setErr("");
    try {
      const rev = await api.reviewTakeoverAgain(pw || undefined);
      setReview(rev);
      setExpired("");
      focusRequest.current = "phrase";
      setStatus(await api.takeover());
    } catch (ex) {
      setErr(errMsg(ex), technicalDetail(ex));
      await refreshNeedsPassword();
    } finally {
      setPw("");
      setBusy(false);
    }
  };

  // recover drives the failure step's buttons (Task 12's POST
  // /takeover/recover). A restore or retry can answer with an error and
  // leave the job needing the admin password again (ruling R18) — this
  // screen never guesses that client-side; it always re-reads GET /takeover
  // afterwards, and the password field appears because that fresh status
  // itself says needsPassword, not because of anything this function
  // inspects about the attempt's own outcome.
  //
  // The re-read can find another set-up, or none: the POST may be refused
  // because the one on screen was closed or replaced in another window. Then
  // this tab lets go of what it held for the old one — settings, review,
  // phrase and tick — and says the POST's error again after that reset
  // cleared it; the phrase and tick were consent to the set-up they were
  // typed for (the review of #17, A2, C13). Nothing new was attempted, so
  // the outcome slot is not re-keyed.
  const recover = async (action: "restore" | "retry" | "check" | "finish") => {
    setBusy(true);
    setErr("");
    let jobChanged: ApiError | null = null;
    let postErr = "";
    let postDetail = "";
    try {
      await api.recoverTakeover(status?.id ?? 0, action, pw || undefined);
    } catch (ex) {
      if (ex instanceof ApiError && ex.status === 409 && ex.code === "job-changed") jobChanged = ex;
      else {
        postErr = errMsg(ex);
        postDetail = technicalDetail(ex);
        setErr(postErr, postDetail);
      }
    } finally {
      // Never retain the admin password client-side after an attempt,
      // success or failure — the same rule Connect.tsx applies to its own
      // admin password field.
      setPw("");
    }
    if (jobChanged) {
      try {
        await followCurrentSetUp(errMsg(jobChanged));
      } finally {
        setBusy(false);
      }
      return;
    }
    try {
      const fresh = await api.takeover();
      if ((fresh.id ?? 0) !== (status?.id ?? 0)) {
        resetToSignIn();
        if (postErr) setErr(postErr, postDetail);
        setStatus(fresh);
        return;
      }
      setStatus(fresh);
      // A retry, a restore or a finish is a new attempt: re-key the outcome
      // slot so a second failure with the SAME classification is a new event
      // that takes the focus again (Wave B2 §1). "check" re-reads only.
      if (action !== "check") setAttempt((a) => a + 1);
    } catch (ex) {
      setErr(errMsg(ex), technicalDetail(ex));
    } finally {
      setBusy(false);
    }
  };

  // startAgain is a local reset, not navigation (ruling R31): the failure
  // step already renders at /takeover, so a Link to that same route would
  // never remount or refetch, and GET /takeover would keep returning this
  // same job forever. The server itself has no trouble with a fresh POST
  // /takeover once the set-up is closed — Start() only refuses while one is
  // still unfinished — so resetting the wizard's own status to "no job" is
  // enough for phaseOf to read "signin" and show the sign-in form again.
  // The put-back card's Start again and the failed card's Close this set-up
  // both close the set-up before resetToSignIn (P3), so a reload after
  // either stays at sign-in rather than showing the old card again.
  // The phrase and the tick are consent to the set-up they were given for.
  // The next one may be another router, or the computer may have moved
  // since, so both are cleared too (C13).
  const startAgain = () => {
    setErr("");
    setPw("");
    setPhrase("");
    setWifiAcknowledged(false);
    setStatus({ id: 0, active: false, state: "", step: "", startedAt: "", messages: [], needsPassword: false });
  };

  // resetToSignIn drops this tab's own working copy and resets the wizard to
  // sign-in. stopSetup and closeSetup both end here.
  const resetToSignIn = () => {
    setStopping(false);
    setIntent("");
    setEdited(false);
    setReview(null);
    setProgress(null);
    startAgain();
  };

  // followCurrentSetUp is the way on for a page that was out of date (A2):
  // it reads the server's current set-up first, then drops everything this
  // tab held for the old one before showing the new one and the sentence
  // that says why. A page out of date must not keep the old set-up's
  // settings, review or phrase on screen for the new one. Reading first
  // keeps the sign-in form from showing in between.
  const followCurrentSetUp = async (sentence: string) => {
    try {
      const fresh = await api.takeover();
      resetToSignIn();
      setErr(sentence);
      setStatus(fresh);
    } catch (ex) {
      resetToSignIn();
      setErr(errMsg(ex), technicalDetail(ex));
    }
  };

  // closeSetup is P3's way out after an ending: the server hides the set-up
  // and keeps its credentials and its before-copy, and the wizard opens on
  // sign-in. A 404 means it was already closed, which is just as good. A 409
  // job-changed means the page was out of date: the dialog closes and the
  // wizard follows the set-up the server has now, saying why (A2). A second
  // call while one is in flight does nothing: two presses that land before
  // React re-renders would post twice, and busy alone can't stop that, nor
  // does the dialog's button read it (C14).
  const closeSetup = async () => {
    if (closeInFlight.current) return;
    closeInFlight.current = true;
    try {
      setBusy(true);
      setErr("");
      try {
        await api.closeTakeover(status?.id ?? 0);
      } catch (ex) {
        if (ex instanceof ApiError && ex.status === 409 && ex.code === "job-changed") {
          setClosing(false);
          await followCurrentSetUp(errMsg(ex));
          setBusy(false);
          return;
        }
        if (!(ex instanceof ApiError && ex.status === 404)) {
          setErr(errMsg(ex), technicalDetail(ex));
          setBusy(false);
          setClosing(false);
          return;
        }
      }
      setBusy(false);
      setClosing(false);
      resetToSignIn();
    } finally {
      closeInFlight.current = false;
    }
  };

  // stopSetup is P12's door out. Before the reset nothing on the router has
  // been changed, so there is nothing to undo — but there is something to tidy
  // up: Job.Abandon closes the record, forgets the admin password and takes the
  // uploaded take-over script off the router, none of which closing the tab did.
  // resetToSignIn then drops this tab's own working copy.
  const stopSetup = async () => {
    setBusy(true);
    setErr("");
    try {
      await api.abandonTakeover();
    } catch (ex) {
      setErr(errMsg(ex), technicalDetail(ex));
      setBusy(false);
      return;
    }
    setBusy(false);
    resetToSignIn();
  };

  // stopFooter is the control P12 puts on every wizard step before the reset —
  // found, network and review, the three that have a job to stop. Sign-in has
  // none (DELETE /takeover would answer 404), and from the reset onwards
  // Job.Abandon refuses: the ways out then are the failure step's own buttons.
  // It is an inline two-button row rather than a dialog, on purpose: P12 names
  // both answers — Confirm and Keep going — in the household's own words, and
  // it stays open beside the step instead of covering it. The library Button's
  // default type="button" is what keeps these from submitting the network and
  // review steps' <form>s.
  // Job.Abandon also refuses once an attempt has cleared the router (A1):
  // after Try again these three steps come back, and stopping would throw
  // away the only ways back in to the router that attempt left. The server
  // says so in routerCleared, and a muted line takes the control's place.
  const stopFooter = status?.routerCleared ? (
    <p className="muted">The last attempt already cleared the router, so this set-up can't be stopped now.</p>
  ) : stopping ? (
    <div className="row" role="group" aria-label="Stop this set-up">
      <span>Stop this set-up? Nothing has been changed on the router yet.</span>
      {/* The two answers ride as one group at the sheet's 12 px rhythm
          (review round 1, ruling 3): the same language as every
          .aw-dialog-actions row — one rhythm, not an adjacency guard. */}
      <div className="aw-row-actions">
        <Button variant="quiet" disabled={busy} onClick={stopSetup}>Confirm</Button>
        <Button
          variant="primary"
          ref={keepGoing}
          onClick={() => {
            // Wave B2 §1(b): closing the group hands the focus back to the
            // button that opened it.
            focusRequest.current = "stop";
            setStopping(false);
          }}
        >
          Keep going
        </Button>
      </div>
    </div>
  ) : (
    <Button
      variant="quiet"
      ref={stopOpener}
      onClick={() => {
        // The group replaces this button, and it opens on the SAFE answer.
        focusRequest.current = "keep";
        setStopping(true);
      }}
    >
      Stop this set-up
    </Button>
  );

  // The shape below is what components/LoadFailed.tsx renders for every other
  // screen — kept inline deliberately; see that component's own comment.
  if (status === null) {
    if (err) {
      return (
        <main>
          <p className="err" role="alert">{err}</p>
          <TechnicalDetails detail={errDetail} />
          <Button
            variant="primary"
            onClick={() => {
              setErr("");
              loadStatus();
            }}
          >
            Try again
          </Button>
        </main>
      );
    }
    return <main aria-busy="true">Loading…</main>;
  }

  if (phase === "failed") {
    const c = status.classification ?? "";
    // A router that ran every line of its new settings but was never checked
    // (launch-safety spec T1): finishing runs the checks again and resets
    // nothing, so it leads, and putting the router back comes second.
    const canFinish = c === "unchecked";
    const canRestore = c === "partial" || c === "unchecked"; // a restore needs a copy AND a reachable router
    const canRetry = c !== "restored" && c !== "unreachable";
    // A refused certificate's sentence is the server's own, written for the
    // household (ruling PW-50): it is the panel's message, in plain words, not
    // an error's text under someone else's. So is an unreachable router's
    // when the server says the reset cut Amberwall's computer off from it
    // (cutOff): the computer was on the Wi-Fi the set-up replaced, the
    // settings moved its network off its address, or another router on the
    // internet cable uses the same range as the main network (P7), and the
    // sentence says what to do in place of the reset button. With no
    // sentence, the words stay.
    const serverSentence = c === "not-vouched" || (c === "unreachable" && status.cutOff === true && !!status.error);
    // Whether the job kept a before-Amberwall copy (P3): only then does the
    // card offer the old settings, and the close dialog say to save them.
    const hasCopy = status.messages.some((m) => m.step === "snapshot" && m.status === "ok");
    return (
      <main className="aw-stack">
        <h2>Set up a router from scratch</h2>
        <Card as="section">
          <h2>{classificationTitle(c)}</h2>
          {/* The outcome sentence is the phase's focus landing (the shell's
              h1 → this card's h2 → the sentence): a household whose take-over
              just failed — or was just put back — needs to be told where they
              are, and the control they clicked ("Put back what you had",
              "Set up my router") unmounted with the attempt. key={c} remounts
              the slot when the outcome itself changes (a failed take-over
              that a restore then recovered): each new outcome announces
              itself; re-renders within one outcome never steal the focus
              back. role flips alert/status with the outcome's tone. */}
          <FocusOnMount key={`${c}-${attempt}`} role={c === "restored" ? "status" : "alert"} className="row">
            <StatusDot tone={c === "restored" ? "ok" : "bad"} label={c === "restored" ? "Put back" : "Stopped"} />
            <span>{serverSentence ? status.error : classificationDetail(c)}</span>
          </FocusOnMount>
          {status.error && !serverSentence && <p className="muted"><code>{status.error}</code></p>}
          {status.needsPassword && (
            <>
              <label htmlFor="tr-pw">Router admin password</label>
              <input id="tr-pw" type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password"
                aria-describedby="tr-pw-help" />
              <p id="tr-pw-help" className="muted">{ROUTER_PASSWORD_HELP}</p>
            </>
          )}
          {canFinish && <Button variant="primary" disabled={busy} onClick={() => recover("finish")}>Finish setting up</Button>}
          {canRestore && <Button variant={canFinish ? "quiet" : "primary"} disabled={busy} onClick={() => recover("restore")}>Put back what you had</Button>}
          {canRetry && <Button variant="quiet" disabled={busy} onClick={() => recover("retry")}>Try again</Button>}
          {c === "unreachable" && (
            <Button variant="quiet" disabled={busy} onClick={() => recover("check")}>Check again</Button>
          )}
          {c !== "restored" && (
            <Button variant="quiet" disabled={busy} onClick={() => setClosing(true)}>Close this set-up</Button>
          )}
          {c === "restored" && <Button variant="quiet" disabled={busy} onClick={closeSetup}>Start again</Button>}
          {err && <p className="err" role="alert">{err}</p>}
          <TechnicalDetails detail={errDetail} />
          {hasCopy && (
            <>
              <h3>What your router had before</h3>
              <p className="muted">
                Amberwall kept a copy of your router's settings from before it started. It contains your old Wi-Fi
                passwords, so keep it somewhere safe or delete it once you are happy.
              </p>
              <SettingsTextLink job={status.id} />
            </>
          )}
        </Card>
        {closing && (
          <ConfirmDialog
            title="Close this set-up?"
            confirmLabel="Close it"
            cancelLabel="Keep it open"
            confirmVariant="danger"
            onConfirm={() => { void closeSetup(); }}
            onCancel={() => setClosing(false)}
          >
            {"Nothing on your router changes. Amberwall stops showing this set-up, and the buttons on this step go with it." +
              (hasCopy ? " If you might want the copy of your router's old settings, download it on this step first." : "")}
          </ConfirmDialog>
        )}
      </main>
    );
  }

  // What doesn't fit this router in the settings the set-up holds (M5c spec
  // §3.9). A restore brings its settings back unchecked, so the server lists
  // their misfits with the network step, and turns Continue away until they
  // are fixed. They are said as a refusal is, on the step's own line, every
  // one; a refused Continue says its own, newer list there instead. The
  // second sentence is the way out for one this step has no field for
  // (PW-70).
  const misfits = status.problems?.length
    ? ["Some of your saved settings don't fit this router. Change them before you continue.",
      "If you can't change one here, choose Stop this set-up, then Start with new settings.",
      ...status.problems.map((p) => p.message)].join(" ")
    : "";

  // What the household should know about a setting, said under its field
  // (launch-safety spec T1): the server places each warning at a field's
  // path, as it places a problem, and none of them refuses anything.
  const warningAt = (path: string) =>
    (status.warnings ?? []).filter((w) => w.path === path).map((w) => w.message).join(" ");

  // The internet port's warning (Any MikroTik spec D2): the server's word
  // about a pick that would move the household's internet, or the kept port
  // with no cable in it, said under the field it is about.
  const wanWarning = warningAt("wan.interface");

  // Where this browser says it is, offered beside a country or a time zone
  // not chosen yet, and only as a place the router's list has
  // (launch-safety spec T9).
  const countrySuggestion = country === "" ? browserCountry(choices?.countries ?? []) : "";
  const zoneSuggestion = timezone === "" ? browserTimeZone(choices?.timeZones ?? []) : "";

  // An out-of-date look (Any MikroTik spec D5): every step the job could
  // still take is refused server-side, so the sentence and its Check again
  // stand at the top of whichever step the wizard lands on. Check again is
  // "Stop setting up" — the DELETE, the tidy-up, and back to sign-in —
  // because signing in again is the only way forward.
  const stale = status?.factsOutOfDate === true && phase !== "signin";
  const staleCard = stale ? (
    <div className="stack">
      <FocusOnMount role="alert" className="err">
        Amberwall has been updated since it looked at this router, so it needs to look again. Sign in to the router once
        more.
      </FocusOnMount>
      <Button variant="primary" disabled={busy} onClick={stopSetup}>{busy ? "Checking…" : "Check again"}</Button>
    </div>
  ) : null;

  // passwordField is the router's admin password on the network and review
  // steps, shown while the job needs it: Amberwall has restarted since it
  // signed in to the router, and holds no sign-in for it now. Continue's
  // review and Set up my router both sign in to the router, and Check it
  // again runs the same review. The failure step has a field of its own.
  const passwordField = (id: string) => status?.needsPassword ? (
    <>
      <p>
        Amberwall has restarted since it last signed in to the router, so it needs the router's admin password
        again.
      </p>
      <label htmlFor={id}>Router admin password</label>
      <input id={id} type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password"
        aria-describedby={`${id}-help`} />
      <p id={`${id}-help`} className="muted">{ROUTER_PASSWORD_HELP}</p>
    </>
  ) : null;

  return (
    <main className="aw-stack">
      {phase === "signin" && (
        <Card as="section">
          <StepHeading>Set up a router from scratch</StepHeading>
          <p className="muted">
            Amberwall will sign in to your router once with its admin password, then create its own account and
            certificate. It never stores the admin password you type here.
          </p>
          <form
            className="stack"
            onSubmit={async (e) => {
              e.preventDefault();
              await doStart();
            }}
          >
            <label htmlFor="tch">Router address</label>
            <input id="tch" value={host} onChange={(e) => setHost(e.target.value)} inputMode="decimal" />
            <label htmlFor="tcu">Router admin user</label>
            <input id="tcu" value={user} onChange={(e) => setUser(e.target.value)} autoComplete="off"
              autoCapitalize="none" autoCorrect="off" spellCheck={false} />
            <label htmlFor="tcp">Router admin password</label>
            <input id="tcp" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password"
              aria-describedby="tcp-help" />
            <p id="tcp-help" className="muted">{ROUTER_PASSWORD_HELP}</p>
            <Button type="submit" variant="primary" disabled={busy}>{busy ? "Looking…" : "Look at my router"}</Button>
          </form>
        </Card>
      )}

      {phase === "found" && status.facts && (
        <Card as="section">
          <StepHeading>What we found</StepHeading>
          {staleCard}
          <dl>
            {/* A stale job's facts are an older look's, with no hardware
                part: the Model, Internet and Wi-Fi lines would name things
                the look never saw (an ax3 read as "No Wi-Fi radio"), and
                the stale card above already asks for the new look (review
                R22). The software line is not of that part, and stays. A
                blocked router's Internet line would say "couldn't tell"
                beside the very blocker that told, so a blocked card has
                none (review R21). */}
            {!stale && (<>
              <dt>Model</dt>
              <dd>{status.facts.board}</dd>
            </>)}
            <dt>Software</dt>
            <dd>RouterOS {status.facts.version}</dd>
            {!stale && !status.facts.blocker && (<>
              <dt>Internet</dt>
              <dd>{internetLine(status.facts)}</dd>
            </>)}
            {!stale && (<>
              <dt>Wi-Fi</dt>
              <dd>{radioSummary(status.facts.hardware)}</dd>
            </>)}
          </dl>
          {/* What the server says beside the settings, as it comes
              (launch-safety spec T1): where Amberwall's computer is, each
              network moved out of the way of one in use, and warnings. */}
          {(status.facts.notes ?? []).map((n, i) => <p key={i} className="muted">{n}</p>)}
          {(status.facts.warnings ?? []).map((w, i) => <p key={i} className="warn">{w}</p>)}
          {status.untested && !status.facts.blocker && (
            <label htmlFor="t-untested" className="row">
              <input id="t-untested" type="checkbox" checked={untestedOk}
                onChange={(e) => setUntestedOk(e.target.checked)} />{" "}
              I understand. Set this router up anyway.
            </label>
          )}
          {status.facts.blocker ? (
            <>
              <p className="err" role="alert">{status.facts.blockerHelp}</p>
              <Button variant="primary" onClick={checkBlocker} disabled={busy}>{busy ? "Checking…" : "Check again"}</Button>
            </>
          ) : status.restore ? (
            // The settings Amberwall kept when it last disconnected, offered
            // beside a fresh start (M5c spec §3.9). Restoring asks the server;
            // the fresh start is the settings Start offered, as Continue is when
            // nothing was kept, and asks it nothing. While a restore runs, both
            // wait for its answer, as the failure step's choices do. What the
            // restore will leave out is said under the offer, muted.
            <>
              <p>Amberwall kept your settings from {fmtDate(status.restore.savedAt)}, Wi-Fi passwords included.</p>
              {(status.restore.left ?? []).map((l, i) => <p key={i} className="muted">{l}</p>)}
              <div className="aw-row-actions">
                <Button variant="primary" onClick={() => acceptUntestedThen(doRestore)}
                  disabled={busy || (status.untested && !untestedOk)}>
                  {busy ? "Restoring…" : "Restore your saved settings"}
                </Button>
                <Button variant="quiet"
                  onClick={() => acceptUntestedThen(async () => enterNetwork(status.intent ?? ""))}
                  disabled={busy || (status.untested && !untestedOk)}>
                  Start with new settings
                </Button>
              </div>
            </>
          ) : (
            <Button variant="primary"
              onClick={() => acceptUntestedThen(async () => enterNetwork(status.intent ?? ""))}
              disabled={busy || (status.untested && !untestedOk)}>Continue</Button>
          )}
          {stopFooter}
        </Card>
      )}

      {phase === "network" && status.facts && (
        <Card as="section">
          <StepHeading>Your network</StepHeading>
          {staleCard}
          <form
            className="stack"
            onSubmit={async (e) => {
              e.preventDefault();
              await acceptUntestedThen(submitNetwork);
            }}
          >
            {/* The internet port, a choice on every router (Any MikroTik
                spec D2): set to the stored settings' own port when the
                router has it, else the port the finder found, or the
                suggested one. The server warns or refuses another pick
                under it — the warning is the field's accessible description
                (review R18), the way NetworkForm's subnet warning is, with
                the refusal joined when both show. */}
            <label htmlFor="net-wan">Internet port</label>
            <select id="net-wan" value={wanPort}
              onChange={(e) => changeWanPort(e.target.value)}
              aria-invalid={placed.wan ? true : undefined}
              aria-describedby={[wanWarning && "net-wan-warning", placed.wan && "net-wan-problem"]
                .filter(Boolean).join(" ") || undefined}>
              {(status.facts.hardware?.ports ?? []).map((p) => (
                <option key={p} value={p}>{p}</option>
              ))}
            </select>
            {wanWarning && <p id="net-wan-warning" className="warn">{wanWarning}</p>}
            {placed.wan && <p id="net-wan-problem" className="err" role="alert">{placed.wan}</p>}
            {Object.keys(status.facts.hardware?.radios ?? {}).length > 0 ? (
              <>
                {/* None of these fields is left to the platform keyboard: a
                    Wi-Fi name or passphrase must later match or be retyped
                    character for character, and an iPhone's default keyboard
                    capitalises and autocorrects what is typed — a mangled
                    value fails silently on every device in the house,
                    minutes after the reset, with no obvious cause.
                    type="password" suppresses both; the two clear-text
                    password fields gave that up deliberately, so they opt out
                    explicitly. The country and the time zone are chosen from
                    the router's own lists (M5c spec §2.8): nothing is typed
                    for them at all. */}
                <label htmlFor="net-ssid-name">Wi-Fi name</label>
                <input id="net-ssid-name" value={ssidName} onChange={(e) => changeSsidName(e.target.value)}
                  autoCapitalize="none" autoCorrect="off" spellCheck={false} />
                {/* The generated password is shown in clear here — spec §5
                    step 2 — never masked with type="password" (review
                    finding, Critical): a household that cannot read its own
                    new Wi-Fi password off this screen cannot join its own
                    network. After a reload, GET /takeover has masked it, and
                    the plain-text field then simply shows the •••••••• dots
                    themselves — still legible as "this is hidden, type a new
                    one to change it", never mistaken for a real password. */}
                <label htmlFor="net-ssid-pass">Wi-Fi password</label>
                <input id="net-ssid-pass" type="text" value={ssidPassword}
                  onChange={(e) => setSsidPassword(e.target.value)}
                  autoCapitalize="none" autoCorrect="off" spellCheck={false} />
                <label htmlFor="net-guest-on">
                  <input id="net-guest-on" type="checkbox" checked={guestOn}
                    onChange={(e) => changeGuestOn(e.target.checked)} />{" "}
                  Turn on guest Wi-Fi
                </label>
                <label htmlFor="net-guest-name">Guest Wi-Fi name</label>
                <input id="net-guest-name" value={guestName} onChange={(e) => changeGuestName(e.target.value)}
                  autoCapitalize="none" autoCorrect="off" spellCheck={false} />
                <label htmlFor="net-guest-pass">Guest Wi-Fi password</label>
                <input id="net-guest-pass" type="text" value={guestPassword}
                  onChange={(e) => setGuestPassword(e.target.value)}
                  autoCapitalize="none" autoCorrect="off" spellCheck={false} />
                <label htmlFor="net-country">Country</label>
                {/* A country NAME, spelt the router's way ("United Kingdom"),
                    which is also the key into the 5 GHz low-power ranges. A
                    router is in one country, so every radio gets this one.
                    Nothing chooses it for the household (launch-safety spec
                    T9): it starts at "Not chosen yet", and the country this
                    browser's languages name is offered beside it. The list
                    leaves out Superchannel, which is not a country, and two
                    regional settings; a document that holds one of those
                    keeps it on show. */}
                <select id="net-country" ref={countrySelect} value={country}
                  onChange={(e) => changeCountry(e.target.value)}
                  aria-invalid={placed.country ? true : undefined}
                  aria-describedby={placed.country ? "net-country-problem" : undefined}>
                  <Choices list={choices?.countries ?? []} stored={country} />
                </select>
                {countrySuggestion && (
                  <Button onClick={() => { changeCountry(countrySuggestion); countrySelect.current?.focus(); }}>
                    Use {countrySuggestion} (this browser's region)
                  </Button>
                )}
                {placed.country && <p id="net-country-problem" className="err" role="alert">{placed.country}</p>}
              </>
            ) : (
              <p className="muted">
                This router has no Wi-Fi radio, so it connects over its network ports instead:{" "}
                {(status.facts.hardware?.ports ?? []).filter((p) => p !== more.wan?.iface).join(", ")}.
              </p>
            )}
            <label htmlFor="net-timezone">Time zone</label>
            {/* The router's time zones that are places (Area/City), and UTC.
                Nothing chooses one for the household (launch-safety spec
                T9): it starts at "Not chosen yet", and this browser's own
                zone is offered beside it. A document that holds a zone the
                list leaves out, such as Etc/GMT+1, keeps it on show. */}
            <select id="net-timezone" ref={zoneSelect} value={timezone}
              onChange={(e) => setTimezone(e.target.value)}
              aria-invalid={placed.timezone ? true : undefined}
              aria-describedby={placed.timezone ? "net-timezone-problem" : undefined}>
              <Choices list={choices?.timeZones ?? []} stored={timezone} />
            </select>
            {zoneSuggestion && (
              <Button onClick={() => { setTimezone(zoneSuggestion); zoneSelect.current?.focus(); }}>
                Use {zoneSuggestion} (this browser's time zone)
              </Button>
            )}
            {placed.timezone && <p id="net-timezone-problem" className="err" role="alert">{placed.timezone}</p>}
            {choicesErr && (
              <div className="stack">
                <p className="err">Amberwall could not load the time zones, countries, channels and widths to choose from: {choicesErr}</p>
                <Button variant="quiet" onClick={loadChoices}>Try again</Button>
              </div>
            )}
            {/* Everything else the document holds, one card per section, for
                the household that does want to change it. Closed by default:
                the fields above are the whole story for everyone else. The
                cards report their changes up rather than saving anything —
                nothing here reaches the router until Continue sends the
                whole document. A refusal at a network's subnet opens it
                (submitNetwork). */}
            <details open={moreOpen} onToggle={(e) => setMoreOpen(e.currentTarget.open)}>
              <summary>More settings</summary>
              <p className="muted">
                These are already set up for a normal home network. Change them only if you need to.
              </p>
              {more.wan && <WanForm embedded value={more.wan} onChange={setWan} />}
              {more.networks.map((n) => (
                <NetworkForm key={n.key} embedded value={n} ports={portChoices} onChange={updateNetwork}
                  subnetWarning={warningAt(`networks[${n.key}].subnet`)} subnetProblem={placed[`subnet:${n.key}`]} />
              ))}
              {more.radios.map((r) => (
                <RadioForm key={r.band} embedded value={r} onChange={updateRadio} ssidsOnBand={ssidsOn(r.band)}
                  choices={choices} />
              ))}
              {more.ssids.map((s) => (
                <SSIDForm key={s.key} embedded value={s} onChange={updateSSID} />
              ))}
            </details>
            {passwordField("net-pw")}
            {/* The same tick, for a job another tab or an API client parked
                at this step untested and unaccepted (Any MikroTik spec D3):
                its Continue posts the acceptance first, as the first
                screen's ways on do. */}
            {status.untested && !status.facts.untestedAccepted && (
              <label htmlFor="t-untested" className="row">
                <input id="t-untested" type="checkbox" checked={untestedOk}
                  onChange={(e) => setUntestedOk(e.target.checked)} />{" "}
                I understand. Set this router up anyway.
              </label>
            )}
            <Button type="submit" variant="primary" disabled={busy || (status.untested && !untestedOk)}>
              {busy ? "Saving…" : "Continue"}
            </Button>
          </form>
          {stopFooter}
        </Card>
      )}

      {phase === "review" && (() => {
        const phraseToType = review?.phrase || "take over";
        // Forgiven the way the server's own Confirm forgives it
        // (internal/takeover/apply.go: TrimSpace + ToLower) — iOS's default
        // autoCapitalize hands back "Take over" for a household that typed
        // exactly what the label asked for, and a strict comparison left
        // them on this screen for ever with the button silently disabled.
        const phraseMatches = phrase.trim().toLowerCase() === phraseToType.trim().toLowerCase();
        // After a reload the line comes from the job's messages, where each step's "running" write comes before
        // its "ok": the last "ok" names the copy, and a second review reuses the same one (snapshot.go).
        const backupLine = review?.routerBackup
          ? `Amberwall kept a copy of what your router had, as ${review.routerBackup}.`
          : status.messages.filter((m) => m.step === "snapshot" && m.status === "ok").at(-1)?.message;
        // The renumber warning again, above the phrase that starts the set-up
        // (launch-safety spec T1): the review's own, or after a reload, the
        // job's, which says the same.
        const reviewWarnings = review?.warnings ?? (status.warnings ?? []).map((w) => w.message);
        // Where Amberwall's computer is, as Review last read it (launch-safety
        // spec T7). One on the router's Wi-Fi loses its link part-way through,
        // so Set up my router waits for the household's tick as well.
        const onWifi = status.facts?.host?.onWifi === true;
        return (
          <Card as="section">
            <StepHeading>Ready to set up your router</StepHeading>
            {staleCard}
            <ol>
              <li>Amberwall keeps a copy of what your router has now.</li>
              <li>It clears the router and loads the new configuration.</li>
              <li>Your network will be offline for about two minutes while it restarts.</li>
              <li>It checks that everything works, then tidies up.</li>
            </ol>
            {hasRadios(status.facts?.hardware)
              ? <p>Once it's done, every device will need the new Wi-Fi name and password to reconnect.</p>
              : <p>Devices on cables reconnect by themselves once the router is back.</p>}
            {backupLine && <p className="muted">{backupLine}</p>}
            <p className="muted">
              Amberwall has checked your settings, and the router has checked that it can read them. The router only
              finds some mistakes once it runs them — if that happens, the wizard tells you and you can put the router
              back.
            </p>
            {review && (
              <details>
                <summary>What Amberwall will send to your router</summary>
                <pre>{review.script}</pre>
                <pre>{review.dryRun}</pre>
              </details>
            )}
            {/* The found card's warnings again: the Wi-Fi one while the
                computer is still on the router's Wi-Fi, as Review last
                wrote it, the newer-RouterOS one, and the has-not-been-tested
                one, which Review's own warnings below don't repeat. */}
            {(status.facts?.warnings ?? []).map((w, i) => <p key={i} className="warn">{w}</p>)}
            {reviewWarnings.map((w, i) => <p key={i} className="warn">{w}</p>)}
            {/* Set up my router and Check it again both sign in, so the field stands above either. */}
            {passwordField("rev-pw")}
            {/* An expired review (launch-safety spec T3) cannot be confirmed,
                so its sentence and Check it again stand where the phrase was,
                and the sentence takes the focus from the button that went. */}
            {expired ? (
              <div className="stack">
                <FocusOnMount role="alert" className="err">{expired}</FocusOnMount>
                <Button variant="primary" disabled={busy} onClick={checkAgain}>Check it again</Button>
              </div>
            ) : (
              <form
                className="stack"
                onSubmit={async (e) => {
                  e.preventDefault();
                  await submitConfirm();
                }}
              >
                {onWifi && (
                  <label htmlFor="rev-wifi">
                    <input id="rev-wifi" type="checkbox" checked={wifiAcknowledged}
                      onChange={(e) => setWifiAcknowledged(e.target.checked)} />{" "}
                    I'll reconnect the computer running Amberwall to the new Wi-Fi myself, then press Check again.
                  </label>
                )}
                <label htmlFor="rev-phrase">Type &quot;{phraseToType}&quot; to confirm</label>
                <input id="rev-phrase" ref={phraseInput} value={phrase} onChange={(e) => setPhrase(e.target.value)}
                  autoCapitalize="none" autoCorrect="off" spellCheck={false} />
                <Button type="submit" variant="primary" disabled={busy || !phraseMatches || (onWifi && !wifiAcknowledged)}>
                  Set up my router
                </Button>
              </form>
            )}
            {stopFooter}
          </Card>
        );
      })()}

      {phase === "running" && (() => {
        const statuses = stepStatuses(status, progress);
        const currentStep = progress?.step || status.step;
        const currentMsg = progress?.message;
        const liveText = currentMsg ? currentMsg : currentStep ? stepLabel(currentStep) + "…" : "";
        return (
          <Card as="section">
            <h2>Setting up your router</h2>
            <ul className="plain">
              {WIZARD_STEPS.map((s) => (
                <li key={s} className="row">
                  {/* M3 (Wave C): the name leads and the status follows —
                      "Clearing the router Working", never "Done Connecting
                      to your router", which read the state as the noun. */}
                  <span>{stepLabel(s)}</span> <StatusDot tone={toneFor(statuses[s])} label={labelFor(statuses[s])} />
                </li>
              ))}
            </ul>
            {/* The phase's focus landing is the live line, not the heading:
                Maintain's ApplyProgressLine shape. Focus is the reading
                position on the live region (role=status is implicitly
                aria-live=polite), and the step updates that follow announce
                politely without ever moving the focus again. */}
            <FocusOnMount key={landing} role="status">{liveText}</FocusOnMount>
            {refetchErr && (
              <div className="stack" ref={refetchSlot}>
                <p className="err" role="alert">{refetchErr}</p>
                <TechnicalDetails detail={refetchDetail} />
                <Button variant="quiet" onClick={refetchStatus}>Try again</Button>
              </div>
            )}
            {currentStep === "wait" && hasRadios(status.facts?.hardware) && (
              <p>
                {/* spec §5 step 4's copy, verbatim, with "Heads up: " prepended: this paragraph sits
                    under a live progress list, so it needs a lead-in that marks it as an aside rather
                    than as the next thing that happened. */}
                Heads up: your phone will drop off the old Wi-Fi while this happens. That is expected — rejoin it
                with the new name and password when the router is back.
              </p>
            )}
          </Card>
        );
      })()}

      {phase === "done" && (() => {
        const fields = safeReadFields(status.intent);
        // The port the internet cable was in, when the settings name another
        // internet port: it joined no network during the set-up, and the
        // change that adds it is waiting. The note shows only beside a
        // waiting change, so it never promises one the server did not park.
        const pick = safeReadMoreSettings(status.intent).wan?.iface ?? "";
        const oldPort = pick && cablePort !== pick ? cablePort : "";
        // The router said no cable was in that port when it was read: its
        // link was down. Then the note can't say the cable was there.
        const oldPortUnplugged = status.facts?.links?.[oldPort] === false;
        // The passwords come from clearIntent, as the codes do: this tab's own
        // copy with its fields applied, or status.intent when it holds none.
        // Every answer after Start's masks a password the server holds (R11),
        // so status.intent alone would hide even one this tab generated or the
        // household typed (PW-72). A password still masked is one this tab
        // never held in clear. After a restore in this tab, that is a saved
        // password nobody retyped (PW-70). Otherwise the tab was reloaded, or
        // read the set-up back after Start's answer.
        const heldPassword = (key: string) => clearIntent?.wifi.ssids.find((s) => s.key === key)?.passphrase ?? "";
        const showPassword = (p: string) => {
          if (p && p !== PASSWORD_MASK) return p;
          if (restoredSaved) return "Kept from your saved settings — see Manage configuration.";
          return "Hidden after a reload — see Manage configuration.";
        };
        return (
          <>
            <Card as="section">
              <StepHeading>Your router is ready</StepHeading>
              {fields.ssidName ? (
                <dl>
                  <dt>Wi-Fi name</dt>
                  <dd>{fields.ssidName}</dd>
                  <dt>Wi-Fi password</dt>
                  <dd>{showPassword(heldPassword("home"))}</dd>
                  {fields.guestPresent && fields.guestOn && (
                    <>
                      <dt>Guest Wi-Fi name</dt>
                      <dd>{fields.guestName}</dd>
                      <dt>Guest Wi-Fi password</dt>
                      <dd>{showPassword(heldPassword("guest"))}</dd>
                    </>
                  )}
                </dl>
              ) : (
                <p className="muted">This router has no Wi-Fi, so it connects over its network ports.</p>
              )}
              {ssidList.map((s) => (
                // A figure with its own figcaption, not a bare image or an
                // unnamed button (ruling R33): with two networks, a QR code
                // says nothing about which one it joins, and after a reload
                // two buttons are both named "Show password" with nothing
                // else on screen to tell them apart, sighted or not.
                <figure key={s.key} className="row">
                  <figcaption>{s.name}</figcaption>
                  {codes[s.key] ? (
                    // The outcome is the focus landing (fix round 1): the
                    // dialog's trap restores focus to the "Show password"
                    // button the instant it closes, and the fetch then swaps
                    // that button for the code — unmounting the element
                    // holding focus and dropping it to <body> at the exact
                    // moment the screen shows a credential. The slot takes
                    // the focus when it appears, the same shape as VPN's
                    // half-failed Replace (FF).
                    <FocusOnMount role="status">
                      <img src={codes[s.key]} alt={`Scan this to join ${s.name}`} className="aw-qr" />
                    </FocusOnMount>
                  ) : (
                    <Button variant="quiet" aria-label={`Show password for ${s.name}`} onClick={() => setRevealingSsid(s.key)}>
                      Show password
                    </Button>
                  )}
                </figure>
              ))}
              {shareErr && <p className="err" role="alert">{shareErr}</p>}
              <Link to="/maintain" className="aw-link">Go to Manage configuration</Link>
            </Card>

            {oldPort && count > 0 && (
              <p>{(oldPortUnplugged
                ? `${oldPort} isn't on any network yet, because the router's old settings used it for the internet. `
                : `${oldPort} isn't on any network yet, because your internet cable was in it during the set-up. `)
                + `To use ${oldPort} for your devices, review and apply the change that is waiting.`}</p>
            )}
            {/* The tray offers any change that is waiting: one the set-up
                parked as it finished (the old port's, or the one that
                moves the fixed address of the computer running Amberwall
                with it), or one a fix from the security card parked. It
                renders nothing when no change is waiting. */}
            <PendingBanner />

            {/* Fix round 1, Important 3: this screen has no drift card of its
                own (that lives on Maintain), so a bare "#drift" anchor would
                be dead here — driftCardHref points a drift-linked
                instruction at Maintain's drift card instead. */}
            <AuditCard report={audit} loadError={auditErr} onReload={() => { setAuditErr(""); loadAudit(); }}
              onChanged={() => { loadAudit(); refresh(); }} driftCardHref="/maintain#drift"
              applyEpoch={applyEpoch} applyError={applyError} applyWords={applyWords} />

            {/* No admin password here: the one the take-over set opens nothing
                while admin stays switched off (T6). The backup command is
                written out, not linked, and sits whole in a <pre> so it can be
                selected in one go. It names the file for the date and time, as
                the README and the guide do, so a new backup never replaces an
                older one. */}
            <Card as="section">
              <h2>If you ever lose Amberwall</h2>
              <p>
                Your router now answers only to Amberwall. Its built-in admin account is switched off, so there
                is no router password to write down.
              </p>
              <p>
                Keep a copy of Amberwall's data, so you can get back in if the computer running Amberwall fails.
                On that computer, run:
              </p>
              <pre><code>{"docker compose exec -T amberwall /amberwalld backup > amberwall-backup-$(date +%F-%H%M%S).tar"}</code></pre>
              <p>
                Keep the file away from that computer, and treat it like a password. The guide's "Backing up and
                restoring" section has the details.
              </p>
              <p>
                With a copy, a new Amberwall picks up where this one left off. Without one, hold the router's reset
                button to clear it, then set it up again with Amberwall. Your settings are lost, but the router is
                not.
              </p>
            </Card>

            <Card as="section">
              <h2>What your router had before</h2>
              <p className="muted">
                Amberwall kept a copy of your router's settings from before it started. These files contain
                your old Wi-Fi passwords, so keep them somewhere safe or delete them once you are happy.
              </p>
              {/* Only while the server keeps the backup's password, which is
                  when the command prints it: a take-over from before
                  launch-safety spec T12 left its backup unlocked. */}
              {status.backupLocked && (
                <p className="muted">
                  The backup file is locked with a password Amberwall made. <code>docker exec amberwall /amberwalld router credentials</code> prints it.
                </p>
              )}
              {/* The two before-Amberwall downloads (fix round 1, minor 7, now
                  on the library): snapshotUrl carries ?reveal=1, so a bare
                  link would reveal and audit with no confirmation at all —
                  and an async dialog cannot guard a navigation it is still
                  open over. ConfirmLink always cancels the click, asks, and
                  on a yes starts the download as a detached anchor. */}
              <SettingsTextLink job={status.id} />
              <ConfirmLink
                href={api.snapshotUrl("backup", status.id)}
                download
                className="aw-btn aw-btn-quiet"
                title="Save a copy of the old settings?"
                body="This downloads a copy of your router's old settings, including its old passwords, and records that you did."
                confirmLabel="Download it"
                cancelLabel="Not now"
                confirmVariant="primary"
              >
                Download the full backup
              </ConfirmLink>
            </Card>

            {/* The done step's reveals, as the house dialog. Each opens on the
                safe answer, so a reflex Enter hides instead of revealing, and
                the request leaves only from the confirm. */}
            {revealingSsid !== null && (() => {
              const target = ssidList.find((s) => s.key === revealingSsid);
              if (!target) return null;
              return (
                <ConfirmDialog
                  title={`Share ${target.name}'s password?`}
                  confirmLabel="Show the code"
                  cancelLabel="Not now"
                  confirmVariant="primary"
                  onConfirm={() => {
                    setRevealingSsid(null);
                    void drawSharedCode(target.key);
                  }}
                  onCancel={() => setRevealingSsid(null)}
                >
                  {SHARE_CONFIRM}
                </ConfirmDialog>
              );
            })()}
          </>
        );
      })()}

      {(err || misfits) && <p className="err" role="alert">{err || misfits}</p>}
      <TechnicalDetails detail={errDetail} />
    </main>
  );
}
