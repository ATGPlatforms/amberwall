import { bandLabel } from "./forms/RadioForm";

export function fmtBps(n: number): string {
  const bits = n * 8;
  if (bits >= 1e9) return (bits / 1e9).toFixed(1) + " Gb/s";
  if (bits >= 1e6) return (bits / 1e6).toFixed(1) + " Mb/s";
  if (bits >= 1e3) return (bits / 1e3).toFixed(0) + " kb/s";
  return bits.toFixed(0) + " b/s";
}

export function fmtUptime(s: number): string {
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

export function fmtAgo(iso: string): string {
  const ms = Date.now() - new Date(iso).getTime();
  const min = Math.floor(ms / 60000);
  if (min < 1) return "just now";
  if (min < 60) return `${min} min ago`;
  const h = Math.floor(min / 60);
  if (h < 24) return `${h} h ago`;
  return `${Math.floor(h / 24)} d ago`;
}

// checkedLabel guards against Go's zero time.Time ("0001-01-01T00:00:00Z"),
// which a report's own checkedAt serialises as before its first check has
// ever run: a real elapsed-time reading is not what fmtAgo would (wrongly)
// report for that string, so it reads as "never" instead. Shared by the
// drift card (Maintain.tsx) and AuditCard.tsx — fix round 1, minor 4: one
// definition, not two copies that could drift apart.
export function checkedLabel(iso?: string): string {
  return iso && !iso.startsWith("0001-01-01") ? fmtAgo(iso) : "never";
}

// fmtClock is a time of day in the household's own locale — "15:30" — for
// every card that says when something ends: a paused rule, a paused device.
// One definition rather than a copy per card, for the reason checkedLabel is
// one.
export function fmtClock(iso: string): string {
  return new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

// fmtDate is a day in the household's own locale ("26 September 2026" in
// en-GB), with no time of day: the Router screen's "changed <date>" (M5c
// spec §3.6).
export function fmtDate(iso: string): string {
  return new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" });
}

// shortFingerprint is a certificate's fingerprint as the daemon's logs print
// it (fingerprintPrefix, serve_router.go): the first twelve characters and an
// ellipsis, or the whole of one no longer than that. The Router screen's
// "Previously <short fingerprint>" (M5c spec §3.6).
export function shortFingerprint(fp: string): string {
  return fp.length <= 12 ? fp : fp.slice(0, 12) + "…";
}

// ALARM_TITLES mirrors the phrasing in internal/notify.Format (no RouterOS
// jargon in primary copy, master §10). It covers the seven M1 alarm types;
// device-identity types (new_device/device_online/device_offline) normally
// render a device name first (see Dashboard), so their entries here are the
// generic fallback for the rare case a payload carries no name/hostname/mac.
const ALARM_TITLES: Record<string, string> = {
  new_device: "New device joined",
  device_online: "Device is back online",
  device_offline: "Device went offline",
  wan_down: "Internet connection is down",
  wan_up: "Internet connection restored",
  router_reboot: "Router rebooted",
  telemetry_gap: "Lost contact with the router",
  apply_failed: "A change to your router did not work",
  config_drift: "Someone changed your router outside Amberwall",
  // M4a sweep (decision 5, fix round 1): the compensating write behind a pause
  // or a resume failed as well, so the router is holding a pause nothing will
  // clear. This entry is the device half — the commoner subject — and the
  // words finish the sentence the row's bold half starts, so the title carries
  // the remedy without repeating the name the row already shows. The rule half
  // is the payload branch in alarmTitle below, the same split as telemetry_gap.
  pause_stuck: "has a stuck pause — open this device and press Resume",
  // M3b (spec §7). These three complete the Alerts row's own sentence —
  // <strong>subject</strong> <muted>words</muted> — rather than repeating it,
  // which is why they start lower case and read as verbs. internal/notify's
  // Format sends the whole sentence to a phone. threat_hit is the one with a
  // payload branch of its own below: the address and the list's name are what
  // tell two rows apart (D8).
  threat_hit: "tried to reach a known malicious address",
  port_scan: "is scanning other devices' ports",
  login_failure_burst: "made five failed sign-ins to the router in ten minutes",
  // M4b (spec §9). The versionless sentence: the payload branch in alarmTitle
  // below completes it with both versions, in internal/notify's own phrasing
  // (notify.go's update_available case) — a row and a push notification must
  // not describe one alarm with different words.
  update_available: "A newer RouterOS is available for your router",
  // M5b (spec §6.4): earlier changes that never reached the router. The row's
  // bold half is "Router", as config_drift's is, and internal/notify's Format
  // sends the same title to a phone.
  unfinished_changes: "Some earlier changes didn't fully reach the router",
  // M5c (spec §3.3, "Confirmed"): the whole sentence, as internal/notify's
  // Format sends it to a phone. The row's bold half is "Router".
  router_certificate_changed:
    "Your router started using a new web certificate, and confirmed it over its secure connection. Amberwall now trusts the new one.",
  // M5c (spec §3.4): the push's title. The row reads the cause's sentence
  // instead (alarmTitle below), and this only for a cause this build does not
  // know.
  router_identity_unconfirmed: "Amberwall couldn't confirm your router's identity",
  // A radio that has stopped working: the bandless title, for a payload with
  // no band. The row reads radioFailedLine instead (alarmTitle below).
  radio_failed: "A Wi-Fi radio has stopped working",
};

// radioFailedLine is a radio that has stopped working, in internal/notify's
// own words for its push, title and body: the band as a household reads it,
// what that means for their Wi-Fi, and the router's reason when it gave one.
// The Router screen's line and the Alerts row both read it.
export function radioFailedLine(band: string, reason?: string): string {
  const b = bandLabel(band);
  const line = `The ${b} radio has stopped working. Your Wi-Fi is off the air on ${b}.`;
  return reason ? `${line} The router says: ${reason}.` : line;
}

// TRUST_CAUSE_SENTENCES is M5c spec §3.3's sentence for each cause of
// router_identity_unconfirmed, word for word. internal/notify's Format sends
// the same sentence as the push's body.
const TRUST_CAUSE_SENTENCES: Record<string, string> = {
  disagrees:
    "Your router says it is using a different certificate from the one Amberwall was shown. Something on your network may be answering in its place. Amberwall has stopped sending anything to it. Check again once your network is back to normal.",
  hostkey_changed: "Your router's identity changed completely, as if it was reset or replaced.",
  auth_refused: "The router no longer accepts Amberwall's key.",
  password_refused:
    "The router no longer accepts Amberwall's password, though it still accepts its key. Someone may have changed the password of the amberwall account on the router.",
  ssh_unreachable:
    "Amberwall couldn't reach the router's secure shell to check. If someone switched it off, switch it back on and press Check again.",
  answer_unreadable: "The router's answer couldn't be read. Press Check again.",
  env_configured:
    "This router's connection is set in the server's environment, so Amberwall can't check it. Update AW_ROUTER_FINGERPRINT.",
};

// trustCauseSentence is a router_identity_unconfirmed cause's sentence, or
// undefined for a cause this build does not know.
export function trustCauseSentence(cause: string | undefined): string | undefined {
  return cause ? TRUST_CAUSE_SENTENCES[cause] : undefined;
}

// SET_UP_AGAIN_CAUSES are the causes M5c spec §3.3 offers the way out for,
// reset and restore: the four from "Host key changed" to "Answer unreadable".
// Interception (disagrees) is never offered it, and an environment-configured
// router is put right in the server's environment, not by a reset.
const SET_UP_AGAIN_CAUSES = new Set(["hostkey_changed", "auth_refused", "ssh_unreachable", "answer_unreadable"]);

// offersSetUpAgain says whether the Router screen's unconfirmed card offers
// the way out and Set up again for cause (§3.6). A cause this build does not
// know is offered nothing it cannot vouch for.
export function offersSetUpAgain(cause: string | undefined): boolean {
  return SET_UP_AGAIN_CAUSES.has(cause ?? "");
}

// trustCardTitle is the heading of the Router screen's unconfirmed card for
// cause. A refused password has its own: the router is there, and only
// Amberwall's sign-in fails. internal/notify gives the push the same title.
export function trustCardTitle(cause: string | undefined): string {
  return cause === "password_refused"
    ? "Amberwall can't sign in to your router"
    : "Amberwall couldn't confirm your router's identity";
}

// SIGN_IN_REFUSAL_CAUSES are the causes for which the router refused
// Amberwall's sign-in, its key or its password: the card says how to connect
// the router again, and the status dot why it doesn't answer.
const SIGN_IN_REFUSAL_CAUSES = new Set(["auth_refused", "password_refused"]);

// isSignInRefusal says whether cause is a refused sign-in.
export function isSignInRefusal(cause: string | undefined): boolean {
  return SIGN_IN_REFUSAL_CAUSES.has(cause ?? "");
}

// ROUTER_PASSWORD_HELP is the line under each field that asks for the
// router's own password: the take-over's and Connect's. Whatever the fields'
// autocomplete tokens say, a browser may offer the Amberwall sign-in it saved
// for this address, or a strong password of its own.
export const ROUTER_PASSWORD_HELP =
  "Your browser may offer your Amberwall sign-in or a strong password here. Use neither: type the router's own password.";

// alarmTitle maps an alarm type to a plain-language title. Unknown types
// (e.g. a future alarm type this build predates) are humanized rather than
// shown raw, so snake_case jargon can never leak into a primary label. A
// payload narrows three of them: telemetry_gap has a REST half and a syslog
// half (M3c, P15), told apart by payload.source; pause_stuck has a device half
// and a rule half — a household has to be told which kind of thing to go and
// open, and a rule's row would otherwise read as a device's; and threat_hit
// names the address it tried to reach and the list that listed it.
export function alarmTitle(type: string, payload?: Record<string, string>): string {
  if (type === "telemetry_gap" && payload?.source === "syslog") return "The router has stopped sending its log";
  if (type === "pause_stuck" && payload?.kind === "rule") {
    return "has a stuck pause — open this rule and press Resume";
  }
  // D8 (finding 20): the row read the same words for every destination, so two
  // hits from one device were indistinguishable. The address and the list's
  // own name are in the payload and the push notification already says both —
  // "(dst, on the <name> list)" is that sentence's own phrasing — so the row
  // says them too. With an address but no list name the address still goes in:
  // it is the part that tells two rows apart, and it is never RouterOS jargon.
  if (type === "threat_hit" && payload?.dst) {
    const where = payload.feedName ? `${payload.dst}, on the ${payload.feedName} list` : payload.dst;
    return `tried to reach a known malicious address (${where})`;
  }
  // M4b (spec §9): both versions, in notify.go's own phrasing — the row once
  // read "Router — Update available" and dropped the numbers and the
  // no-auto-install promise the notification carries. A payload missing a
  // version reads as the versionless sentence, never a broken one.
  if (type === "update_available" && payload?.latest && payload?.installed) {
    return `A newer RouterOS is available for your router: ${payload.latest} (you have ${payload.installed}).`;
  }
  // M5c (spec §3.3): the identity alarm reads as its cause's sentence, the
  // push's body. A cause this build does not know falls through to the title.
  if (type === "router_identity_unconfirmed") {
    const sentence = trustCauseSentence(payload?.cause);
    if (sentence) return sentence;
  }
  if (type === "radio_failed" && payload?.band) return radioFailedLine(payload.band, payload.reason);
  const known = ALARM_TITLES[type];
  if (known) return known;
  const spaced = type.replaceAll("_", " ");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

// alarmSubject is the bold half of an alert row — who the alarm is about — and
// the ONE fallback chain both screens use (D8, finding 20). It lives here
// because a chain that lives twice drifts: Home's copy stopped at `mac` and
// fell through to alarmTitle, so a login burst — from/via/count, no name —
// read its sentence twice and named no address, while Alerts' copy had the
// address all along. Order: the household's own name for a device, then the
// hostname, then the MAC, then an alarm's own source address (the login
// burst's `from`), and only then "Router" — a WAN alarm's payload carries an
// interface name, which is RouterOS jargon rather than a subject (M2b gap).
export function alarmSubject(payload?: Record<string, string>): string {
  return payload?.name || payload?.hostname || payload?.mac || payload?.from || "Router";
}

// STEP_LABELS mirrors internal/takeover's Step.Label(): the server and the
// screen must not describe the same step with different words, and a step this
// build predates is humanized rather than shown raw.
const STEP_LABELS: Record<string, string> = {
  preflight: "Looking at your router",
  snapshot: "Keeping a copy of what you have now",
  render: "Preparing the new configuration",
  reset: "Clearing the router",
  wait: "Waiting for the router to come back",
  verify: "Checking everything works",
  cleanup: "Tidying up",
  record: "Saving this as change 1",
  audit: "Checking the router is secure",
};

export function stepLabel(step: string): string {
  const known = STEP_LABELS[step];
  if (known) return known;
  const spaced = step.replaceAll("_", " ").replaceAll("-", " ");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

// CLASSIFICATION_TITLES and _DETAILS are spec §4's failure table in plain
// words. The server sends the enum; nothing but this file turns it into text,
// so the wizard can never show "factory-defaults" to a household member.
const CLASSIFICATION_TITLES: Record<string, string> = {
  "nothing-changed": "Nothing on your router has changed",
  partial: "The set-up did not finish",
  unchecked: "Your router is set up, but Amberwall has not checked it yet",
  "factory-defaults": "The router was cleared but not set up",
  unreachable: "The router has not come back",
  restored: "Your router is back the way it was",
  // Ruling PW-50. It has no detail: the server's sentence is the whole
  // message, and the failed panel shows it as it is.
  "not-vouched": "Amberwall stopped the set-up",
};

const CLASSIFICATION_DETAILS: Record<string, string> = {
  "nothing-changed":
    "Amberwall stopped before it changed anything. Your router is exactly as it was, and you can try again.",
  partial:
    "Your router was cleared and only part of the new configuration took. It is on the network, but Amberwall cannot manage it yet. You can put back what you had and start again with different settings, or try again with the same ones.",
  unchecked:
    "The router finished its new settings, but Amberwall couldn't finish checking them. Finish setting up runs the checks again and saves the settings. Nothing is reset.",
  "factory-defaults":
    "Your router was cleared but the new configuration never ran, so it is back to its factory settings. Sign in with its admin password and try again — the copy of your old settings is still on the router.",
  unreachable:
    "Amberwall has not heard from your router since it restarted. Give it another minute and check again. If it stays silent, hold the reset button while powering it on until the user light blinks, then try again; if that does not work, Netinstall is the last resort.",
  restored:
    "Amberwall loaded the copy it kept before it started. Your router has the settings it had before.",
};

export function classificationTitle(c: string): string {
  const known = CLASSIFICATION_TITLES[c];
  if (known) return known;
  const spaced = c.replaceAll("-", " ").replaceAll("_", " ");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

export function classificationDetail(c: string): string {
  return CLASSIFICATION_DETAILS[c] ?? "";
}

// AUDIT_LEVELS is spec §6's three levels in plain words. "fail" is the enum;
// "Needs fixing" is what a household member reads, and the dot beside it is
// never the only signal.
const AUDIT_LEVELS: Record<string, { label: string; tone: "ok" | "warn" | "bad" }> = {
  pass: { label: "Fine", tone: "ok" },
  warn: { label: "Worth fixing", tone: "warn" },
  fail: { label: "Needs fixing", tone: "bad" },
};

export function auditLevelLabel(level: string): string {
  return AUDIT_LEVELS[level]?.label ?? level;
}

export function auditLevelTone(level: string): "ok" | "warn" | "bad" {
  return AUDIT_LEVELS[level]?.tone ?? "warn";
}

// auditSummary reads as a sentence rather than three numbers, and says
// "Nothing" rather than "0" for the count that matters most. The rows the
// audit could not check get their own count, and only when there are some.
export function auditSummary(r: { pass: number; warn: number; fail: number; notChecked?: number }): string {
  const fail = r.fail === 0 ? "Nothing needs fixing" : `${r.fail} need${r.fail === 1 ? "s" : ""} fixing`;
  const n = r.notChecked ?? 0;
  const notChecked = n > 0 ? `, ${n} not checked` : "";
  return `${fail}, ${r.warn} worth fixing${notChecked}, ${r.pass} fine`;
}

// isTerminalApplyPhase is the one place "this apply is over" is decided. It
// lives here rather than on Maintain because both screens embed AuditCard,
// and a maintenance-kind fix's outcome can only ever be cleared by a terminal
// apply phase: a guarded apply that aborts runs no fresh audit at all, so a
// screen that does not watch for one leaves "Amberwall is fixing this now."
// on the card for ever.
export function isTerminalApplyPhase(phase: string): boolean {
  return phase === "done" || phase === "aborted" || phase === "failed";
}

// fmtCount is every count a household reads, in one place: "79,491 names",
// "12,483 lookups blocked in the last day". Three screens print these and a
// busy day is five figures, so the separator is not optional and must not be
// one screen's habit.
export const fmtCount = (n: number) => n.toLocaleString("en-GB");

// verdictWord is spec §11's words, and the only place any of them is
// written: the Protect screen and the device page both read a row's meaning
// from here, so the two can never disagree about what one says. The four
// verdicts, the four synthetic list keys and the "rule:" prefix are
// internal/engine's Verdict(); listName is what internal/api made of the key,
// which is a curated list's own name, a custom list's key, a rule's name, and
// empty for the synthetic ones and for a rule that is gone — so "Blocked by "
// is never left dangling (finding 33).
export function verdictWord(q: { verdict: string; listKey: string; listName: string }): string {
  const rule = q.listKey.startsWith("rule:");
  switch (q.verdict) {
    case "local":
      return "Local";
    case "rewritten":
      return "Safe search";
    case "blocked":
      if (q.listKey === "blocked-domain") return "Blocked by your list";
      if (q.listKey === "private-relay") return "Blocked to keep Private Relay off";
      if (rule) return q.listName ? `Blocked by your rule “${q.listName}”` : "Blocked by one of your rules";
      return `Blocked by ${q.listName}`;
    default:
      if (q.listKey === "allowed-domain") return "Allowed by your list";
      if (rule) return q.listName ? `Allowed by your rule “${q.listName}”` : "Allowed by one of your rules";
      return "Allowed";
  }
}

// verdictTone pairs that word with a colour that is never the only signal.
export function verdictTone(verdict: string): "ok" | "bad" | "warn" | "muted" {
  if (verdict === "blocked") return "bad";
  if (verdict === "rewritten") return "warn";
  return "ok";
}

// fmtUnit reads a value already divided into its unit the household's way
// (M3c spec §13): one decimal below ten of the unit, none from ten up.
// fmtBytes uses it for GB and TB (smaller byte counts read whole), and
// fmtLinkRate from kb/s up (a slower rate reads whole).
function fmtUnit(v: number, suffix: string): string {
  return (v >= 10 ? v.toFixed(0) : v.toFixed(1)) + suffix;
}

// fmtBytes is every byte count a household reads (M3c spec §13), in decimal
// units: one decimal below ten of a GB or a TB, none from ten up, and a
// smaller count whole. The numbers are wire bytes as the router counted them
// (D3); the copy beside them says so once per card.
export function fmtBytes(n: number): string {
  if (n >= 1e12) return fmtUnit(n / 1e12, " TB");
  if (n >= 1e9) return fmtUnit(n / 1e9, " GB");
  if (n >= 1e6) return (n / 1e6).toFixed(0) + " MB";
  if (n >= 1e3) return (n / 1e3).toFixed(0) + " kB";
  return n.toFixed(0) + " B";
}

// fmtLinkRate is a Wi-Fi link rate as a household reads it (finding 43). The
// router's registration table gives bits per second as a plain number
// ("573500000"), shown in decimal units, through fmtUnit from kb/s up: one
// decimal below ten of a unit, none from ten up ("574 Mb/s", "6.5 Mb/s"); a
// rate below 1 kb/s reads whole ("900 b/s"). Anything else, an older
// router's own words or nothing at all, is shown as it is.
export function fmtLinkRate(raw: string): string {
  if (!/^[0-9]+$/.test(raw)) return raw;
  const n = Number(raw);
  if (n >= 1e9) return fmtUnit(n / 1e9, " Gb/s");
  if (n >= 1e6) return fmtUnit(n / 1e6, " Mb/s");
  if (n >= 1e3) return fmtUnit(n / 1e3, " kb/s");
  return `${n} b/s`;
}

// usageTodayLine is the Talking-now card's footer (M3c spec §10, P16): one
// figure when Amberwall's total and the router's agree within ten percent of
// the larger, both when they do not. Both zero is agreement.
export function usageTodayLine(t: { up: number; down: number; routerUp: number; routerDown: number }): string {
  const a = t.up + t.down;
  const r = t.routerUp + t.routerDown;
  const gap = Math.max(a, r) > 0 && Math.abs(a - r) > 0.1 * Math.max(a, r);
  const mine = `↓ ${fmtBytes(t.down)} · ↑ ${fmtBytes(t.up)} today`;
  if (!gap) return mine;
  return `${mine} — the router counted ↓ ${fmtBytes(t.routerDown)} · ↑ ${fmtBytes(t.routerUp)} on the internet link`;
}
