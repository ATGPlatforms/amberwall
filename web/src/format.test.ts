import {
  alarmSubject, alarmTitle, auditLevelLabel, auditLevelTone, auditSummary, checkedLabel, classificationDetail,
  classificationTitle, fmtBytes, fmtDate, fmtLinkRate, isSignInRefusal, offersSetUpAgain, shortFingerprint,
  stepLabel, trustCardTitle, trustCauseSentence, usageTodayLine, verdictTone, verdictWord,
} from "./format";
import { wifiQR } from "./api";

test.each([
  ["new_device", "New device joined"],
  ["device_online", "Device is back online"],
  ["device_offline", "Device went offline"],
  ["wan_down", "Internet connection is down"],
  ["wan_up", "Internet connection restored"],
  ["router_reboot", "Router rebooted"],
  ["telemetry_gap", "Lost contact with the router"],
])("alarmTitle(%s) is plain language", (type, expected) => {
  expect(alarmTitle(type)).toBe(expected);
});

test("alarmTitle never leaks a raw snake_case type for known M1 alarm types", () => {
  const known = [
    "new_device", "device_online", "device_offline",
    "wan_down", "wan_up", "router_reboot", "telemetry_gap",
  ];
  for (const type of known) {
    expect(alarmTitle(type)).not.toBe(type);
    expect(alarmTitle(type)).not.toContain("_");
  }
});

test("alarmTitle humanizes an unknown future alarm type instead of leaking snake_case", () => {
  expect(alarmTitle("future_alarm_type")).toBe("Future alarm type");
});

// Task 20: config_drift is an M2a addition (like apply_failed before it), not
// one of M1's seven — its own case, not folded into the table above.
test("alarmTitle(config_drift) is plain language", () => {
  expect(alarmTitle("config_drift")).toBe("Someone changed your router outside Amberwall");
});

// M5b (spec §6.4): earlier changes that never reached the router. The push
// carries the same title (internal/notify's unfinished_changes case), so a
// phone and a row describe the alarm in the same words.
test("alarmTitle(unfinished_changes) is the spec's title", () => {
  expect(alarmTitle("unfinished_changes")).toBe("Some earlier changes didn't fully reach the router");
});

// M5c (spec §3.3, "Confirmed"): the row reads the whole sentence, as
// internal/notify's Format sends it to a phone. Its bold half is "Router":
// the payload names no device.
test("alarmTitle(router_certificate_changed) is the spec's sentence", () => {
  const payload = { previous: "a".repeat(64), current: "b".repeat(64), certificate: "aw-rest", confirmedBy: "ssh" };
  expect(alarmTitle("router_certificate_changed", payload)).toBe(
    "Your router started using a new web certificate, and confirmed it over its secure connection. Amberwall now trusts the new one.",
  );
  expect(alarmSubject(payload)).toBe("Router");
});

// M5c (spec §3.3): the identity alarm's row reads its cause's sentence, word
// for word, the body internal/notify's Format sends to a phone. A cause this
// build does not know reads as the alarm's title, never as the raw cause.
test.each([
  ["disagrees", "Your router says it is using a different certificate from the one Amberwall was shown. Something on your network may be answering in its place. Amberwall has stopped sending anything to it. Check again once your network is back to normal."],
  ["hostkey_changed", "Your router's identity changed completely, as if it was reset or replaced."],
  ["auth_refused", "The router no longer accepts Amberwall's key."],
  ["password_refused", "The router no longer accepts Amberwall's password, though it still accepts its key. Someone may have changed the password of the amberwall account on the router."],
  ["ssh_unreachable", "Amberwall couldn't reach the router's secure shell to check. If someone switched it off, switch it back on and press Check again."],
  ["answer_unreadable", "The router's answer couldn't be read. Press Check again."],
  ["env_configured", "This router's connection is set in the server's environment, so Amberwall can't check it. Update AW_ROUTER_FINGERPRINT."],
])("alarmTitle(router_identity_unconfirmed) reads cause %s as its sentence", (cause, sentence) => {
  const payload = { cause, presented: "b".repeat(64), pinned: "a".repeat(64), host: "192.0.2.1" };
  expect(alarmTitle("router_identity_unconfirmed", payload)).toBe(sentence);
  expect(trustCauseSentence(cause)).toBe(sentence);
  expect(alarmSubject(payload)).toBe("Router");
});

test("alarmTitle(router_identity_unconfirmed) reads an unknown or missing cause as the title", () => {
  expect(alarmTitle("router_identity_unconfirmed", { cause: "some_future_cause" })).toBe(
    "Amberwall couldn't confirm your router's identity",
  );
  expect(alarmTitle("router_identity_unconfirmed")).toBe("Amberwall couldn't confirm your router's identity");
  expect(trustCauseSentence("some_future_cause")).toBeUndefined();
  expect(trustCauseSentence(undefined)).toBeUndefined();
});

// Decision 5 (2026-09-17), fix round 1: pause_stuck is the only alarm in M4a
// raised for a state a household can be cut off by with no control that fixes
// it, so its words have to carry both the thing to do AND which kind of thing
// to do it to. The subject itself is the row's bold half — Alerts.tsx renders
// payload.name before these words — and these words finish its sentence.
test("alarmTitle(pause_stuck) names what is stuck and what to do about it", () => {
  expect(alarmTitle("pause_stuck", { kind: "device", name: "Kids iPad" })).toBe(
    "has a stuck pause — open this device and press Resume",
  );
  expect(alarmTitle("pause_stuck", { kind: "rule", name: "No TikTok for kids" })).toBe(
    "has a stuck pause — open this rule and press Resume",
  );
  // A payload that lost its kind reads as the commoner case rather than
  // leaking the raw type — the same defaulting telemetry_gap does for a
  // missing source.
  expect(alarmTitle("pause_stuck")).toBe("has a stuck pause — open this device and press Resume");
  expect(alarmTitle("pause_stuck")).not.toContain("_");
});

// D8 (finding 20): the bold half of an alert row, defined once because both
// screens render it and a fallback that lives twice drifts — Home's copy
// stopped at `name` and fell through to alarmTitle, which printed the whole
// sentence a second time, and only Alerts' copy knew about `from`, the login
// burst's source address. The last two cases are the payloads that name no
// device at all: a source address is still a subject, where payload.interface
// (a WAN alarm's) deliberately is not.
test.each([
  [{ name: "Kids iPad", hostname: "ipad.local", mac: "AA:BB:CC:DD:EE:01", from: "192.168.88.20" }, "Kids iPad"],
  [{ name: "", hostname: "ipad.local", mac: "AA:BB:CC:DD:EE:01", from: "192.168.88.20" }, "ipad.local"],
  [{ name: "", hostname: "", mac: "AA:BB:CC:DD:EE:01", from: "192.168.88.20" }, "AA:BB:CC:DD:EE:01"],
  [{ name: "", hostname: "", mac: "", from: "192.168.88.20" }, "192.168.88.20"],
  [{ interface: "ether1" }, "Router"],
] as [Record<string, string>, string][])("alarmSubject(%o) is %s", (payload, want) => {
  expect(alarmSubject(payload)).toBe(want);
});

test("alarmSubject reads an empty or missing payload as Router", () => {
  expect(alarmSubject({})).toBe("Router");
  expect(alarmSubject()).toBe("Router");
});

// Task 11 (M2b): stepLabel mirrors internal/takeover's Step.Label() so the
// wizard and the server never describe the same step with different words.
test("stepLabel(wait) is plain language", () => {
  expect(stepLabel("wait")).toBe("Waiting for the router to come back");
});

test("stepLabel humanizes a step this build predates instead of leaking raw text", () => {
  expect(stepLabel("future_step")).toBe("Future step");
});

// Task 15: classificationTitle mirrors spec §4's failure table in plain
// words — the raw enum must never reach the screen.
test("classificationTitle covers every classification and humanizes the rest", () => {
  expect(classificationTitle("partial")).toBe("The set-up did not finish");
  expect(classificationTitle("unchecked")).toBe("Your router is set up, but Amberwall has not checked it yet");
  expect(classificationTitle("factory-defaults")).toBe("The router was cleared but not set up");
  expect(classificationTitle("unreachable")).toBe("The router has not come back");
  expect(classificationTitle("nothing-changed")).toBe("Nothing on your router has changed");
  expect(classificationTitle("restored")).toBe("Your router is back the way it was");
  expect(classificationTitle("not-vouched")).toBe("Amberwall stopped the set-up");
  expect(classificationTitle("some_future_case")).toBe("Some future case");
});

// The partial failure's detail offers what its step offers, in the words of
// the guide's "If the wizard stops": put back what you had and start again
// with different settings, or try again with the same ones. Nothing below the
// sentence is a setting to fix.
test("classificationDetail's partial sentence offers what the failure step offers", () => {
  expect(classificationDetail("partial")).toBe(
    "Your router was cleared and only part of the new configuration took. It is on the network, but Amberwall cannot manage it yet. You can put back what you had and start again with different settings, or try again with the same ones.");
});

// Task 17: wifiQR is the take-over wizard's done step drawing a QR code
// straight from the wizard's own in-memory copy of a generated Wi-Fi
// password — the WIFI: provisioning string format is a spec, not a UI
// detail, so it gets its own table here rather than only being exercised
// indirectly through Takeover.test.tsx.
test("wifiQR builds a WPA network's provisioning string", () => {
  expect(wifiQR("Amberwall", "amber-cedar-harbour-maple-42", "wpa2-wpa3", false))
    .toBe("WIFI:T:WPA;S:Amberwall;P:amber-cedar-harbour-maple-42;;");
});

test("wifiQR marks a hidden network", () => {
  expect(wifiQR("Basement", "s3cr3t-passw0rd", "wpa2", true))
    .toBe("WIFI:T:WPA;S:Basement;P:s3cr3t-passw0rd;H:true;;");
});

test("wifiQR uses nopass for an open network", () => {
  expect(wifiQR("Guest Open", "", "none", false)).toBe("WIFI:T:nopass;S:Guest Open;P:;;");
});

// A semicolon in the SSID name would otherwise end the field early and
// silently truncate everything after it — this is the one behaviour worth a
// dedicated test rather than trusting the escape by inspection.
test("wifiQR escapes a semicolon in the network name so the payload does not truncate", () => {
  expect(wifiQR("Kitchen;Wifi", "some-password", "wpa2", false))
    .toBe("WIFI:T:WPA;S:Kitchen\\;Wifi;P:some-password;;");
});

// Fix round 1, Important 2: the escape character itself must be escaped too,
// or a name/password containing a literal backslash changes whether the
// character after it reads as an escape.
test("wifiQR escapes a backslash in the network name", () => {
  expect(wifiQR("Back\\slash", "some-password", "wpa2", false))
    .toBe("WIFI:T:WPA;S:Back\\\\slash;P:some-password;;");
});

// Task 22: auditLevelLabel/auditLevelTone are spec §6's three hardening-audit
// levels in plain words — the raw pass/warn/fail enum must never reach the
// screen, and the dot beside the word is never the only signal.
test("auditLevelLabel and auditLevelTone cover the three audit levels", () => {
  expect(auditLevelLabel("pass")).toBe("Fine");
  expect(auditLevelTone("pass")).toBe("ok");
  expect(auditLevelLabel("warn")).toBe("Worth fixing");
  expect(auditLevelTone("warn")).toBe("warn");
  expect(auditLevelLabel("fail")).toBe("Needs fixing");
  expect(auditLevelTone("fail")).toBe("bad");
});

test("auditLevelLabel and auditLevelTone humanize a level this build predates", () => {
  expect(auditLevelLabel("future_level")).toBe("future_level");
  expect(auditLevelTone("future_level")).toBe("warn");
});

// auditSummary reads as a sentence, never as three bare numbers, and says
// "Nothing" rather than "0" for the count that matters most.
test("auditSummary reads as a sentence with problems that need fixing first", () => {
  expect(auditSummary({ pass: 14, warn: 2, fail: 1 })).toBe("1 needs fixing, 2 worth fixing, 14 fine");
  expect(auditSummary({ pass: 10, warn: 3, fail: 2 })).toBe("2 need fixing, 3 worth fixing, 10 fine");
});

test("auditSummary says Nothing needs fixing rather than 0 needs fixing", () => {
  expect(auditSummary({ pass: 17, warn: 0, fail: 0 })).toBe("Nothing needs fixing, 0 worth fixing, 17 fine");
});

// Rows the audit could not check have their own count, between "worth
// fixing" and "fine", so the summary's numbers match the words beside the
// rows. With none, the sentence reads as it always has.
test("auditSummary counts Not checked rows apart, and leaves them out when there are none", () => {
  expect(auditSummary({ pass: 14, warn: 2, fail: 0, notChecked: 2 }))
    .toBe("Nothing needs fixing, 2 worth fixing, 2 not checked, 14 fine");
  expect(auditSummary({ pass: 14, warn: 2, fail: 1, notChecked: 1 }))
    .toBe("1 needs fixing, 2 worth fixing, 1 not checked, 14 fine");
  expect(auditSummary({ pass: 17, warn: 0, fail: 0, notChecked: 0 }))
    .toBe("Nothing needs fixing, 0 worth fixing, 17 fine");
});

// Fix round 1, minor 4: checkedLabel used to be duplicated in Maintain.tsx
// and AuditCard.tsx — now one definition, shared, tested once here.
test("checkedLabel reads a real timestamp as elapsed time, and Go's zero time or nothing as never", () => {
  expect(checkedLabel("2026-09-04T10:00:00Z")).not.toBe("never");
  expect(checkedLabel("0001-01-01T00:00:00Z")).toBe("never");
  expect(checkedLabel(undefined)).toBe("never");
});

// Every pair internal/engine's Verdict() can produce, and the words each
// means. The verdicts are its four (`local`, `allowed`, `blocked`,
// `rewritten`), the keys its four synthetic ones, a rule's `rule:<key>` and a
// real list's own, and listName is what internal/api made of that key: a
// curated list's display name, a custom list's key (P24), a rule's own name
// (empty when the rule has gone), and empty for the rest.
test.each([
  ["blocked", "hagezi-light", "HaGeZi Light", "Blocked by HaGeZi Light", "bad"],
  ["blocked", "my-own-list", "my-own-list", "Blocked by my-own-list", "bad"],
  ["blocked", "blocked-domain", "", "Blocked by your list", "bad"],
  ["blocked", "private-relay", "", "Blocked to keep Private Relay off", "bad"],
  ["blocked", "rule:no-tiktok", "No TikTok", "Blocked by your rule “No TikTok”", "bad"],
  ["blocked", "rule:gone", "", "Blocked by one of your rules", "bad"],
  ["allowed", "allowed-domain", "", "Allowed by your list", "ok"],
  ["allowed", "rule:let-lab", "Let Tim reach the lab", "Allowed by your rule “Let Tim reach the lab”", "ok"],
  ["allowed", "rule:gone", "", "Allowed by one of your rules", "ok"],
  ["allowed", "", "", "Allowed", "ok"],
  ["rewritten", "safe-search", "", "Safe search", "warn"],
  ["local", "", "", "Local", "ok"],
])("verdictWord(%s, %s) is one of spec §11's words", (verdict, listKey, listName, word, tone) => {
  expect(verdictWord({ verdict, listKey, listName })).toBe(word);
  expect(verdictTone(verdict)).toBe(tone);
});

// Task 17 (M3b): the three alarm types M3b adds, alongside config_drift
// above.
test("the three M3b alarm types read as the sentence the row completes", () => {
  // The Alerts row is <strong>subject</strong> <muted>words</muted>, so these
  // words finish a sentence the subject starts. They mirror
  // internal/notify.Format, which sends the whole sentence to a phone.
  expect(alarmTitle("threat_hit")).toBe("tried to reach a known malicious address");
  expect(alarmTitle("port_scan")).toBe("is scanning other devices' ports");
  expect(alarmTitle("login_failure_burst")).toBe("made five failed sign-ins to the router in ten minutes");
  // An alarm type this build predates is still humanised, never shown raw.
  expect(alarmTitle("some_future_alarm")).toBe("Some future alarm");
});

// D8 (finding 20): every threat-hit row read the same words — "Kids iPad tried
// to reach a known malicious address" — however many different addresses were
// tried, while the address and the list sat unused in the payload. The push
// notification already names both (internal/notify.Format); these are the same
// words, so a phone and a row cannot describe one hit differently. A payload
// with no address keeps the table's words exactly as before, and an address
// with no list name still carries the part that tells two rows apart.
test("alarmTitle(threat_hit) names the address and the list when the payload has them", () => {
  expect(alarmTitle("threat_hit", { dst: "203.0.113.9", feedName: "Feodo Tracker" }))
    .toBe("tried to reach a known malicious address (203.0.113.9, on the Feodo Tracker list)");
  expect(alarmTitle("threat_hit", { dst: "203.0.113.9" }))
    .toBe("tried to reach a known malicious address (203.0.113.9)");
  expect(alarmTitle("threat_hit", { feedName: "Feodo Tracker" }))
    .toBe("tried to reach a known malicious address");
  expect(alarmTitle("threat_hit")).toBe("tried to reach a known malicious address");
});

// M4b (spec §9): update_available had no entry, so the row fell through to
// the humanize branch and read "Router — Update available", dropping the two
// versions and the "Amberwall does not install updates" promise the push
// notification carries. The row names both versions in internal/notify's own
// sentence (notify.go's update_available case), so a phone and a row cannot
// describe one alarm differently; a payload that lost a version reads as the
// versionless sentence rather than a broken one.
test("alarmTitle(update_available) names both versions in notify.go's phrasing", () => {
  expect(alarmTitle("update_available", { installed: "7.15.3", latest: "7.16.2", channel: "stable" })).toBe(
    "A newer RouterOS is available for your router: 7.16.2 (you have 7.15.3).",
  );
  expect(alarmTitle("update_available", { installed: "7.15.3" })).toBe(
    "A newer RouterOS is available for your router",
  );
  expect(alarmTitle("update_available")).toBe("A newer RouterOS is available for your router");
});

// M3c (P15): one alarm type, two sources. The payload decides the words;
// without a source it is the REST half it always was.
test("alarmTitle(telemetry_gap) reads the syslog half from the payload", () => {
  expect(alarmTitle("telemetry_gap", { source: "syslog", lastLineAt: "2026-09-10T10:00:00Z" })).toBe("The router has stopped sending its log");
  expect(alarmTitle("telemetry_gap", { lastPollAt: "2026-09-10T10:00:00Z" })).toBe("Lost contact with the router");
  expect(alarmTitle("telemetry_gap")).toBe("Lost contact with the router");
});

// A radio that has stopped working: the row says what the push says, title
// and body, with the band as a household reads it and the router's reason
// when it gave one. A payload with no band reads as the bandless title. The
// payload names no device, so the row's subject is the router.
test("alarmTitle(radio_failed) names the band and the router's reason", () => {
  expect(alarmTitle("radio_failed", { radio: "wifi1", band: "5g", reason: "no available channels" })).toBe(
    "The 5 GHz radio has stopped working. Your Wi-Fi is off the air on 5 GHz. The router says: no available channels.",
  );
  expect(alarmTitle("radio_failed", { radio: "wifi2", band: "2g", reason: "" })).toBe(
    "The 2.4 GHz radio has stopped working. Your Wi-Fi is off the air on 2.4 GHz.",
  );
  expect(alarmTitle("radio_failed")).toBe("A Wi-Fi radio has stopped working");
  expect(alarmSubject({ radio: "wifi1", band: "5g", reason: "no available channels" })).toBe("Router");
});
// M3c (spec §13): every byte count a household reads, in decimal units, with
// one decimal below ten of a GB or a TB, none from ten up, and a smaller
// count whole.
test.each([
  [0, "0 B"],
  [900, "900 B"],
  [1_200, "1 kB"],
  [640_000_000, "640 MB"],
  [3_100_000_000, "3.1 GB"],
  [4_100_000_000, "4.1 GB"],
  [15_000_000_000, "15 GB"],
  [22_000_000_000, "22 GB"],
  [88_000_000_000, "88 GB"],
  [1_500_000_000_000, "1.5 TB"],
])("fmtBytes(%i) is %s", (n, want) => {
  expect(fmtBytes(n)).toBe(want);
});

// Finding 43: a Wi-Fi link rate as the router's registration table gives it,
// bits per second as a plain number, in decimal units: one decimal below ten
// of a unit, none from ten up, with a row at each unit's threshold and at ten
// of a unit. Anything else, an older router's own words or nothing at all, is
// shown as it is, a word that ends in digits included.
test.each([
  ["1200000000", "1.2 Gb/s"],
  ["1000000000", "1.0 Gb/s"],
  ["573500000", "574 Mb/s"],
  ["344100000", "344 Mb/s"],
  ["10000000", "10 Mb/s"],
  ["6500000", "6.5 Mb/s"],
  ["1000000", "1.0 Mb/s"],
  ["54000", "54 kb/s"],
  ["6500", "6.5 kb/s"],
  ["1000", "1.0 kb/s"],
  ["900", "900 b/s"],
  ["", ""],
  ["780.0Mbps", "780.0Mbps"],
  ["abc12", "abc12"],
])("fmtLinkRate(%j) is %j", (raw, want) => {
  expect(fmtLinkRate(raw)).toBe(want);
});

// P16: one figure when Amberwall and the router agree within ten percent,
// both when they do not, and neither zero case is a gap.
test("usageTodayLine says both figures only when they disagree by more than ten percent", () => {
  expect(usageTodayLine({ up: 640_000_000, down: 3_100_000_000, routerUp: 700_000_000, routerDown: 3_600_000_000 }))
    .toBe("↓ 3.1 GB · ↑ 640 MB today — the router counted ↓ 3.6 GB · ↑ 700 MB on the internet link");
  expect(usageTodayLine({ up: 640_000_000, down: 3_100_000_000, routerUp: 660_000_000, routerDown: 3_300_000_000 }))
    .toBe("↓ 3.1 GB · ↑ 640 MB today");
  expect(usageTodayLine({ up: 0, down: 0, routerUp: 0, routerDown: 0 })).toBe("↓ 0 B · ↑ 0 B today");
  expect(usageTodayLine({ up: 0, down: 0, routerUp: 0, routerDown: 5_000_000 }))
    .toBe("↓ 0 B · ↑ 0 B today — the router counted ↓ 5 MB · ↑ 0 B on the internet link");
});

// M5c (spec §3.6): the Router screen's "Previously <short fingerprint>" is the
// first twelve characters and an ellipsis, as the daemon's logs print a
// fingerprint (fingerprintPrefix); one no longer than that is shown whole.
test.each([
  ["9c3e5a1b7d2046f18e0b4c7a29d35f60b1e84c2d7a9f3e05c6b8d1a4f2e7c903", "9c3e5a1b7d20…"],
  ["9c3e5a1b7d204", "9c3e5a1b7d20…"],
  ["9c3e5a1b7d20", "9c3e5a1b7d20"],
  ["", ""],
])("shortFingerprint(%j) is %j", (fp, want) => {
  expect(shortFingerprint(fp)).toBe(want);
});

// M5c (spec §3.6): "changed <date>" is a day in the household's own locale,
// with the month in words and the year, and no time of day.
test("fmtDate is the day in the household's own locale", () => {
  const iso = "2026-09-26T10:30:00Z";
  expect(fmtDate(iso)).toBe(new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" }));
  expect(fmtDate(iso)).toContain("2026");
  expect(fmtDate(iso)).not.toContain("10:30");
});

// M5c (spec §3.3, "The way out"): reset and restore is offered for the four
// causes from "Host key changed" to "Answer unreadable", one row each. It is
// never offered for interception, nor for a router whose connection is set in
// the server's environment, nor for a cause this build does not know. Nor
// for a refused password: the key still works, so a reset is never the way
// out.
test.each([
  ["hostkey_changed", true],
  ["auth_refused", true],
  ["ssh_unreachable", true],
  ["answer_unreadable", true],
  ["disagrees", false],
  ["env_configured", false],
  ["password_refused", false],
  ["a_future_cause", false],
  [undefined, false],
])("offersSetUpAgain(%j) is %j", (cause, want) => {
  expect(offersSetUpAgain(cause)).toBe(want);
});

// The Router screen's unconfirmed card and the push share a title, but a
// refused password has its own: the router is there, and only Amberwall's
// sign-in fails.
test.each([
  ["password_refused", "Amberwall can't sign in to your router"],
  ["auth_refused", "Amberwall couldn't confirm your router's identity"],
  ["hostkey_changed", "Amberwall couldn't confirm your router's identity"],
  ["disagrees", "Amberwall couldn't confirm your router's identity"],
  ["env_configured", "Amberwall couldn't confirm your router's identity"],
  ["a_future_cause", "Amberwall couldn't confirm your router's identity"],
  [undefined, "Amberwall couldn't confirm your router's identity"],
])("trustCardTitle(%j) is %j", (cause, want) => {
  expect(trustCardTitle(cause)).toBe(want);
});

// A refused sign-in, the key's or the password's: the card says how to
// connect the router again, and the status dot says why it doesn't answer.
test.each([
  ["auth_refused", true],
  ["password_refused", true],
  ["hostkey_changed", false],
  ["ssh_unreachable", false],
  ["answer_unreadable", false],
  ["disagrees", false],
  ["env_configured", false],
  ["a_future_cause", false],
  [undefined, false],
])("isSignInRefusal(%j) is %j", (cause, want) => {
  expect(isSignInRefusal(cause)).toBe(want);
});
