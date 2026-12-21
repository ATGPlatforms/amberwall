import { readFileSync } from "node:fs";
import { join } from "node:path";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { onTestFinished, vi } from "vitest";
import { MemoryRouter } from "react-router-dom";
import { phaseOf, Takeover } from "./Takeover";
import { PendingCountProvider, PendingReviewButton } from "../components/PendingBanner";
import type { IntentChoices, TakeoverStatus } from "../api";
import { classificationTitle, fmtDate } from "../format";
import { refusal, refuseWrites, unrenderable, CANNOT_RENDER } from "../test/refusal";
import {
  REVIEW_FAILED, ROUTER_FAILED, SIGN_IN_REFUSED, saysNoDetails, saysOnlyInDetails, saysWithDetails,
} from "../test/technicalDetails";
import { findByKey, parseYamlDocument, stringifyYaml, type YMap } from "../yamlLite";

const preflight = {
  board: "hAP ax^3", model: "C53UiG+5HPaxD2HPaxD", version: "7.24.1", channel: "stable",
  deviceMode: "advanced",
  hardware: { board: "hAP ax^3", ports: ["ether1", "ether2", "ether3", "ether4", "ether5"],
    radios: { "2g": { interface: "wifi2", band: "2ghz-ax" }, "5g": { interface: "wifi1", band: "5ghz-ax" } } },
  hostIp: "10.73.31.204", managementFromWan: true,
};
const intentYaml = `schemaVersion: 2
router: {profile: hap-ax3, identity: amberwall-router, timezone: Europe/London}
wifi:
  ssids:
    - {key: home, name: Amberwall, passphrase: amber-cedar-harbour-maple-42, security: wpa2-wpa3, network: main, bands: ["2g","5g"]}
    - {key: guest, name: Amberwall Guest, passphrase: velvet-orchid-pebble-yarrow-17, security: wpa2, network: guest, bands: ["2g","5g"]}
`;

// maskedYaml is intentYaml as every answer after Start's shows it: both
// passwords masked (R11). The mask leaves the YAML's commas intact
// ([^,}, not \S+), so each parses as exactly PASSWORD_MASK: a mask that ate
// the comma would make yamlLite read "•••••••• security: wpa2-wpa3" as one
// value, which the wizard rightly treats as a real (garbage) password.
const maskedYaml = intentYaml.replace(/passphrase: [^,}\n]+/g, "passphrase: ••••••••");

// doneStatus is the status a finished take-over reports (Task 17), its
// passwords masked as the server masks them (PW-72).
const doneStatus = {
  id: 7, active: true, state: "done", step: "audit", facts: preflight, intent: maskedYaml,
  messages: [{ step: "audit", status: "ok", message: "14 checks passed, 2 worth fixing, 1 need fixing" }],
  needsPassword: false,
};

class FakeEventSource {
  // Every stream this file has opened, in order. show() hands each test the
  // one its own render opened — a static "most recent" pointer let an
  // ordering surprise emit into a stale stream and SILENTLY DROP the event,
  // which surfaced as "the screen is stuck on the initial step" and pointed
  // nowhere near the cause (defects-branch carry #1; the same failure class
  // that cost this project two milestones). A render that opened no stream
  // yields undefined, so the same surprise now fails loudly at the emit.
  static all: FakeEventSource[] = [];
  handlers: Record<string, (ev: MessageEvent) => void> = {};
  constructor() { FakeEventSource.all.push(this); }
  addEventListener(name: string, fn: (ev: MessageEvent) => void) { this.handlers[name] = fn; }
  close() {}
  emit(name: string, data: unknown) { this.handlers[name]?.(new MessageEvent(name, { data: JSON.stringify(data) })); }
}

// CHOICES is GET /intent/choices cut short (M5c spec §2.8, PW-51): the lists
// the network step's time zone and country selects offer, and the channels
// and widths of the radio cards under More settings. The real ones hold 484
// time zones, 196 countries, 13 and 25 channels, and 2 and 3 widths.
const CHOICES: IntentChoices = {
  timeZones: ["Asia/Kolkata", "Europe/London", "UTC"],
  countries: ["India", "United Kingdom", "United States"],
  channels: { "2g": [2412, 2437, 2462], "5g": [5180, 5200, 5745] },
  widths: { "2g": ["20mhz", "20/40mhz"], "5g": ["20mhz", "20/40mhz", "20/40/80mhz"] },
  extraChannels: {},
  channelWidths: {},
};

// mockTakeover grows an onGet hook (Task 17) so a test can answer a second
// GET route — the share reveal, the audit — beside /takeover. It answers the
// selects' lists with CHOICES unless onGet answers them.
function mockTakeover(status: unknown, opts: {
  onPost?: (url: string, body: string) => unknown;
  onGet?: (url: string) => unknown;
} = {}) {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method && init.method !== "GET") {
      const answer = opts.onPost?.(u, String(init.body ?? ""));
      if (answer instanceof Response) return answer;
      return new Response(JSON.stringify(answer ?? {}), { status: 200 });
    }
    const answered = opts.onGet?.(u);
    if (answered !== undefined) return new Response(JSON.stringify(answered), { status: 200 });
    if (u.endsWith("/intent/choices")) return new Response(JSON.stringify(CHOICES), { status: 200 });
    if (u.includes("/takeover")) return new Response(JSON.stringify(status), { status: 200 });
    return new Response(JSON.stringify({}), { status: 404 });
  }));
}

// fetchCalls is every URL the stubbed fetch has been asked for, so a test can
// assert that declining a confirmation sent nothing.
function fetchCalls(): string[] {
  return (globalThis.fetch as unknown as { mock: { calls: [RequestInfo | URL][] } }).mock.calls
    .map((c) => String(c[0]));
}

// fetchMethods is every (method, url) pair the stubbed fetch has been asked
// for. fetchCalls above drops the method, and "Stop this set-up" is the one
// control whose whole meaning is the DELETE it sends.
function fetchMethods(): string[] {
  return (globalThis.fetch as unknown as { mock: { calls: [RequestInfo | URL, RequestInit?][] } }).mock.calls
    .map((c) => (c[1]?.method ?? "GET") + " " + String(c[0]));
}

// show renders the wizard and hands back the SSE stream THAT render opened,
// beside the usual render result. Every emit in this file goes through the
// test's own stream handle — never a shared "most recent" pointer.
function show() {
  const opened = FakeEventSource.all.length;
  const view = render(<MemoryRouter><Takeover /></MemoryRouter>);
  return { ...view, stream: FakeEventSource.all[opened] as FakeEventSource };
}

test("with no set-up in progress it asks for the router's address and admin password", async () => {
  mockTakeover({ active: false, state: "", step: "", messages: [], needsPassword: false });
  show();
  expect(await screen.findByRole("heading", { name: "Set up a router from scratch" })).toBeInTheDocument();
  expect(screen.getByLabelText("Router address")).toBeInTheDocument();
  expect(screen.getByLabelText("Router admin password")).toBeInTheDocument();
  // The plain-words trust explanation (master §12) is on the first screen, not
  // buried behind a link.
  expect(screen.getByText(/Amberwall will sign in to your router/)).toBeInTheDocument();
});

// The router address starts at 192.168.88.1, where a MikroTik router on its
// factory settings answers, as the field's value: a placeholder only looked
// like one, and Look at my router sent an empty address for it. What the
// field holds is what is sent, so an address typed over it goes instead, and
// a cleared field shows no address it would not send.
test.each([
  { name: "left as it starts", typed: "", sent: "192.168.88.1" },
  { name: "typed over", typed: "192.168.20.1", sent: "192.168.20.1" },
])("Look at my router sends the router address the field holds: $name", async ({ typed, sent }) => {
  const bodies: string[] = [];
  mockTakeover({ active: false, state: "", step: "", messages: [], needsPassword: false }, {
    onPost: (u, body) => {
      if (u.endsWith("/takeover")) bodies.push(body);
      return { active: true, state: "preflight", step: "preflight", facts: preflight, intent: intentYaml,
        messages: [{ step: "preflight", status: "ok" }], needsPassword: false };
    },
  });
  show();
  const field = await screen.findByLabelText("Router address");
  expect(field).toHaveValue("192.168.88.1");
  if (typed) {
    await userEvent.clear(field);
    expect(field).not.toHaveAttribute("placeholder");
    await userEvent.type(field, typed);
  }
  await userEvent.type(screen.getByLabelText("Router admin password"), "label-password");
  await userEvent.click(screen.getByRole("button", { name: "Look at my router" }));
  expect(await screen.findByRole("heading", { name: "What we found" })).toBeInTheDocument();
  expect(bodies.map((b) => JSON.parse(b))).toEqual([{ host: sent, user: "admin", password: "label-password" }]);
});

test("what we found lists the router in plain words", async () => {
  mockTakeover({ active: true, state: "preflight", step: "preflight", facts: preflight,
    intent: intentYaml, messages: [{ step: "preflight", status: "ok" }], needsPassword: false });
  show();
  const card = (await screen.findByRole("heading", { name: "What we found" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByText(/hAP ax\^3/)).toBeInTheDocument();
  expect(within(card).getByText(/RouterOS 7.24.1/)).toBeInTheDocument();
  expect(within(card).getByText(/Wi-Fi on 2.4 GHz and 5 GHz/)).toBeInTheDocument();
});

// The found card's lines (launch-safety spec T1). The server writes each one
// into the facts: a note for where Amberwall's computer is, a note for each
// network the settings moved out of the way of one in use, and warnings
// (T7's Wi-Fi warning is one). The card says them as they come, the notes
// muted and the warnings in the warning style, and nothing of its own: the
// sentence it said for itself whenever managementFromWan was set is now the
// server's note for a computer whose side the router's answers didn't show.
// Each row's managementFromWan is what preflight sets for that side.
const wanSideNote =
  "Amberwall is not on this router's own network, so the router will let in only the address of the computer " +
  "running Amberwall, 203.0.113.7. Give that computer a fixed address on your other router: if its address " +
  "changes, Amberwall can no longer reach this router.";
const unknownSideNote =
  "Amberwall is not on this router's own network, so it will keep its own way in. Nothing else is opened.";
const guestMovedNote =
  "Amberwall chose 10.20.0.0/24 for the guest network, because 192.168.20.0/24 is already in use.";
const wifiWarning =
  'The computer running Amberwall is connected to this router over Wi-Fi ("Home"). The set-up restarts the ' +
  "router and replaces its Wi-Fi, so that computer will lose its connection part-way through. Plug it into one " +
  "of the router's network ports with a cable before you start.";

test.each([
  { side: "wan", hostIp: "203.0.113.7", host: { side: "wan", upstreamSubnet: "203.0.113.0/24" },
    managementFromWan: true, notes: [wanSideNote], warnings: [] },
  { side: "routed", hostIp: "203.0.113.7", host: { side: "routed" },
    managementFromWan: true, notes: [wanSideNote], warnings: [] },
  { side: "lan", hostIp: "10.10.0.50", host: { side: "lan", subnet: "10.10.0.0/24", routerAddress: "10.10.0.1" },
    managementFromWan: false, notes: [], warnings: [] },
  { side: "unknown", hostIp: "10.73.31.204", host: { side: "" },
    managementFromWan: true, notes: [unknownSideNote], warnings: [] },
  { side: "lan, on the router's Wi-Fi", hostIp: "192.168.20.50",
    host: { side: "lan", subnet: "192.168.20.0/24", routerAddress: "192.168.20.1", mac: "3C:22:FB:00:00:01",
      onWifi: true, ssid: "Home" },
    managementFromWan: false, notes: [guestMovedNote], warnings: [wifiWarning] },
])("the found card says the server's own lines, and only those, for a computer on side $side",
  async ({ hostIp, host, managementFromWan, notes, warnings }) => {
    mockTakeover({ active: true, state: "preflight", step: "preflight", intent: intentYaml,
      facts: { ...preflight, hostIp, host, managementFromWan, notes, warnings },
      messages: [{ step: "preflight", status: "ok" }], needsPassword: false });
    show();
    const card = (await screen.findByRole("heading", { name: "What we found" })).closest(".aw-card") as HTMLElement;
    const lines = Array.from(card.querySelectorAll("p")).map((p) => [p.className, p.textContent]);
    expect(lines).toEqual([...notes.map((n) => ["muted", n]), ...warnings.map((w) => ["warn", w])]);
  });

test("a blocker stops the wizard and explains what to do", async () => {
  mockTakeover({ active: true, state: "preflight", step: "preflight", untested: true,
    needsPassword: false, messages: [],
    facts: { ...preflight, blocker: "routeros-too-old",
      blockerHelp: "This router runs RouterOS 7.14.3. Amberwall needs 7.20.1 or newer." } });
  show();
  expect(await screen.findByText(/Amberwall needs 7.20.1 or newer/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Continue" })).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Check again" })).toBeInTheDocument();
  // The raw enum must never reach the screen.
  expect(screen.queryByText("routeros-too-old")).not.toBeInTheDocument();
  // A router that is blocked is not asked for the tick (Any MikroTik spec
  // D3): there is nothing to accept while the blocker stands.
  expect(screen.queryByLabelText("I understand. Set this router up anyway.")).not.toBeInTheDocument();
});

// Check again on a blocked first step (whole-branch review R20). After a
// reload this tab holds no sign-in details, and posting an empty password
// only earns the server's no-admin-password refusal — so Check again shows
// the sign-in form instead, and posts nothing.
test("Check again on a blocked first step after a reload shows the sign-in form, and posts nothing", async () => {
  mockTakeover({ active: true, state: "preflight", step: "preflight", needsPassword: false, messages: [],
    facts: { ...preflight, blocker: "routeros-too-old",
      blockerHelp: "This router runs RouterOS 7.14.3. Amberwall needs 7.20.1 or newer." } });
  show();
  await screen.findByText(/Amberwall needs 7.20.1 or newer/);
  await userEvent.click(screen.getByRole("button", { name: "Check again" }));
  expect(await screen.findByLabelText("Router address")).toBeInTheDocument();
  expect(fetchMethods()).not.toContain("POST /api/v1/takeover");
});

// The other half of R20's condition: with the sign-in details this tab
// still holds — the household signed in moments ago — Check again posts
// them again, as it always has.
test("Check again on a blocked first step with the sign-in details in memory posts them again", async () => {
  const blocked = { active: true, state: "preflight", step: "preflight", needsPassword: false, messages: [],
    facts: { ...preflight, blocker: "routeros-too-old",
      blockerHelp: "This router runs RouterOS 7.14.3. Amberwall needs 7.20.1 or newer." } };
  const noJob = { active: false, state: "", step: "", messages: [], needsPassword: false };
  let started = false;
  mockTakeover(noJob, {
    onGet: (u) => (u.endsWith("/takeover") ? (started ? blocked : noJob) : undefined),
    onPost: (u) => {
      if (u.endsWith("/takeover")) { started = true; return blocked; }
      return {};
    },
  });
  show();
  expect(await screen.findByLabelText("Router address")).toHaveValue("192.168.88.1");
  await userEvent.type(screen.getByLabelText("Router admin password"), "label-password");
  await userEvent.click(screen.getByRole("button", { name: "Look at my router" }));
  await screen.findByText(/Amberwall needs 7.20.1 or newer/);
  await userEvent.click(screen.getByRole("button", { name: "Check again" }));
  await waitFor(() =>
    expect(fetchMethods().filter((m) => m === "POST /api/v1/takeover")).toHaveLength(2));
});

// Any MikroTik spec D3: an untested model warns — the server's own line,
// said from the facts, the card adding nothing of its own — and the first
// screen's tick gates every way on. The tick is kept in the job's facts, so
// a reload shows it ticked, and each button posts the acceptance before it
// goes on: the server refuses Review and Confirm without it
// (ErrUntestedNotAccepted), so anything the buttons enable, the server will
// accept too.
const untestedWarning =
  "Amberwall hasn't been tested on the hEX SQ. If you go on, you set it up at your own risk.";
const untestedFacts = { ...preflight, board: "hEX SQ", warnings: [untestedWarning] };

test("an untested router asks for the tick before it goes on", async () => {
  const posted: string[] = [];
  mockTakeover({ active: true, state: "preflight", step: "preflight", untested: true,
    facts: untestedFacts, intent: intentYaml, messages: [], needsPassword: false },
    { onPost: (u) => { posted.push(u);
        return { active: true, state: "preflight", step: "preflight", untested: true,
          facts: { ...untestedFacts, untestedAccepted: true }, intent: intentYaml,
          messages: [], needsPassword: false }; } });
  show();
  const card = (await screen.findByRole("heading", { name: "What we found" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByText(untestedWarning)).toHaveClass("warn");
  const box = within(card).getByLabelText("I understand. Set this router up anyway.");
  expect(box).not.toBeChecked();
  expect(within(card).getByRole("button", { name: "Continue" })).toHaveAttribute("aria-disabled", "true");
  await userEvent.click(box);
  await userEvent.click(within(card).getByRole("button", { name: "Continue" }));
  expect(await screen.findByRole("heading", { name: "Your network" })).toBeInTheDocument();
  // The acceptance's POST is the only request, so it went before the wizard
  // went on; its answer — the Status with the tick in the facts — is what
  // the screen now holds, so the settings step asks no second time.
  expect(posted).toEqual(["/api/v1/takeover/accept-untested"]);
  expect(screen.queryByLabelText("I understand. Set this router up anyway.")).not.toBeInTheDocument();
});

test("the tick gates the restore buttons, and Restore posts the acceptance first", async () => {
  const posted: string[] = [];
  mockTakeover({ active: true, state: "preflight", step: "preflight", untested: true,
    facts: untestedFacts, restore: { version: 3, savedAt: "2026-09-30T10:00:00Z", left: [] },
    intent: intentYaml, messages: [], needsPassword: false },
    { onPost: (u) => { posted.push(u);
        return u.endsWith("/takeover/accept-untested")
          ? { active: true, state: "preflight", step: "preflight", untested: true,
              facts: { ...untestedFacts, untestedAccepted: true },
              restore: { version: 3, savedAt: "2026-09-30T10:00:00Z", left: [] },
              intent: intentYaml, messages: [], needsPassword: false }
          : { active: true, state: "configured", step: "preflight", untested: true,
              facts: { ...untestedFacts, untestedAccepted: true }, intent: intentYaml,
              messages: [], needsPassword: false }; } });
  show();
  const card = (await screen.findByRole("heading", { name: "What we found" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByRole("button", { name: "Restore your saved settings" })).toHaveAttribute("aria-disabled", "true");
  expect(within(card).getByRole("button", { name: "Start with new settings" })).toHaveAttribute("aria-disabled", "true");
  await userEvent.click(within(card).getByLabelText("I understand. Set this router up anyway."));
  await userEvent.click(within(card).getByRole("button", { name: "Restore your saved settings" }));
  await screen.findByRole("heading", { name: "Your network" });
  // The acceptance's POST went first, the restore's own request second.
  expect(posted).toEqual(["/api/v1/takeover/accept-untested", "/api/v1/takeover/restore-saved"]);
});

test("a reload shows the box ticked", async () => {
  mockTakeover({ active: true, state: "preflight", step: "preflight", untested: true,
    facts: { ...untestedFacts, untestedAccepted: true }, intent: intentYaml,
    messages: [], needsPassword: false });
  show();
  const card = (await screen.findByRole("heading", { name: "What we found" })).closest(".aw-card") as HTMLElement;
  await waitFor(() =>
    expect(within(card).getByLabelText("I understand. Set this router up anyway.")).toBeChecked());
  expect(within(card).getByRole("button", { name: "Continue" })).not.toHaveAttribute("aria-disabled");
});

// The found box's other term pinned (Any MikroTik spec D3): the tick is for
// a model Amberwall has NOT been tested on — the condition's status.untested.
// A tested router (no untested flag, no blocker) asks nothing, and its
// Continue is enabled from the start.
test("a tested router asks for no tick", async () => {
  mockTakeover({ active: true, state: "preflight", step: "preflight", untested: false,
    facts: preflight, intent: intentYaml, messages: [], needsPassword: false });
  show();
  const card = (await screen.findByRole("heading", { name: "What we found" })).closest(".aw-card") as HTMLElement;
  expect(within(card).queryByLabelText("I understand. Set this router up anyway.")).not.toBeInTheDocument();
  expect(within(card).getByRole("button", { name: "Continue" })).not.toHaveAttribute("aria-disabled");
});

// The settings step's own pin (Any MikroTik spec D3): only another tab or an
// API client can leave an untested, unaccepted job parked at the network
// step, and the step then carries the same box, unticked, and its Continue
// posts the acceptance before the settings — so the server's review refuses
// nothing for lack of the tick.
test("the settings step shows the same box and posts first", async () => {
  const posted: string[] = [];
  let accepted = false;
  // The job as the server holds it: the tick joins the facts only once the
  // acceptance has been posted, and every later read carries it.
  const jobStatus = () => ({
    active: true, state: "configured", step: "preflight", untested: true,
    facts: accepted ? { ...untestedFacts, untestedAccepted: true } : untestedFacts,
    intent: intentYaml, messages: [], needsPassword: false,
  });
  mockTakeover(jobStatus(),
    { onGet: (u) => (u.endsWith("/takeover") ? jobStatus() : undefined),
      onPost: (u) => { posted.push(u);
        if (u.endsWith("/takeover/accept-untested")) accepted = true;
        return u.endsWith("/takeover/review")
          ? { dryRun: "", script: "", routerBackup: "before-amberwall", phrase: "take over" }
          : jobStatus(); } });
  show();
  const card = (await screen.findByRole("heading", { name: "Your network" })).closest(".aw-card") as HTMLElement;
  const box = within(card).getByLabelText("I understand. Set this router up anyway.");
  expect(box).not.toBeChecked();
  await userEvent.click(box);
  await userEvent.click(within(card).getByRole("button", { name: "Continue" }));
  // The acceptance's POST is first, before the settings' PUT and the review
  // the settings step always takes.
  expect(posted).toEqual(["/api/v1/takeover/accept-untested", "/api/v1/takeover/intent", "/api/v1/takeover/review"]);
  // Accepted, the step asks no second time.
  await waitFor(() =>
    expect(within(card).queryByLabelText("I understand. Set this router up anyway.")).not.toBeInTheDocument());
});

// The settings-step box's other term pinned (Any MikroTik spec D3): the box
// shows only for an untested model — the condition's status.untested. A
// tested model parked at the network step unaccepted carries no box, and its
// Continue sends the settings and the review alone, no acceptance.
test("the settings step asks no tick for a tested model, and Continue posts no acceptance", async () => {
  const posted: string[] = [];
  const jobStatus = () => ({
    active: true, state: "configured", step: "preflight", untested: false,
    facts: preflight, intent: intentYaml, messages: [], needsPassword: false,
  });
  mockTakeover(jobStatus(),
    { onGet: (u) => (u.endsWith("/takeover") ? jobStatus() : undefined),
      onPost: (u) => { posted.push(u);
        return u.endsWith("/takeover/review")
          ? { dryRun: "", script: "", routerBackup: "before-amberwall", phrase: "take over" }
          : jobStatus(); } });
  show();
  const card = (await screen.findByRole("heading", { name: "Your network" })).closest(".aw-card") as HTMLElement;
  expect(within(card).queryByLabelText("I understand. Set this router up anyway.")).not.toBeInTheDocument();
  const submit = within(card).getByRole("button", { name: "Continue" });
  expect(submit).not.toHaveAttribute("aria-disabled");
  await userEvent.click(submit);
  await waitFor(() => expect(posted).toEqual(["/api/v1/takeover/intent", "/api/v1/takeover/review"]));
});

// (whole-branch review R19) The acceptance is posted once: once the tick's
// answer has put untestedAccepted in the facts, a second Continue posts the
// settings and the review alone — the server keeps one row per post, and
// nobody was asked a second time.
test("a second Continue posts the acceptance no second time", async () => {
  const posted: string[] = [];
  let accepted = false;
  // The job as the server holds it: the tick joins the facts only once the
  // acceptance has been posted, and every later read carries it.
  const jobStatus = () => ({
    active: true, state: "configured", step: "preflight", untested: true,
    facts: accepted ? { ...untestedFacts, untestedAccepted: true } : untestedFacts,
    intent: intentYaml, messages: [], needsPassword: false,
  });
  mockTakeover(jobStatus(),
    { onGet: (u) => (u.endsWith("/takeover") ? jobStatus() : undefined),
      onPost: (u) => { posted.push(u);
        if (u.endsWith("/takeover/accept-untested")) accepted = true;
        return u.endsWith("/takeover/review")
          ? { dryRun: "", script: "", routerBackup: "before-amberwall", phrase: "take over" }
          : jobStatus(); } });
  show();
  const card = (await screen.findByRole("heading", { name: "Your network" })).closest(".aw-card") as HTMLElement;
  await userEvent.click(within(card).getByLabelText("I understand. Set this router up anyway."));
  await userEvent.click(within(card).getByRole("button", { name: "Continue" }));
  await waitFor(() =>
    expect(posted).toEqual(["/api/v1/takeover/accept-untested", "/api/v1/takeover/intent", "/api/v1/takeover/review"]));
  await userEvent.click(within(card).getByRole("button", { name: "Continue" }));
  await waitFor(() =>
    expect(posted).toEqual(["/api/v1/takeover/accept-untested", "/api/v1/takeover/intent", "/api/v1/takeover/review",
      "/api/v1/takeover/intent", "/api/v1/takeover/review"]));
});

// The review step's one untested warning is the found card's, from the
// status's facts.warnings: Review adds none of its own, so a fresh review and
// a reload of the page show the same single line.
test("the review step shows the untested warning once", async () => {
  const found = "Amberwall hasn't been tested on the hEX SQ. If setting it up fails, Amberwall offers to put back " +
    "the settings the router has now. If that fails too, the router's reset button returns it to MikroTik's own settings.";
  let reviewed = false;
  const jobStatus = () => ({
    active: true, state: reviewed ? "reviewed" : "configured", step: reviewed ? "render" : "preflight", untested: true,
    facts: { ...preflight, board: "hEX SQ", warnings: [found], untestedAccepted: true },
    intent: intentYaml, messages: [], needsPassword: false,
  });
  mockTakeover(jobStatus(),
    { onGet: (u) => (u.endsWith("/takeover") ? jobStatus() : undefined),
      onPost: (u) => {
        if (!u.endsWith("/takeover/review")) return jobStatus();
        reviewed = true;
        return { dryRun: "", script: "", routerBackup: "before-amberwall", phrase: "take over", warnings: [] };
      } });
  const view = show();
  const network = (await screen.findByRole("heading", { name: "Your network" })).closest(".aw-card") as HTMLElement;
  await userEvent.click(within(network).getByRole("button", { name: "Continue" }));
  await screen.findByRole("heading", { name: "Ready to set up your router" });
  expect(screen.getAllByText(/hasn't been tested on the/)).toHaveLength(1);
  view.unmount();
  show();
  await screen.findByRole("heading", { name: "Ready to set up your router" });
  expect(screen.getAllByText(/hasn't been tested on the/)).toHaveLength(1);
});

test("your network offers the essentials and sends the edited configuration", async () => {
  const posted: string[] = [];
  mockTakeover({ active: true, state: "preflight", step: "preflight", facts: preflight,
    intent: intentYaml, messages: [], needsPassword: false },
    { onPost: (u, b) => { posted.push(u + " " + b); return { active: true, state: "configured", step: "preflight", facts: preflight, intent: intentYaml, messages: [], needsPassword: false }; } });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  const name = screen.getByLabelText("Wi-Fi name");
  await userEvent.clear(name);
  await userEvent.type(name, "The Smiths");
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(posted.some((p) => p.includes("/takeover/intent") && p.includes("The Smiths"))).toBe(true));
});

// None of these four fields may be left to the platform keyboard: a Wi-Fi
// name or passphrase is typed again, character for character, on every device
// that joins the network, and an iPhone's default keyboard capitalises and
// autocorrects what is typed. type="password" suppresses both, which the two
// clear-text password fields gave up deliberately (review finding, Critical)
// — so all four opt out explicitly. The country and the time zone are chosen
// from the router's own lists (M5c spec §2.8), so nothing is typed for them.
// optOut is the shape every "typed to match something exactly" assertion in
// this file reuses: three attributes, one field, each call an independent
// assertion.
function optOut(el: HTMLElement) {
  expect(el).toHaveAttribute("autocapitalize", "none");
  expect(el).toHaveAttribute("autocorrect", "off");
  expect(el).toHaveAttribute("spellcheck", "false");
}

test("the network step's names and passphrases opt out of the keyboard's rewriting, and the country and time zone are chosen", async () => {
  mockTakeover({ active: true, state: "preflight", step: "preflight", facts: preflight,
    intent: intentYaml, messages: [], needsPassword: false });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  optOut(screen.getByLabelText("Wi-Fi name"));
  optOut(screen.getByLabelText("Wi-Fi password"));
  optOut(screen.getByLabelText("Guest Wi-Fi name"));
  optOut(screen.getByLabelText("Guest Wi-Fi password"));
  // A select has no keyboard to rewrite what it sends.
  expect(screen.getByLabelText("Country").tagName).toBe("SELECT");
  expect(screen.getByLabelText("Time zone").tagName).toBe("SELECT");
  await within(screen.getByLabelText("Time zone")).findByRole("option", { name: "UTC" });
});

// The router admin user is a case-sensitive RouterOS account login.
test("the router admin user on the first step opts out of the keyboard's rewriting", async () => {
  mockTakeover({ active: false, state: "", step: "", messages: [], needsPassword: false });
  show();
  optOut(await screen.findByLabelText("Router admin user"));
});

// The address is a dotted quad (fix wave, finding 5): digits and the dot.
test("the router address on the first step takes a number pad that still has a dot", async () => {
  mockTakeover({ active: false, state: "", step: "", messages: [], needsPassword: false });
  show();
  expect(await screen.findByLabelText("Router address")).toHaveAttribute("inputmode", "decimal");
});

// jsdom has no iOS keyboard, so this cannot reproduce the platform bug — the
// attribute assertions above are what cover that, and only a real iPhone
// settles it. What this pins is the other half: nobody may "helpfully"
// normalise the passphrase in the change handler either. Whatever was typed
// must reach the router verbatim.
test("the Wi-Fi password is sent exactly as typed, never normalised", async () => {
  const posted: string[] = [];
  mockTakeover({ active: true, state: "preflight", step: "preflight", facts: preflight,
    intent: intentYaml, messages: [], needsPassword: false },
    { onPost: (u, b) => { posted.push(u + " " + b); return { active: true, state: "configured", step: "preflight",
        facts: preflight, intent: intentYaml, messages: [], needsPassword: false }; } });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  const pass = screen.getByLabelText("Wi-Fi password");
  await userEvent.clear(pass);
  await userEvent.type(pass, "Mixed-Case Fox 42");
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(posted.some((p) => p.includes("/takeover/intent") && p.includes("Mixed-Case Fox 42"))).toBe(true));
});

test("review shows what will happen and only enables the button on the exact phrase", async () => {
  const posted: string[] = [];
  mockTakeover({ active: true, state: "reviewed", step: "render", facts: preflight, intent: intentYaml,
    messages: [{ step: "snapshot", status: "ok", message: "kept a copy as aw-before-20260904-101500" },
               { step: "render", status: "ok", message: "the router can read the new configuration" }],
    needsPassword: false },
    { onPost: (u, b) => { posted.push(u + " " + b); return { started: true }; } });
  show();
  const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByText(/about two minutes/)).toBeInTheDocument();
  expect(within(card).getByText(/every device will need the new Wi-Fi/)).toBeInTheDocument();
  expect(within(card).getByText(/aw-before-20260904-101500/)).toBeInTheDocument();
  // What was checked, and what was not, in plain words (M5c spec §2.6). The
  // router's dry-run reads the script and runs none of it (Spike 4), so the
  // screen never says the router checked the settings for mistakes.
  expect(within(card).getByText(
    "Amberwall has checked your settings, and the router has checked that it can read them. " +
    "The router only finds some mistakes once it runs them — if that happens, the wizard tells you " +
    "and you can put the router back.")).toBeInTheDocument();
  expect(card).not.toHaveTextContent(/for mistakes/);
  const go = within(card).getByRole("button", { name: "Set up my router" });
  expect(go).toHaveAttribute("aria-disabled", "true");
  await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "take ove");
  expect(go).toHaveAttribute("aria-disabled", "true");
  await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "r");
  expect(go).not.toHaveAttribute("aria-disabled");
  await userEvent.click(go);
  await waitFor(() => expect(posted.some((p) => p.includes("/takeover/confirm") && p.includes("take over"))).toBe(true));
});

// After a reload there is no review answer, so the line comes from the job's
// messages, which hold each step's "running" write (no words) before its "ok"
// (internal/takeover/render.go:189-195). The line must skip the empty one.
test("after a reload, review still names the copy Amberwall kept", async () => {
  mockTakeover({ active: true, state: "reviewed", step: "render", facts: preflight, intent: intentYaml,
    messages: [{ step: "preflight", status: "ok", message: "" },
               { step: "snapshot", status: "running", message: "" },
               { step: "snapshot", status: "ok", message: "kept a copy as aw-before-20260904-101500" },
               { step: "render", status: "running", message: "" },
               { step: "render", status: "ok", message: "the router can read the new configuration" }],
    needsPassword: false });
  show();
  const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByText("kept a copy as aw-before-20260904-101500")).toBeInTheDocument();
});

// iOS applies its default autoCapitalize="sentences" to a plain text input,
// so a household typing exactly what the label asks for ends up with
// "Take over" — and, before this was fixed, a submit button that stayed
// disabled with no error line and no way forward. The comparison forgives
// case and surrounding whitespace on the same terms the server's own Confirm
// already accepts the phrase (internal/takeover/apply.go: TrimSpace + ToLower),
// so anything the button enables, the server will too.
async function showReview(): Promise<HTMLElement> {
  mockTakeover({ active: true, state: "reviewed", step: "render", facts: preflight, intent: intentYaml,
    messages: [{ step: "snapshot", status: "ok", message: "kept a copy as aw-before-20260904-101500" },
               { step: "render", status: "ok", message: "the router can read the new configuration" }],
    needsPassword: false });
  show();
  return (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
}

test("the confirm phrase accepts what an iPhone actually types", async () => {
  const card = await showReview();
  const go = within(card).getByRole("button", { name: "Set up my router" });
  await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "Take over");
  expect(go).not.toHaveAttribute("aria-disabled");
});

test("the confirm phrase forgives surrounding whitespace", async () => {
  const card = await showReview();
  const go = within(card).getByRole("button", { name: "Set up my router" });
  await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), " take over ");
  expect(go).not.toHaveAttribute("aria-disabled");
});

// The guard on the other side: a fix that simply removed the comparison would
// satisfy the two tests above while letting anything through.
test("a phrase that is genuinely wrong still keeps the confirm button disabled", async () => {
  const card = await showReview();
  const go = within(card).getByRole("button", { name: "Set up my router" });
  await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "take ovr");
  expect(go).toHaveAttribute("aria-disabled", "true");
});

test("the phrase input opts out of the keyboard's capitalisation and correction", async () => {
  const card = await showReview();
  const phrase = within(card).getByLabelText('Type "take over" to confirm');
  expect(phrase).toHaveAttribute("autocapitalize", "none");
  expect(phrase).toHaveAttribute("autocorrect", "off");
  expect(phrase).toHaveAttribute("spellcheck", "false");
});

// Amberwall's computer on the router's Wi-Fi, as Review last read it
// (launch-safety spec T7). The confirm step repeats the found card's warnings,
// where the server keeps the Wi-Fi one, and asks for a tick: Set up my router
// waits for it as well as for the phrase. A wired computer gets no box, and
// the phrase alone is enough.
const wifiHost = { side: "lan", subnet: "192.168.88.0/24", routerAddress: "192.168.88.1",
  mac: "3C:22:FB:00:00:01", onWifi: true, ssid: "Home" };
const wiredHost = { side: "lan", subnet: "192.168.88.0/24", routerAddress: "192.168.88.1",
  mac: "3C:22:FB:00:00:01" };
const wifiFacts = { ...preflight, hostIp: "192.168.88.20", managementFromWan: false, host: wifiHost,
  warnings: [wifiWarning] };
const wiredFacts = { ...preflight, hostIp: "192.168.88.20", managementFromWan: false, host: wiredHost };
const wifiTick = "I'll reconnect the computer running Amberwall to the new Wi-Fi myself, then press Check again.";

test("the confirm step repeats the Wi-Fi warning for a computer on the router's Wi-Fi, and asks for the tick", async () => {
  mockTakeover({ active: true, state: "reviewed", step: "render", facts: wifiFacts, intent: intentYaml,
    messages: [], needsPassword: false });
  show();
  const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByText(wifiWarning)).toHaveClass("warn");
  expect(within(card).getByRole("checkbox", { name: wifiTick })).not.toBeChecked();
});

test.each([
  { job: "on the router's Wi-Fi", facts: wifiFacts, onWifi: true },
  { job: "wired", facts: wiredFacts, onWifi: false },
])("Set up my router waits for the phrase, and for the tick only for a computer on the router's Wi-Fi: $job",
  async ({ facts, onWifi }) => {
    const posted: string[] = [];
    mockTakeover({ active: true, state: "reviewed", step: "render", facts, intent: intentYaml,
      messages: [], needsPassword: false },
    { onPost: (u, b) => { posted.push(u + " " + b); return { started: true }; } });
    show();
    const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
    const go = within(card).getByRole("button", { name: "Set up my router" });
    const phrase = within(card).getByLabelText('Type "take over" to confirm');
    await userEvent.type(phrase, "take over");
    if (onWifi) {
      // Neither a press nor Enter in the phrase sends anything before the tick.
      expect(go).toHaveAttribute("aria-disabled", "true");
      await userEvent.click(go);
      await userEvent.type(phrase, "{Enter}");
      expect(posted).toEqual([]);
      await userEvent.click(within(card).getByRole("checkbox", { name: wifiTick }));
    } else {
      expect(within(card).queryByRole("checkbox")).not.toBeInTheDocument();
    }
    expect(go).not.toHaveAttribute("aria-disabled");
    await userEvent.click(go);
    await waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0].slice(0, posted[0].indexOf(" "))).toMatch(/\/takeover\/confirm$/);
    expect(JSON.parse(posted[0].slice(posted[0].indexOf(" ") + 1))).toEqual({ phrase: "take over", wifiAcknowledged: onWifi });
  });

// Confirm's own look at the router found the computer on its Wi-Fi after a
// wired review (G2): the server answers 409 wifi-not-acknowledged and the row
// holds the look's facts. The confirm step reads the status again, shows the
// Wi-Fi warning and the box, keeps the phrase and the sentence, and waits for
// the tick before the next press; that press sends the tick.
test("a confirm refused for the Wi-Fi tick shows the box and the warning, and keeps the phrase", async () => {
  const posted: Record<string, unknown>[] = [];
  let onWifi = false;
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method && init.method !== "GET") {
      if (u.endsWith("/takeover/confirm")) {
        posted.push(JSON.parse(String(init.body ?? "{}")) as Record<string, unknown>);
        if (posted.length === 1) {
          onWifi = true;
          return new Response(JSON.stringify({
            error: "Tick the box to say you'll reconnect the computer running Amberwall to the new Wi-Fi.",
            code: "wifi-not-acknowledged",
          }), { status: 409 });
        }
        return new Response(JSON.stringify({ started: true }), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }
    if (u.includes("/takeover")) {
      return new Response(JSON.stringify({ active: true, state: "reviewed", step: "render",
        facts: onWifi ? wifiFacts : wiredFacts, intent: intentYaml, messages: [], needsPassword: false }), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 404 });
  }));
  show();
  const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  expect(within(card).queryByRole("checkbox")).not.toBeInTheDocument();
  await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "take over");
  await userEvent.click(within(card).getByRole("button", { name: "Set up my router" }));
  const tick = await within(card).findByRole("checkbox", { name: wifiTick });
  expect(tick).not.toBeChecked();
  expect(within(card).getByText(wifiWarning)).toHaveClass("warn");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Tick the box to say you'll reconnect the computer running Amberwall to the new Wi-Fi.");
  expect(within(card).getByLabelText('Type "take over" to confirm')).toHaveValue("take over");
  const go = within(card).getByRole("button", { name: "Set up my router" });
  expect(go).toHaveAttribute("aria-disabled", "true");
  await userEvent.click(tick);
  expect(go).not.toHaveAttribute("aria-disabled");
  await userEvent.click(go);
  await waitFor(() => expect(posted).toHaveLength(2));
  expect(posted).toEqual([
    { phrase: "take over", wifiAcknowledged: false },
    { phrase: "take over", wifiAcknowledged: true },
  ]);
});

// The read after the Wi-Fi refusal goes by what it finds (G2): another
// window's set-up, or none, means the page was out of date, so the old
// settings, review, phrase and tick are let go (C13) and the sentence says
// why.
const outOfDateSentence =
  "Nothing was done, because this page was out of date: its set-up has been closed, or a new one has started, " +
  "perhaps in another window.";

test("a confirm refused for the Wi-Fi tick, read after another window started a new set-up, lets go of the old one", async () => {
  const old = { id: 7, active: true, state: "reviewed", step: "render", facts: wiredFacts, intent: intentYaml,
    messages: [], needsPassword: false };
  const replacement = { id: 8, active: true, state: "configured", step: "preflight", facts: preflight,
    intent: intentYaml.replace("name: Amberwall,", "name: Another Network,"), messages: [], needsPassword: false };
  const posted: string[] = [];
  let replaced = false;
  mockTakeover(old, {
    onGet: (u) => (u.endsWith("/takeover") && replaced ? replacement : undefined),
    onPost: (u) => {
      posted.push(u);
      if (u.endsWith("/takeover/confirm")) {
        replaced = true;
        return new Response(JSON.stringify({
          error: "Tick the box to say you'll reconnect the computer running Amberwall to the new Wi-Fi.",
          code: "wifi-not-acknowledged",
        }), { status: 409 });
      }
      return {};
    },
  });
  show();
  const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "take over");
  await userEvent.click(within(card).getByRole("button", { name: "Set up my router" }));
  expect(await screen.findByRole("heading", { name: "Your network" })).toBeInTheDocument();
  await waitFor(() => expect(screen.getByLabelText("Wi-Fi name")).toHaveValue("Another Network"));
  expect(await screen.findByRole("alert")).toHaveTextContent(outOfDateSentence);
  expect(screen.queryByLabelText('Type "take over" to confirm')).not.toBeInTheDocument();
  expect(screen.queryByText("What Amberwall will send to your router")).not.toBeInTheDocument();
  expect(posted.filter((u) => u.endsWith("/takeover/confirm"))).toHaveLength(1);
});

test("a confirm refused for the Wi-Fi tick, read after another window reviewed a new set-up, keeps none of the old review", async () => {
  const old = { id: 7, active: true, state: "reviewed", step: "render", facts: wiredFacts, intent: intentYaml,
    messages: [], needsPassword: false };
  const replacement = { id: 8, active: true, state: "reviewed", step: "render", facts: wiredFacts,
    intent: intentYaml, messages: [], needsPassword: false };
  const posted: string[] = [];
  let replaced = false;
  mockTakeover(old, {
    onGet: (u) => (u.endsWith("/takeover") && replaced ? replacement : undefined),
    onPost: (u) => {
      posted.push(u);
      if (u.endsWith("/takeover/confirm")) {
        replaced = true;
        return new Response(JSON.stringify({
          error: "Tick the box to say you'll reconnect the computer running Amberwall to the new Wi-Fi.",
          code: "wifi-not-acknowledged",
        }), { status: 409 });
      }
      return {};
    },
  });
  show();
  const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "take over");
  await userEvent.click(within(card).getByRole("button", { name: "Set up my router" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(outOfDateSentence);
  const next = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  expect(within(next).getByLabelText('Type "take over" to confirm')).toHaveValue("");
  expect(within(next).queryByRole("checkbox")).not.toBeInTheDocument();
  expect(within(next).queryByText("What Amberwall will send to your router")).not.toBeInTheDocument();
  expect(within(next).getByRole("button", { name: "Set up my router" })).toHaveAttribute("aria-disabled", "true");
  expect(posted.filter((u) => u.endsWith("/takeover/confirm"))).toHaveLength(1);
});

// The same set-up, reviewed again by the status read: the review's old
// warnings give way to the read's newer ones, while the script, dry run,
// phrase and tick the review step holds stay.
test("a confirm refused for the Wi-Fi tick after a review shows the warnings the router has now", async () => {
  const cableOut = "Your internet cable isn't plugged in now. When the router restarts, plug it into ether1. " +
    "Until you do, the router has no internet, and the set-up waits for it.";
  const configured = { id: 7, active: true, state: "configured", step: "preflight", facts: wiredFacts,
    intent: defaultsIntent, messages: [], needsPassword: false };
  let reviewed = false;
  let refused = false;
  mockTakeover(configured, {
    onGet: (u) => {
      if (!u.endsWith("/takeover")) return undefined;
      return reviewed
        ? { id: 7, active: true, state: "reviewed", step: "render", facts: refused ? wifiFacts : wiredFacts,
            intent: defaultsIntent, ...(refused ? { warnings: [{ path: "wan.interface", message: cableOut }] } : {}),
            messages: [], needsPassword: false }
        : configured;
    },
    onPost: (u) => {
      if (u.endsWith("/takeover/intent")) return configured;
      if (u.endsWith("/takeover/review")) {
        reviewed = true;
        return { dryRun: "# dry run", script: "# script", routerBackup: "aw-before-20260904-101500",
          phrase: "take over", warnings: [renumberWarning] };
      }
      if (u.endsWith("/takeover/confirm")) {
        refused = true;
        return new Response(JSON.stringify({
          error: "Tick the box to say you'll reconnect the computer running Amberwall to the new Wi-Fi.",
          code: "wifi-not-acknowledged",
        }), { status: 409 });
      }
      return {};
    },
  });
  show();
  const network = (await screen.findByRole("heading", { name: "Your network" })).closest(".aw-card") as HTMLElement;
  await waitFor(() => expect(within(network).getByLabelText("Wi-Fi name")).toHaveValue("Amberwall"));
  await userEvent.click(within(network).getByRole("button", { name: "Continue" }));
  const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByText(renumberWarning)).toHaveClass("warn");
  await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "take over");
  await userEvent.click(within(card).getByRole("button", { name: "Set up my router" }));
  expect(await within(card).findByRole("checkbox", { name: wifiTick })).not.toBeChecked();
  expect(within(card).getByText(wifiWarning)).toHaveClass("warn");
  expect(within(card).getByText(cableOut)).toHaveClass("warn");
  expect(within(card).queryByText(renumberWarning)).not.toBeInTheDocument();
  expect(within(card).getByText("What Amberwall will send to your router")).toBeInTheDocument();
  expect(within(card).getByText("# script")).toBeInTheDocument();
});

// The same set-up, whose review expired between the refusal and the read: the
// step stays on the confirm card, which offers Check it again as a press
// would have, and the Wi-Fi sentence goes.
test("a confirm refused for the Wi-Fi tick, read after the review expired, offers Check it again", async () => {
  const reviewed = { id: 7, active: true, state: "reviewed", step: "render", facts: wiredFacts, intent: intentYaml,
    messages: [], needsPassword: false };
  const configured = { id: 7, active: true, state: "configured", step: "preflight", facts: wiredFacts,
    intent: intentYaml, messages: [], needsPassword: false };
  let expired = false;
  mockTakeover(reviewed, {
    onGet: (u) => (u.endsWith("/takeover") && expired ? configured : undefined),
    onPost: (u) => {
      if (u.endsWith("/takeover/confirm")) {
        expired = true;
        return new Response(JSON.stringify({
          error: "Tick the box to say you'll reconnect the computer running Amberwall to the new Wi-Fi.",
          code: "wifi-not-acknowledged",
        }), { status: 409 });
      }
      return {};
    },
  });
  show();
  const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "take over");
  await userEvent.click(within(card).getByRole("button", { name: "Set up my router" }));
  const said = await within(card).findByRole("alert");
  expect(said).toHaveTextContent("This review has expired. Check it again.");
  expect(within(card).getByRole("button", { name: "Check it again" })).toBeInTheDocument();
  expect(within(card).queryByLabelText('Type "take over" to confirm')).not.toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: "Your network" })).not.toBeInTheDocument();
  expect(screen.queryByText(/Tick the box/)).not.toBeInTheDocument();
});

// The same set-up, which another window has started from this step: the
// wizard follows it to the running step, and the Wi-Fi sentence goes.
test("a confirm refused for the Wi-Fi tick, read after the set-up started from another window, follows it", async () => {
  const reviewed = { id: 7, active: true, state: "reviewed", step: "render", facts: wiredFacts, intent: intentYaml,
    messages: [], needsPassword: false };
  const running = { id: 7, active: true, state: "running", step: "reset", facts: wiredFacts, intent: intentYaml,
    messages: [], needsPassword: false };
  let started = false;
  mockTakeover(reviewed, {
    onGet: (u) => (u.endsWith("/takeover") && started ? running : undefined),
    onPost: (u) => {
      if (u.endsWith("/takeover/confirm")) {
        started = true;
        return new Response(JSON.stringify({
          error: "Tick the box to say you'll reconnect the computer running Amberwall to the new Wi-Fi.",
          code: "wifi-not-acknowledged",
        }), { status: 409 });
      }
      return {};
    },
  });
  show();
  const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "take over");
  await userEvent.click(within(card).getByRole("button", { name: "Set up my router" }));
  expect(await screen.findByRole("heading", { name: "Setting up your router" })).toBeInTheDocument();
  expect(screen.queryByText(/Tick the box/)).not.toBeInTheDocument();
});

// A review nobody confirmed in half an hour has expired (launch-safety spec
// T3): Confirm answers 409 review-expired. The confirm step says the server's
// sentence where the phrase was, with the focus, and offers Check it again,
// which reviews afresh. The phrase comes back as it was typed, with the focus,
// and the new review is confirmed.
test("an expired review is checked again from the confirm step, then confirmed", async () => {
  const posted: string[] = [];
  let expired = true;
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method && init.method !== "GET") {
      posted.push(u.slice(u.indexOf("/takeover")));
      if (u.endsWith("/takeover/confirm") && expired) {
        return new Response(JSON.stringify({ error: "This review has expired. Check it again.", code: "review-expired" }),
          { status: 409 });
      }
      if (u.endsWith("/takeover/review")) {
        expired = false;
        return new Response(JSON.stringify({ dryRun: "", script: "", routerBackup: "aw-before-20260904-101500",
          phrase: "take over" }), { status: 200 });
      }
      return new Response(JSON.stringify({ started: true }), { status: 200 });
    }
    if (u.includes("/takeover")) {
      return new Response(JSON.stringify({ active: true, state: "reviewed", step: "render", facts: preflight,
        intent: intentYaml, messages: [], needsPassword: false }), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 404 });
  }));
  show();
  const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "take over");
  await userEvent.click(within(card).getByRole("button", { name: "Set up my router" }));
  const said = await within(card).findByRole("alert");
  expect(said).toHaveTextContent("This review has expired. Check it again.");
  await waitFor(() => expect(said).toHaveFocus());
  expect(within(card).queryByLabelText('Type "take over" to confirm')).not.toBeInTheDocument();
  expect(within(card).queryByRole("button", { name: "Set up my router" })).not.toBeInTheDocument();
  await userEvent.click(within(card).getByRole("button", { name: "Check it again" }));
  const phrase = await within(card).findByLabelText('Type "take over" to confirm');
  await waitFor(() => expect(phrase).toHaveFocus());
  expect(phrase).toHaveValue("take over");
  expect(within(card).queryByRole("alert")).not.toBeInTheDocument();
  await userEvent.click(within(card).getByRole("button", { name: "Set up my router" }));
  await waitFor(() => expect(posted).toEqual(["/takeover/confirm", "/takeover/review", "/takeover/confirm"]));
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

// The sentence goes with the review it was said of: a household that stops
// the set-up and starts again in the same tab reaches the phrase again, not
// the expired review's Check it again.
test("after an expired review, a set-up stopped and started again reaches the phrase again", async () => {
  const at = (state: string, step: string) => ({ active: true, state, step, facts: preflight, intent: maskedYaml,
    messages: [], needsPassword: false });
  let now: unknown = at("reviewed", "render");
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    const method = init?.method ?? "GET";
    const answer = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
    if (u.endsWith("/takeover/confirm")) {
      return answer({ error: "This review has expired. Check it again.", code: "review-expired" }, 409);
    }
    if (u.endsWith("/takeover") && method === "DELETE") return new Response(null, { status: 204 });
    if (u.endsWith("/takeover") && method === "POST") return answer({ ...at("preflight", "preflight"), intent: intentYaml });
    if (u.endsWith("/takeover/intent")) return answer(at("configured", "preflight"));
    if (u.endsWith("/takeover/review")) {
      now = at("reviewed", "render");
      return answer({ dryRun: "", script: "", routerBackup: "aw-before-20260904-101500", phrase: "take over" });
    }
    if (u.endsWith("/intent/choices")) return answer(CHOICES);
    if (u.endsWith("/takeover")) return answer(now);
    return answer({}, 404);
  }));
  show();
  await userEvent.type(await screen.findByLabelText('Type "take over" to confirm'), "take over");
  await userEvent.click(screen.getByRole("button", { name: "Set up my router" }));
  await userEvent.click(await screen.findByRole("button", { name: "Stop this set-up" }));
  await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
  expect(await screen.findByLabelText("Router address")).toHaveValue("192.168.88.1");
  await userEvent.type(screen.getByLabelText("Router admin password"), "router-admin-password");
  await userEvent.click(screen.getByRole("button", { name: "Look at my router" }));
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  await waitFor(() => expect(screen.getByLabelText("Wi-Fi password")).toHaveValue("amber-cedar-harbour-maple-42"));
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(await screen.findByLabelText('Type "take over" to confirm')).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Check it again" })).not.toBeInTheDocument();
});

// C13: the phrase and the Wi-Fi tick are consent to the set-up they were
// typed for. A set-up closed and a new one started in the same tab must ask
// for both again — the next one may be another router, or the computer may
// have moved since.
test("a closed set-up's next confirm step asks for the phrase and the tick again", async () => {
  const at = (id: number, state: string, step: string) => ({
    id, active: true, state, step, facts: wifiFacts, intent: maskedYaml,
    messages: [], needsPassword: false,
  });
  let now: unknown = at(1, "reviewed", "render");
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    const method = init?.method ?? "GET";
    const answer = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
    if (u.endsWith("/takeover/confirm")) {
      now = { ...failedUnreachable, facts: wifiFacts, id: 1 };
      return answer({ started: true });
    }
    if (u.endsWith("/takeover/close")) return new Response(null, { status: 204 });
    if (u.endsWith("/takeover") && method === "POST") {
      return answer({ ...at(2, "preflight", "preflight"), intent: intentYaml });
    }
    if (u.endsWith("/takeover/intent")) return answer(at(2, "configured", "preflight"));
    if (u.endsWith("/takeover/review")) {
      now = at(2, "reviewed", "render");
      return answer({ dryRun: "", script: "", routerBackup: "aw-before-20260904-101500", phrase: "take over" });
    }
    if (u.endsWith("/intent/choices")) return answer(CHOICES);
    if (u.endsWith("/takeover")) return answer(now);
    return answer({}, 404);
  }));
  show();
  const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "take over");
  await userEvent.click(within(card).getByRole("checkbox", { name: wifiTick }));
  await userEvent.click(within(card).getByRole("button", { name: "Set up my router" }));
  expect(await screen.findByRole("heading", { name: "The router has not come back" })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Close this set-up" }));
  await userEvent.click(screen.getByRole("button", { name: "Close it" }));
  expect(await screen.findByRole("heading", { name: "Set up a router from scratch" })).toBeInTheDocument();
  await userEvent.type(screen.getByLabelText("Router admin password"), "router-admin-password");
  await userEvent.click(screen.getByRole("button", { name: "Look at my router" }));
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  await waitFor(() => expect(screen.getByLabelText("Wi-Fi password")).toHaveValue("amber-cedar-harbour-maple-42"));
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  const next = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  expect(within(next).getByLabelText('Type "take over" to confirm')).toHaveValue("");
  expect(within(next).getByRole("checkbox", { name: wifiTick })).not.toBeChecked();
  expect(within(next).getByRole("button", { name: "Set up my router" })).toHaveAttribute("aria-disabled", "true");
});

// After a restart Amberwall holds no sign-in for the router, and the network
// and review steps both sign in to it: Continue's review to check the
// settings against the router, Set up my router to clear it. So both steps
// ask for the router's admin password whenever the status says it is needed,
// send it with the press that signs in, and then forget it, as the failure
// step's field does.
const restartedSentence =
  "Amberwall has restarted since it last signed in to the router, so it needs the router's admin password again.";

test("the review step asks for the admin password when the status needs it, and Set up my router sends it", async () => {
  const posted: string[] = [];
  mockTakeover({ active: true, state: "reviewed", step: "render", facts: preflight, intent: intentYaml,
    messages: [], needsPassword: true },
    { onPost: (u, b) => { posted.push(u + " " + b); return { started: true }; } });
  show();
  const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByText(restartedSentence)).toBeInTheDocument();
  const field = within(card).getByLabelText("Router admin password");
  expect(field).toHaveAttribute("id", "rev-pw");
  expect(field).toHaveAttribute("type", "password");
  expect(field).toHaveAttribute("autocomplete", "new-password");
  await userEvent.type(field, "label-password");
  await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "take over");
  await userEvent.click(within(card).getByRole("button", { name: "Set up my router" }));
  await waitFor(() => expect(posted).toEqual([
    '/api/v1/takeover/confirm {"phrase":"take over","wifiAcknowledged":false,"password":"label-password"}',
  ]));
  await waitFor(() => expect(within(card).getByLabelText("Router admin password")).toHaveValue(""));
});

test("the network step does the same with Continue", async () => {
  const posted: string[] = [];
  const configured = { active: true, state: "configured", step: "preflight", facts: preflight, intent: intentYaml,
    messages: [], needsPassword: true };
  mockTakeover(configured,
    { onPost: (u, b) => { posted.push(u + " " + b);
        return u.endsWith("/takeover/review")
          ? { dryRun: "", script: "", routerBackup: "aw-before-20260904-101500", phrase: "take over" }
          : configured; } });
  show();
  const card = (await screen.findByRole("heading", { name: "Your network" })).closest(".aw-card") as HTMLElement;
  await waitFor(() => expect(within(card).getByLabelText("Wi-Fi name")).toHaveValue("Amberwall"));
  expect(within(card).getByText(restartedSentence)).toBeInTheDocument();
  const field = within(card).getByLabelText("Router admin password");
  expect(field).toHaveAttribute("id", "net-pw");
  expect(field).toHaveAttribute("type", "password");
  expect(field).toHaveAttribute("autocomplete", "new-password");
  await userEvent.type(field, "label-password");
  await userEvent.click(within(card).getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(posted.map((p) => p.slice(0, p.indexOf(" "))))
    .toEqual(["/api/v1/takeover/intent", "/api/v1/takeover/review"]));
  expect(posted[1]).toBe('/api/v1/takeover/review {"password":"label-password"}');
  await waitFor(() => expect(within(card).getByLabelText("Router admin password")).toHaveValue(""));
});

// Each step on its own: a field the status does not ask for is not shown,
// and a press sends no password the household did not type.
test.each([
  { step: "the network step", state: "configured", heading: "Your network", press: "Continue",
    sent: "/api/v1/takeover/review " },
  { step: "the review step", state: "reviewed", heading: "Ready to set up your router", press: "Set up my router",
    sent: '/api/v1/takeover/confirm {"phrase":"take over","wifiAcknowledged":false}' },
])("neither step shows the field when needsPassword is false: $step", async ({ state, heading, press, sent }) => {
  const posted: string[] = [];
  const st = { active: true, state, step: state === "reviewed" ? "render" : "preflight", facts: preflight,
    intent: intentYaml, messages: [], needsPassword: false };
  mockTakeover(st, { onPost: (u, b) => { posted.push(u + " " + b);
    return u.endsWith("/takeover/review") ? { dryRun: "", script: "", routerBackup: "", phrase: "take over" }
      : u.endsWith("/takeover/confirm") ? { started: true } : st; } });
  show();
  const card = (await screen.findByRole("heading", { name: heading })).closest(".aw-card") as HTMLElement;
  expect(within(card).queryByLabelText("Router admin password")).not.toBeInTheDocument();
  expect(within(card).queryByText(restartedSentence)).not.toBeInTheDocument();
  if (state === "reviewed") await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "take over");
  else await waitFor(() => expect(within(card).getByLabelText("Wi-Fi name")).toHaveValue("Amberwall"));
  await userEvent.click(within(card).getByRole("button", { name: press }));
  await waitFor(() => expect(posted).toContain(sent));
});

// An expired review is checked again with the password too: Set up my router
// forgot the one typed for it, the field stays above Check it again, and the
// review that Check it again runs signs in.
test("after an expired review, Check it again sends the admin password too", async () => {
  const posted: string[] = [];
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method && init.method !== "GET") {
      posted.push(u.slice(u.indexOf("/takeover")) + " " + String(init.body ?? ""));
      if (u.endsWith("/takeover/confirm")) {
        return new Response(JSON.stringify({ error: "This review has expired. Check it again.", code: "review-expired" }),
          { status: 409 });
      }
      return new Response(JSON.stringify({ dryRun: "", script: "", routerBackup: "aw-before-20260904-101500",
        phrase: "take over" }), { status: 200 });
    }
    if (u.includes("/takeover")) {
      return new Response(JSON.stringify({ active: true, state: "reviewed", step: "render", facts: preflight,
        intent: intentYaml, messages: [], needsPassword: true }), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 404 });
  }));
  show();
  const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  await userEvent.type(within(card).getByLabelText("Router admin password"), "label-password");
  await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "take over");
  await userEvent.click(within(card).getByRole("button", { name: "Set up my router" }));
  const again = await within(card).findByRole("button", { name: "Check it again" });
  const field = within(card).getByLabelText("Router admin password");
  expect(field).toHaveValue("");
  await userEvent.type(field, "label-password-2");
  await userEvent.click(again);
  await waitFor(() => expect(posted).toEqual([
    '/takeover/confirm {"phrase":"take over","wifiAcknowledged":false,"password":"label-password"}',
    '/takeover/review {"password":"label-password-2","again":true}',
  ]));
  await waitFor(() => expect(within(card).getByLabelText("Router admin password")).toHaveValue(""));
});

// The confirm step has no More settings, so its Check it again says it is that
// step's review, and the server words a router that stopped answering for it:
// the sentence says how to get back to More settings, and the router's own
// words go under Technical details. A review that doesn't say so is the
// settings step's, whose sentence sends the household to More settings there.
test("on the confirm step, a router that stopped answering at Check it again says how to reach More settings", async () => {
  const detail = "takeover: could not sign in to the router: ssh: handshake failed: read tcp 192.168.88.1:22: i/o timeout";
  const stopped = "A router at 192.168.88.1 answered, then stopped answering while Amberwall signed in. " +
    "This can happen when its internet cable goes to another router that uses the same addresses. ";
  const onConfirm = { code: "stopped-answering", detail, error: stopped +
    "Unplug this router's internet cable and reload the page. Then, on Your network, " +
    "choose another range, such as 192.168.89.0/24, under More settings, and press Continue." };
  const onSettings = { code: "stopped-answering", detail, error: stopped +
    "Unplug this router's internet cable, choose another range, such as 192.168.89.0/24, " +
    "under More settings, then try again." };
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.endsWith("/takeover/confirm")) {
      return new Response(JSON.stringify({ error: "This review has expired. Check it again.", code: "review-expired" }),
        { status: 409 });
    }
    if (u.endsWith("/takeover/review")) {
      const again = JSON.parse(String(init?.body ?? "{}")).again === true;
      return new Response(JSON.stringify(again ? onConfirm : onSettings), { status: 502 });
    }
    if (u.includes("/takeover")) {
      return new Response(JSON.stringify({ active: true, state: "reviewed", step: "render", facts: preflight,
        intent: intentYaml, messages: [], needsPassword: false }), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 404 });
  }));
  show();
  const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "take over");
  await userEvent.click(within(card).getByRole("button", { name: "Set up my router" }));
  await userEvent.click(await within(card).findByRole("button", { name: "Check it again" }));
  await saysWithDetails(onConfirm);
});

// A press refused because the admin password is needed again, under a status
// read before it was: Amberwall restarted with the page left open, or the
// router refused the sign-in a Try again kept. The step reads the status again,
// and the field comes up on the same step, with no reload.
function refusedForThePassword(state: string, refused: string) {
  let needed = false;
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    const st = { active: true, state, step: state === "reviewed" ? "render" : "preflight", facts: preflight,
      intent: intentYaml, messages: [], needsPassword: needed };
    if (init?.method && init.method !== "GET") {
      if (u.endsWith(refused)) {
        needed = true;
        return new Response(JSON.stringify({ error: "the router's admin password is needed again" }), { status: 409 });
      }
      if (u.endsWith("/takeover/confirm")) {
        return new Response(JSON.stringify({ error: "This review has expired. Check it again.", code: "review-expired" }),
          { status: 409 });
      }
      return new Response(JSON.stringify(u.endsWith("/takeover/review")
        ? { dryRun: "", script: "", routerBackup: "aw-before-20260904-101500", phrase: "take over" } : st),
        { status: 200 });
    }
    if (u.endsWith("/intent/choices")) return new Response(JSON.stringify(CHOICES), { status: 200 });
    if (u.includes("/takeover")) return new Response(JSON.stringify(st), { status: 200 });
    return new Response(JSON.stringify({}), { status: 404 });
  }));
}

test.each([
  { press: "Set up my router", state: "reviewed", heading: "Ready to set up your router",
    refused: "/takeover/confirm", id: "rev-pw" },
  { press: "Check it again", state: "reviewed", heading: "Ready to set up your router",
    refused: "/takeover/review", id: "rev-pw" },
  { press: "Continue", state: "configured", heading: "Your network", refused: "/takeover/review", id: "net-pw" },
])("a press refused for the admin password brings its field up on the same step: $press",
  async ({ press, state, heading, refused, id }) => {
    refusedForThePassword(state, refused);
    show();
    const card = (await screen.findByRole("heading", { name: heading })).closest(".aw-card") as HTMLElement;
    expect(within(card).queryByLabelText("Router admin password")).not.toBeInTheDocument();
    if (state === "reviewed") {
      await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "take over");
      await userEvent.click(within(card).getByRole("button", { name: "Set up my router" }));
      if (press === "Check it again") await userEvent.click(await within(card).findByRole("button", { name: press }));
    } else {
      await waitFor(() => expect(within(card).getByLabelText("Wi-Fi name")).toHaveValue("Amberwall"));
      await userEvent.click(within(card).getByRole("button", { name: press }));
    }
    const field = await within(card).findByLabelText("Router admin password");
    expect(field).toHaveAttribute("id", id);
    expect(within(card).getByText(restartedSentence)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: heading })).toBeInTheDocument();
  });

// An out-of-date look (Any MikroTik spec D5): the sentence stands on
// whichever step the wizard lands on, and Check again is "Stop setting up"
// — the DELETE, the tidy-up, and back to sign-in, because signing in again
// is the only way forward.
test("an out-of-date look says so and Check again returns to sign-in", async () => {
  mockTakeover({ active: true, state: "preflight", step: "preflight", facts: preflight,
    intent: maskedYaml, messages: [{ step: "preflight", status: "ok" }], needsPassword: false,
    factsOutOfDate: true });
  show();
  const said = await screen.findByText(/has been updated since it looked at this router/);
  await waitFor(() => expect(said).toHaveFocus());
  await userEvent.click(screen.getByRole("button", { name: "Check again" }));
  await screen.findByLabelText("Router address");
  expect(fetchMethods()).toContain("DELETE /api/v1/takeover");
});

test("progress follows the live stream and explains the offline gap while it happens", async () => {
  mockTakeover({ active: true, state: "running", step: "reset", facts: preflight, intent: intentYaml,
    messages: [{ step: "reset", status: "ok", message: "the router is restarting" }], needsPassword: false });
  const { stream } = show();
  expect(await screen.findByText("Clearing the router")).toBeInTheDocument();
  act(() => stream.emit("takeover",
    { step: "wait", status: "running", message: "this takes about a minute" }));
  expect(await screen.findByText("Waiting for the router to come back")).toBeInTheDocument();
  expect(screen.getByText(/your phone will drop off the old Wi-Fi/)).toBeInTheDocument();
  act(() => stream.emit("takeover", { step: "verify", status: "ok" }));
  expect(await screen.findByText("Checking everything works")).toBeInTheDocument();
});

// The phone's aside is the wait's alone. At every other step of a running
// set-up, before the wait and after it, the card says nothing about a phone
// dropping off the old Wi-Fi.
test.each([
  { step: "preflight", shows: false }, { step: "snapshot", shows: false }, { step: "render", shows: false },
  { step: "reset", shows: false }, { step: "wait", shows: true }, { step: "verify", shows: false },
  { step: "cleanup", shows: false }, { step: "record", shows: false }, { step: "audit", shows: false },
])("the running set-up says the phone will drop off only while it waits: $step", async ({ step, shows }) => {
  mockTakeover({ active: true, state: "running", step: "reset", facts: preflight, intent: intentYaml,
    messages: [{ step: "reset", status: "ok", message: "the router is restarting" }], needsPassword: false });
  const { stream } = show();
  expect(await screen.findByText("Clearing the router")).toBeInTheDocument();
  act(() => stream.emit("takeover", { step, status: "running", message: `now at ${step}` }));
  expect(await screen.findByText(`now at ${step}`)).toBeInTheDocument();
  expect(screen.queryAllByText(/your phone will drop off the old Wi-Fi/)).toHaveLength(shows ? 1 : 0);
});

// P11: one SSE stream serves the whole daemon. A
// second browser tab that starts a fresh set-up publishes on it too, and its
// steps used to be drawn as this tab's own progress.
test("progress for another tab's job is ignored, and this tab's own still lands", async () => {
  mockTakeover({ id: 7, active: true, state: "running", step: "reset", facts: preflight, intent: intentYaml,
    messages: [{ jobId: 7, step: "reset", status: "ok", message: "the router is restarting" }],
    needsPassword: false });
  const { stream } = show();
  expect(await screen.findByText("Clearing the router")).toBeInTheDocument();
  // The GET has landed, but the passive effect that copies status.id into
  // jobRef may not have flushed when findBy resolves on the
  // MutationObserver — and the handler then rightly drops an event for a
  // job this tab has not registered (it failed once in nine full runs).
  // Flush effects before emitting so the own-job event cannot be lost.
  await act(async () => {});
  act(() => stream.emit("takeover",
    { jobId: 8, step: "verify", status: "running", message: "checking the Wi-Fi came back" }));
  expect(screen.queryByText("checking the Wi-Fi came back")).not.toBeInTheDocument();
  act(() => stream.emit("takeover",
    { jobId: 7, step: "wait", status: "running", message: "this takes about a minute" }));
  expect(await screen.findByText("this takes about a minute")).toBeInTheDocument();
});

// P11, and the half of the guard the first cut got wrong: a tab with no job of
// its own is following nothing, so another tab's job must not draw here — not
// even as a follow-up GET /takeover, whose answer would carry this tab off the
// sign-in screen and onto a job it never started.
test("a tab with no job of its own ignores another job's progress", async () => {
  mockTakeover({ active: false, state: "", step: "", messages: [], needsPassword: false });
  const { stream } = show();
  expect(await screen.findByRole("button", { name: "Look at my router" })).toBeInTheDocument();
  const before = fetchMethods().filter((m) => m === "GET /api/v1/takeover").length;
  act(() => stream.emit("takeover",
    { jobId: 7, step: "reset", status: "ok", message: "the router is restarting" }));
  expect(screen.getByRole("heading", { name: "Set up a router from scratch" })).toBeInTheDocument();
  expect(screen.queryByText("Clearing the router")).not.toBeInTheDocument();
  expect(fetchMethods().filter((m) => m === "GET /api/v1/takeover")).toHaveLength(before);
});

test("done shows the new Wi-Fi details", async () => {
  // active: false is the real combination: Status.Active is !finished(), and
  // "done" is a finished state — the server deliberately still returns the
  // job so a reload lands on this screen (review finding, Important 1). Its
  // passwords are masked, as in every answer after Start's (PW-72).
  mockTakeover({ active: false, state: "done", step: "audit", facts: preflight, intent: maskedYaml,
    messages: [{ step: "audit", status: "ok", message: "14 checks passed, 2 worth fixing, 1 need fixing" }],
    needsPassword: false });
  const { container } = show();
  expect(await screen.findByRole("heading", { name: "Your router is ready" })).toBeInTheDocument();
  // Scoped to the <dl> (fix round 1, Important 3): each network's QR/reveal
  // entry now names itself with a <figcaption>{s.name}</figcaption> too, so
  // an unscoped getByText("Amberwall") matches twice.
  const dl = container.querySelector("dl") as HTMLElement;
  expect(within(dl).getByText("Amberwall")).toBeInTheDocument();
  expect(within(dl).getByText("Amberwall Guest")).toBeInTheDocument();
});

// Fix round 2, ruling R48: the done step's own security card used to read
// only from its own GET /audit — a "Check now" click, or a post-apply audit
// running elsewhere, never reached it because openStream here never wired
// onAudit, unlike Maintain.tsx.
test("the done step's security card updates from the audit SSE event", async () => {
  const report = {
    checkedAt: "2026-09-04T10:00:00Z", pass: 14, warn: 2, fail: 1,
    items: [{ id: "admin-disabled", title: "The router's built-in admin account is switched off",
      level: "pass", reason: "", fixKind: "none" }],
  };
  mockTakeover(doneStatus, { onGet: (u) => (u.includes("/audit") ? report : undefined) });
  const { stream } = show();
  expect(await screen.findByRole("heading", { name: "Is my router secure?" })).toBeInTheDocument();
  act(() => {
    stream.emit("audit", { ...report, fail: 0, pass: 15 });
  });
  expect(await screen.findByText("Nothing needs fixing, 2 worth fixing, 15 fine")).toBeInTheDocument();
});

// P5's Important item: the done step's security card was given no
// applyEpoch/applyError, and openStream here wired only onTakeover/onAudit —
// so AuditCard's terminal-apply effect returned early and a maintenance-kind
// outcome could only ever be cleared by a fresh report. A guarded apply that
// aborts never produces one (the manager runs the audit only when the apply
// succeeded), so "Amberwall is fixing this now." stayed on the card for ever,
// with no error and no way to try again.
test("a maintenance fix that fails on the done step restores the Fix button and says why", async () => {
  const report = {
    checkedAt: "2026-09-04T10:00:00Z", pass: 14, warn: 2, fail: 1,
    items: [{ id: "syslog-arriving", title: "The router is telling Amberwall what it is doing",
      level: "warn", reason: "Nothing has arrived from the router in the last 24 hours.",
      fixKind: "maintenance" }],
  };
  mockTakeover(doneStatus, {
    onGet: (u) => (u.includes("/audit") ? report : undefined),
    onPost: (u) => (u.includes("/audit/fix/") ? { kind: "maintenance", started: true } : {}),
  });
  const { stream } = show();
  const row = (await screen.findByText(/Nothing has arrived from the router/)).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Fix this" }));
  expect(await screen.findByText(/Amberwall is fixing this now/)).toBeInTheDocument();

  // The apply the fix started aborts. Nothing else will ever tell this card:
  // no fresh audit is run for an apply that did not commit.
  act(() => {
    stream.emit("apply", { phase: "aborted", message: "the router did not answer" });
  });
  await waitFor(() => expect(screen.queryByText(/Amberwall is fixing this now/)).not.toBeInTheDocument());
  await saysWithDetails({ error: "The fix did not work.", detail: "the router did not answer" }, row);
  saysOnlyInDetails(row, "the router did not answer");
  expect(within(row).getByRole("button", { name: "Fix this" })).not.toHaveAttribute("aria-disabled");
});

// The card is the only place on the done step that says what became of a
// fix, so a failed apply's own sentence reaches it with the error and shows
// in the open.
const stillHeld = "The router was still undoing a change that didn't go through, so Amberwall changed nothing. " +
  "Try again in a few minutes.";
test("a maintenance fix that fails on the done step says the server's own words", async () => {
  const report = {
    checkedAt: "2026-09-04T10:00:00Z", pass: 14, warn: 2, fail: 1,
    items: [{ id: "syslog-arriving", title: "The router is telling Amberwall what it is doing",
      level: "warn", reason: "Nothing has arrived from the router in the last 24 hours.",
      fixKind: "maintenance" }],
  };
  mockTakeover(doneStatus, {
    onGet: (u) => (u.includes("/audit") ? report : undefined),
    onPost: (u) => (u.includes("/audit/fix/") ? { kind: "maintenance", started: true } : {}),
  });
  const { stream } = show();
  const row = (await screen.findByText(/Nothing has arrived from the router/)).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Fix this" }));
  expect(await screen.findByText(/Amberwall is fixing this now/)).toBeInTheDocument();

  act(() => {
    stream.emit("apply", { phase: "failed", message: stillHeld, words: stillHeld, outcome: "not-started" });
  });
  expect((await within(row).findByRole("alert")).textContent).toBe(`The fix did not work. ${stillHeld}`);
  expect(within(row).queryByText("Technical details")).not.toBeInTheDocument();
});

// Wave D review, item 4: the done step's apply-kind "Fix this" parks a
// draft (audit_fix answers kind "apply" with one) and Takeover's onChanged
// must tell the count — the tray and the desktop review button stay hidden
// until the next navigation otherwise. (The Maintain half of this wiring is
// pinned in web/e2e/pending-tray.spec.ts.) This pin holds the take-over
// half at the unit layer, through the real PendingCountProvider: the
// refresh is the /draft/preview read that lands right after the fix, on
// the same screen, with no navigation.
test("an apply-kind fix from the done step tells the count", async () => {
  const report = {
    checkedAt: "2026-09-04T10:00:00Z", pass: 14, warn: 2, fail: 1,
    items: [{ id: "services-restricted", title: "Only the services you need are switched on, and only from your network",
      level: "fail", reason: "telnet is switched on and reachable from anywhere",
      fixKind: "apply" }],
  };
  let previews = 0;
  mockTakeover(doneStatus, {
    onGet: (u) => {
      if (u.includes("/audit")) return report;
      return undefined;
    },
    onPost: (u) => {
      // The count's read is a POST /draft/preview (failed-reads.test.ts's
      // header explains why the tray's read is a POST).
      if (u.includes("/draft/preview")) {
        previews += 1;
        return { opCount: 1, lines: [], ops: [], changes: [], findings: [],
          guard: "safe-mode", guardText: "Protected by safe mode.", liveHash: "abc", drift: [] };
      }
      return u.includes("/audit/fix/") ? { kind: "apply" } : {};
    },
  });
  render(<MemoryRouter><PendingCountProvider><Takeover /></PendingCountProvider></MemoryRouter>);
  const row = (await screen.findByText(/telnet is switched on/)).closest("li") as HTMLElement;
  // The provider's own mount read is in the count by the time the audit's
  // rows are on screen — onGet counts requests, not answers.
  const previewsAtArrival = previews;
  await userEvent.click(within(row).getByRole("button", { name: "Fix this" }));
  expect(await within(row).findByText(/This is ready to review on/)).toBeInTheDocument();
  expect(previews, "the fix's refresh must re-read the preview exactly once").toBe(previewsAtArrival + 1);
});

// A change the server parks as the set-up finishes: the one that adds the
// old internet port back, once it sees the internet on the new port, and the
// one that moves the fixed address of the computer running Amberwall with
// it, when that computer came back at another address or with another
// hardware address. The done step offers whichever is waiting with the tray,
// so it says a change is waiting whenever one is. The note about the old
// port shows only beside a change that is waiting, so it never promises one
// the server did not park, and only when the cable was found in a port other
// than the internet's. The count's first read, on the shell's mount, is
// answered before the change was parked: the done step reads it again. The
// note says the cable was in the old port unless the router said that port
// had no link when it was read: then no cable was in it, and the note says
// why it was kept off the networks instead.
const cableWasInIt = "ether1 isn't on any network yet, because your internet cable was in it during the set-up. "
  + "To use ether1 for your devices, review and apply the change that is waiting.";
test.each([
  { name: "a waiting change after another pick shows the note and the tray", found: "ether1", named: true, count: 1, shown: true },
  { name: "no change waiting shows neither", found: "ether1", named: true, count: 0, shown: false },
  { name: "the internet left in the cable's port shows the tray alone", found: "ether3", named: true, count: 1, shown: false },
  { name: "settings that name no internet port show the tray alone", found: "ether1", named: false, count: 1, shown: false },
  { name: "a cable in the old port when the router was read says so", found: "ether1", named: true, count: 1, shown: true,
    links: { ether1: true, ether2: true } },
  { name: "no cable in the old port when the router was read says its old settings used it", found: "ether1", named: true,
    count: 1, shown: true, state: "configured", links: { ether1: false, ether2: true },
    note: "ether1 isn't on any network yet, because the router's old settings used it for the internet. "
      + "To use ether1 for your devices, review and apply the change that is waiting." },
])("a change parked as the set-up finished is offered: $name", async ({ found, named, count, shown, state, links, note: said }) => {
  const note = said ?? cableWasInIt;
  let previews = 0;
  // movedDoc names ether3 for the internet; maskedYaml has no wan block.
  const intent = named ? movedDoc().replace(/passphrase: [^,}\n]+/g, "passphrase: ••••••••") : maskedYaml;
  mockTakeover({ ...doneStatus, intent, facts: { ...preflight, internet: { port: found, state: state ?? "connected" }, links } }, {
    onPost: (u) => {
      if (!u.includes("/draft/preview")) return {};
      previews += 1;
      return { opCount: previews === 1 ? 0 : count, lines: [], ops: [], changes: [], findings: [],
        guard: "safe-mode", guardText: "Protected by safe mode.", liveHash: "abc", drift: [] };
    },
  });
  render(<MemoryRouter><PendingCountProvider><Takeover /><PendingReviewButton /></PendingCountProvider></MemoryRouter>);
  await screen.findByRole("heading", { name: "Your router is ready" });
  if (count > 0) {
    expect(await screen.findByText("1 change is waiting")).toBeInTheDocument();
  } else {
    expect(screen.queryByText(/is waiting/)).toBeNull();
  }
  if (shown) {
    expect(screen.getByText(note)).toBeInTheDocument();
  } else {
    expect(screen.queryByText(/isn't on any network yet/)).toBeNull();
  }
});

// ── Task 17: the done step's QR codes and downloads ─────────────────────

test("done shows a QR code per Wi-Fi network", async () => {
  // The codes are drawn from the passwords this tab holds in clear. A tab
  // that lands here holds no copy of its own and reads status.intent, which
  // the server masks (the next test), so the passwords in clear stand in for
  // the copy that a tab which ran the set-up holds (PW-72).
  mockTakeover({ ...doneStatus, intent: intentYaml });
  show();
  const imgs = await screen.findAllByAltText(/Scan this to join/);
  expect(imgs).toHaveLength(2);
});

test("after a reload the done step offers a confirmed reveal instead of a code", async () => {
  // GET /takeover masks passphrases, so a wizard reopened on another device
  // has nothing to draw from. The router is managed by now, so the fallback is
  // the same confirmed reveal Show RouterOS uses. doneStatus is masked as the
  // server masks it (maskedYaml says how the mask must parse). The old
  // assertion here passed only by racing the async draw.
  mockTakeover(doneStatus,
    { onGet: (u) => (u.includes("/network/ssids/home/share")
      ? { key: "home", name: "Amberwall", security: "wpa2-wpa3", hidden: false,
          passphrase: "amber-cedar-harbour-maple-42", revealed: true }
      : undefined) });
  const { container } = show();
  expect(await screen.findByRole("heading", { name: "Your router is ready" })).toBeInTheDocument();
  expect(screen.queryByAltText(/Scan this to join/)).not.toBeInTheDocument();
  // Each network names itself (ruling R33): a <figcaption> and an
  // aria-label, visible text staying exactly "Show password" — so the
  // button query is a pattern, not the old exact visible text (fix round 1,
  // Important 3).
  expect(container.querySelectorAll("figcaption")).toHaveLength(2);
  const buttons = screen.getAllByRole("button", { name: /Show password/ });
  expect(buttons).toHaveLength(2);
  expect(buttons[0]).toHaveAttribute("aria-label", "Show password for Amberwall");
  expect(buttons[1]).toHaveAttribute("aria-label", "Show password for Amberwall Guest");
  // The ask is the house dialog, word for word as Network's share card shows
  // it, and a decline sends nothing (asserted on the wire, not the screen).
  await userEvent.click(buttons[0]);
  const dialog = screen.getByRole("alertdialog", { name: "Share Amberwall's password?" });
  expect(dialog).toHaveTextContent(
    "This shows this Wi-Fi network's password on screen as a code anyone nearby could photograph, " +
      "and records that you did. Continue?",
  );
  expect(fetchCalls().some((c) => c.includes("share?reveal=1"))).toBe(false);
  await userEvent.click(screen.getByRole("button", { name: "Not now" }));
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(fetchCalls().some((c) => c.includes("share?reveal=1"))).toBe(false);
  await userEvent.click(buttons[0]);
  await userEvent.click(screen.getByRole("button", { name: "Show the code" }));
  const img = await screen.findByAltText("Scan this to join Amberwall");
  // The landing: the swap that replaces the "Show password" button must
  // leave the household reading the code, not on <body>. Identity, not
  // containment — <body> contains the img too. A waitFor, not a bet: findBy
  // can resolve on the MutationObserver before the FocusOnMount effect that
  // moves focus has flushed, and a synchronous assertion of the same landing
  // failed once in nine full runs.
  await waitFor(() => expect(document.activeElement).toBe(img.closest("p")));
});

test("the before-Amberwall downloads are offered with a warning about what is in them", async () => {
  mockTakeover(doneStatus);
  show();
  expect(await screen.findByRole("link", { name: "Download the full backup" }))
    .toHaveAttribute("href", "/api/v1/takeover/snapshot/backup?reveal=1&job=7");
  expect(screen.getByText(/contain your old Wi-Fi passwords/)).toBeInTheDocument();
});

// Launch-safety spec T12: the backup the take-over left on the router is
// locked with a password the server keeps, and the card says where to get it,
// with the command as code.
test("the done screen says the backup is locked and which command prints its password", async () => {
  mockTakeover({ ...doneStatus, backupLocked: true });
  show();
  const heading = await screen.findByRole("heading", { name: "What your router had before" });
  const card = heading.closest("section") as HTMLElement;
  const said = Array.from(card.querySelectorAll("p"), (p) => p.textContent);
  expect(said).toContain("The backup file is locked with a password Amberwall made. docker exec amberwall /amberwalld router credentials prints it.");
  expect(Array.from(card.querySelectorAll("p code"), (c) => c.textContent)).toEqual(["docker exec amberwall /amberwalld router credentials"]);
});

// A take-over done before T12 left its backup unlocked, and the server holds
// no password for the command to print, so the card does not say it.
test("the done screen says nothing of a password when the backup is not locked", async () => {
  mockTakeover(doneStatus);
  show();
  const heading = await screen.findByRole("heading", { name: "What your router had before" });
  const card = heading.closest("section") as HTMLElement;
  expect(card).not.toHaveTextContent(/locked with a password/);
  expect(card.querySelectorAll("code")).toHaveLength(0);
});

// The download ConfirmLink starts is a detached anchor's .click() — so the
// spy sees exactly what a household's browser would navigate, while the
// link's own click (a dispatched event) never passes through the prototype
// and cannot self-capture. The same witness ConfirmLink.test.tsx uses:
// assert what is started and what is sent, never what is shown.
function downloadSpy() {
  const started: { href: string; download: string | null }[] = [];
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    started.push({ href: this.getAttribute("href") ?? "", download: this.getAttribute("download") });
  });
  return started;
}

// Fix round 1, minor 7, now on the library (Task 13's ConfirmLink): the href
// already carries ?reveal=1, so the confirmation must REPLACE the navigation,
// never ride beside one — the click's default is always cancelled, the ask is
// the house dialog, and the download starts only from its confirm, as a save
// (the download attribute is what makes the browser save instead of open).
test("the before-Amberwall downloads confirm before leaving the page, and declining starts nothing", async () => {
  mockTakeover(doneStatus);
  show();
  const started = downloadSpy();
  const link = await screen.findByRole("link", { name: "Download the full backup" });
  expect(link).toHaveAttribute("href", "/api/v1/takeover/snapshot/backup?reveal=1&job=7");
  // false: the event's default was prevented — a dialog cannot guard a
  // download that has already started, so the ask replaces the navigation.
  expect(fireEvent.click(link)).toBe(false);
  const dialog = screen.getByRole("alertdialog", { name: "Save a copy of the old settings?" });
  expect(dialog).toHaveTextContent(
    "This downloads a copy of your router's old settings, including its old passwords, and records that you did.",
  );
  expect(started).toHaveLength(0);
  await userEvent.click(screen.getByRole("button", { name: "Not now" }));
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(started).toHaveLength(0);
  // Confirming starts the download itself, carrying the href and the bare
  // download attribute (no filename — the suggestion stays the server's).
  fireEvent.click(link);
  await userEvent.click(await screen.findByRole("button", { name: "Download it" }));
  expect(started).toHaveLength(1);
  expect(started[0].href).toBe("/api/v1/takeover/snapshot/backup?reveal=1&job=7");
  expect(started[0].download).toBe("");
});

// Fix round 1, minor 8: the drawing effect used to replace `codes`
// wholesale, so any later run of it (status refreshed, say) erased a code
// drawSharedCode had already obtained for a network the effect itself has
// nothing to draw from. status.intent differs by one trailing byte between
// the two /takeover fetches below (deliberately: two JS strings with
// identical content are === to each other, so a content-identical refetch
// would never even retrigger the effect, and this test would pass by
// accident regardless of the bug) — the same masked guest passphrase either
// way, so the only thing the second fetch's own re-draw can legitimately
// produce is home's code again.
test("a code obtained through a confirmed reveal survives the drawing effect running again", async () => {
  const maskedGuestIntent = intentYaml.replace("velvet-orchid-pebble-yarrow-17", "••••••••");
  let takeoverCalls = 0;
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method && init.method !== "GET") return new Response(JSON.stringify({}), { status: 200 });
    if (u.includes("/network/ssids/guest/share")) {
      return new Response(JSON.stringify({ key: "guest", name: "Amberwall Guest", security: "wpa2",
        hidden: false, passphrase: "velvet-orchid-pebble-yarrow-17", revealed: true }), { status: 200 });
    }
    if (u.includes("/takeover")) {
      takeoverCalls++;
      const intent = takeoverCalls === 1 ? maskedGuestIntent : maskedGuestIntent + " ";
      return new Response(JSON.stringify({ ...doneStatus, intent }), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 404 });
  }));
  const { stream } = show();
  expect(await screen.findByAltText("Scan this to join Amberwall")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: /Show password for Amberwall Guest/ }));
  // The reveal answers only from the dialog's confirm.
  await userEvent.click(await screen.findByRole("button", { name: "Show the code" }));
  expect(await screen.findByAltText("Scan this to join Amberwall Guest")).toBeInTheDocument();
  act(() => stream.emit("takeover", { step: "audit", status: "ok" }));
  await waitFor(() => expect(takeoverCalls).toBeGreaterThan(1));
  expect(await screen.findByAltText("Scan this to join Amberwall")).toBeInTheDocument();
  expect(await screen.findByAltText("Scan this to join Amberwall Guest")).toBeInTheDocument();
});

// ── T6: "If you ever lose Amberwall" (launch-safety spec) ───────────────

// The password the take-over set on the router's built-in admin account
// opens nothing while that account stays switched off, so the done screen
// neither shows it nor offers to: no button, not the old card, and no
// request for it.
test("the done screen offers no admin password", async () => {
  mockTakeover(doneStatus);
  show();
  expect(await screen.findByRole("heading", { name: "Your router is ready" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Show the password" })).not.toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: "Keep this somewhere safe" })).not.toBeInTheDocument();
  expect(fetchCalls().filter((c) => c.includes("admin-password"))).toEqual([]);
});

// The README's backup command, byte for byte (README.md, docs/guide.md): the
// file is named for the date and time, so a new backup never replaces an older
// one.
const BACKUP_COMMAND = "docker compose exec -T amberwall /amberwalld backup > amberwall-backup-$(date +%F-%H%M%S).tar";

// The card in its place, word for word, and the backup command alone in a
// <pre><code> block, so it can be selected whole.
test("the done screen says what to do if Amberwall is lost, and gives the backup command whole", async () => {
  mockTakeover(doneStatus);
  show();
  const heading = await screen.findByRole("heading", { name: "If you ever lose Amberwall" });
  const card = heading.closest("section") as HTMLElement;
  expect(Array.from(card.children, (e) => [e.tagName, e.textContent])).toEqual([
    ["H2", "If you ever lose Amberwall"],
    ["P", "Your router now answers only to Amberwall. Its built-in admin account is switched off, so there is no router password to write down."],
    ["P", "Keep a copy of Amberwall's data, so you can get back in if the computer running Amberwall fails. On that computer, run:"],
    ["PRE", BACKUP_COMMAND],
    ["P", "Keep the file away from that computer, and treat it like a password. The guide's \"Backing up and restoring\" section has the details."],
    ["P", "With a copy, a new Amberwall picks up where this one left off. Without one, hold the router's reset button to clear it, then set it up again with Amberwall. Your settings are lost, but the router is not."],
  ]);
  const pre = card.querySelector("pre") as HTMLElement;
  expect(Array.from(pre.childNodes, (n) => [n.nodeName, n.textContent])).toEqual([
    ["CODE", BACKUP_COMMAND],
  ]);
  // Words and the command, nothing to follow or press: the command is written
  // in where a link to the guide would have been, because the guide may move.
  expect(card.querySelectorAll("a, button")).toHaveLength(0);
  // The command the README gives, so a household copying from either place
  // runs the same thing.
  const readme = readFileSync(join(process.cwd(), "..", "README.md"), "utf8");
  expect(readme.split("\n").map((l) => l.trim())).toContain(BACKUP_COMMAND);
});

// ── Review round 1 ──────────────────────────────────────────────────────

// Critical: the generated Wi-Fi passwords must be legible on this step, or a
// household finishes the take-over unable to join its own network.
test("your network shows the generated Wi-Fi passwords in clear text, not masked", async () => {
  mockTakeover({ active: true, state: "preflight", step: "preflight", facts: preflight,
    intent: intentYaml, messages: [], needsPassword: false });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  const pw = screen.getByLabelText("Wi-Fi password");
  expect(pw).toHaveAttribute("type", "text");
  expect(pw).toHaveValue("amber-cedar-harbour-maple-42");
  const gpw = screen.getByLabelText("Guest Wi-Fi password");
  expect(gpw).toHaveAttribute("type", "text");
  expect(gpw).toHaveValue("velvet-orchid-pebble-yarrow-17");
});

// A reloaded, masked passphrase must still read as a placeholder — visible
// dots, not blank, not a real password — never a type="password" field
// pretending it holds something it does not.
test("after a reload, a masked Wi-Fi password still reads as a placeholder, not a real password", async () => {
  const maskedIntent = intentYaml.replace("amber-cedar-harbour-maple-42", "••••••••");
  mockTakeover({ active: true, state: "configured", step: "preflight", facts: preflight,
    intent: maskedIntent, messages: [], needsPassword: false });
  show();
  // The field is seeded by an effect (it mounts straight into "configured",
  // skipping the found step's own Continue), so the assertion itself must be
  // inside waitFor — findByLabelText alone only waits for the element to
  // exist, not for its value, and resolves as soon as the (still-blank)
  // input first renders.
  await waitFor(() => expect(screen.getByLabelText("Wi-Fi password")).toHaveValue("••••••••"));
  expect(screen.getByLabelText("Wi-Fi password")).toHaveAttribute("type", "text");
});

// Important 2: a reload straight into "configured" never ran the found
// step's Continue handler, so the fields — and the working `intent` text
// Continue serialises back from — must not be left blank (which would PUT
// an empty document).
test("a reload straight into the network step seeds the form so Continue never sends an empty document", async () => {
  const posted: string[] = [];
  mockTakeover({ active: true, state: "configured", step: "preflight", facts: preflight,
    intent: intentYaml, messages: [], needsPassword: false },
    { onPost: (u, b) => { posted.push(u + " " + b); return { active: true, state: "configured", step: "preflight", facts: preflight, intent: intentYaml, messages: [], needsPassword: false }; } });
  show();
  // Same reasoning as the masked-placeholder test above: the field is
  // seeded by an effect, so the wait must be on the value, not just on the
  // element's existence.
  await waitFor(() => expect(screen.getByLabelText("Wi-Fi name")).toHaveValue("Amberwall"));
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(posted.some((p) => p.includes("/takeover/intent") && p.includes("schemaVersion"))).toBe(true));
});

// Important 3: a failed initial load must not leave the screen stuck on
// "Loading…" with the error swallowed — it must be shown, with a way back.
test("a failed initial load shows the error with a way to try again, not a stuck loading screen", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  let attempt = 0;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method && init.method !== "GET") return new Response(JSON.stringify({}), { status: 200 });
    if (u.includes("/takeover")) {
      attempt++;
      if (attempt === 1) return new Response(JSON.stringify({ error: "router unreachable" }), { status: 502 });
      return new Response(JSON.stringify({ active: false, state: "", step: "", messages: [], needsPassword: false }), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 404 });
  }));
  show();
  expect(await screen.findByRole("alert")).toHaveTextContent("router unreachable");
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("heading", { name: "Set up a router from scratch" })).toBeInTheDocument();
});

// Important 1: phaseOf must key "no job" off an empty state, not `active` —
// Status.Active is !finished(), so a finished job is deliberately returned
// with active: false, and each of the four finished states must still be
// reachable rather than bounced back to "signin".
describe("phaseOf", () => {
  const base = { id: 0, step: "", startedAt: "", messages: [], needsPassword: false };

  test("no job at all", () => {
    expect(phaseOf(null, false)).toBe("signin");
    expect(phaseOf({ ...base, active: false, state: "" } as TakeoverStatus, false)).toBe("signin");
  });

  test("preflight: found unless the wizard has locally moved past it", () => {
    const st = { ...base, active: true, state: "preflight" } as TakeoverStatus;
    expect(phaseOf(st, false)).toBe("found");
    expect(phaseOf(st, true)).toBe("network");
  });

  test("configured is always network", () => {
    expect(phaseOf({ ...base, active: true, state: "configured" } as TakeoverStatus, false)).toBe("network");
  });

  test("reviewed is review", () => {
    expect(phaseOf({ ...base, active: true, state: "reviewed" } as TakeoverStatus, false)).toBe("review");
  });

  test("running is running", () => {
    expect(phaseOf({ ...base, active: true, state: "running" } as TakeoverStatus, false)).toBe("running");
  });

  test("done: a finished job, returned with active: false", () => {
    expect(phaseOf({ ...base, active: false, state: "done" } as TakeoverStatus, false)).toBe("done");
  });

  test("failed: a finished job, returned with active: false", () => {
    expect(phaseOf({ ...base, active: false, state: "failed" } as TakeoverStatus, false)).toBe("failed");
  });

  test("restored: a finished job, returned with active: false", () => {
    expect(phaseOf({ ...base, active: false, state: "restored" } as TakeoverStatus, false)).toBe("failed");
  });

  // Ruling R25: "abandoned" is the user's own click on this same screen
  // (spec §5 has no separate abandoned screen), so it is a fresh start,
  // not the failure step.
  test("abandoned: a finished job, returned with active: false", () => {
    expect(phaseOf({ ...base, active: false, state: "abandoned" } as TakeoverStatus, false)).toBe("signin");
  });
});

// ── Focus across phase transitions ──────────────────────────────────────
// The wizard moves between phases by unmounting one screen and mounting the
// next — the exact shape that dropped focus to <body> on VPN (Task 10) and
// on Maintain's force-apply (Task 13). Every phase carries its own landing
// spot, and exactly one thing takes the focus per phase change: the new
// step's heading (StepHeading, PeerQR's inert-focusable-heading contract),
// or the phase's outcome slot (FocusOnMount) where the outcome — not the
// step name — is what the household needs to hear.

test("the first step's heading takes the focus when the wizard opens", async () => {
  mockTakeover({ active: false, state: "", step: "", messages: [], needsPassword: false });
  show();
  const heading = await screen.findByRole("heading", { name: "Set up a router from scratch" });
  await waitFor(() => expect(document.activeElement).toBe(heading));
});

test("the network step's heading takes the focus when the wizard moves on to it", async () => {
  mockTakeover({ active: true, state: "preflight", step: "preflight", facts: preflight,
    intent: intentYaml, messages: [{ step: "preflight", status: "ok" }], needsPassword: false });
  show();
  // The Continue control the focus was on unmounts with the found step; the
  // new step's heading is where the household's place now is.
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  const heading = await screen.findByRole("heading", { name: "Your network" });
  await waitFor(() => expect(document.activeElement).toBe(heading));
});

test("the review step's heading takes the focus when the wizard reaches it", async () => {
  await showReview();
  const heading = screen.getByRole("heading", { name: "Ready to set up your router" });
  await waitFor(() => expect(document.activeElement).toBe(heading));
});

test("the live progress line takes the focus while the set-up runs", async () => {
  mockTakeover({ active: true, state: "running", step: "reset", facts: preflight, intent: intentYaml,
    messages: [{ step: "reset", status: "ok", message: "the router is restarting" }], needsPassword: false });
  show();
  await screen.findByText("Clearing the router");
  // The landing is the live line (Maintain's ApplyProgressLine shape), not
  // the step heading: the line is what changes, and role="status" is
  // implicitly aria-live="polite" for the updates that follow.
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("status")));
});

test("the done step's heading takes the focus when the set-up finishes", async () => {
  mockTakeover(doneStatus);
  show();
  const heading = await screen.findByRole("heading", { name: "Your router is ready" });
  await waitFor(() => expect(document.activeElement).toBe(heading));
});

test("the outcome sentence takes the focus after a failed take-over", async () => {
  mockTakeover({ active: true, state: "failed", step: "verify", classification: "partial",
    error: "failure: invalid private key (/interface/wireguard/add; line 134)",
    facts: preflight, messages: [{ step: "verify", status: "failed" }], needsPassword: false });
  show();
  const outcome = await screen.findByRole("alert");
  expect(outcome).toHaveTextContent(
    /only part of the new configuration took/,
  );
  // The control that started the take-over ("Set up my router") unmounted
  // with the review step; the outcome sentence is where the household's
  // place now is — never <body>.
  await waitFor(() => expect(document.activeElement).toBe(outcome));
});

test("the outcome sentence takes the focus after the router is put back", async () => {
  mockTakeover({ active: true, state: "restored", step: "reset", classification: "restored",
    facts: preflight, messages: [{ step: "reset", status: "ok", message: "Your router was put back the way it was." }],
    needsPassword: false });
  show();
  const outcome = await screen.findByRole("status");
  expect(outcome).toHaveTextContent(/Your router has the settings it had before/);
  await waitFor(() => expect(document.activeElement).toBe(outcome));
});

// ── Slice 3: the failure step (Task 15) ─────────────────────────────────

test("a partial failure names the failing line and offers both ways out", async () => {
  const posted: string[] = [];
  mockTakeover({ active: true, state: "failed", step: "verify", classification: "partial",
    error: "The router stopped part-way through: failure: invalid private key (/interface/wireguard/add; line 134)",
    facts: preflight, messages: [{ step: "verify", status: "failed" }], needsPassword: false },
    { onPost: (u, b) => { posted.push(u + " " + b); return { active: true, state: "restored", step: "reset", classification: "restored", messages: [], needsPassword: false }; } });
  show();
  expect(await screen.findByRole("heading", { name: "The set-up did not finish" })).toBeInTheDocument();
  expect(screen.getByText(/line 134/)).toBeInTheDocument();
  expect(screen.getByText(/invalid private key/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Put back what you had" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
  // The raw enum must not reach the screen.
  expect(screen.queryByText("partial")).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Put back what you had" }));
  await waitFor(() => expect(posted.some((p) => p.includes("/takeover/recover") && p.includes('"restore"'))).toBe(true));
});

// The live transition, not a fresh page-load into each classification: the
// household is sitting on the failed screen, presses "Put back what you
// had", and the classification flips under them — the exact re-render the
// outcome slot's key={c} remount exists for. The clicked button unmounts
// with the flip (canRestore goes false), so without the remount this is
// where focus would land on <body>.
test("putting the router back from the failed step announces the new outcome where the household is", async () => {
  const posted: string[] = [];
  let restored = false;
  mockTakeover({ active: true, state: "failed", step: "verify", classification: "partial",
    error: "The router stopped part-way through: failure: invalid private key (/interface/wireguard/add; line 134)",
    facts: preflight, messages: [{ step: "verify", status: "failed" }], needsPassword: false },
    {
      onPost: (u, b) => { posted.push(u + " " + b); restored = true; return {}; },
      onGet: (u) => (restored && u.includes("/takeover")
        ? { active: true, state: "restored", step: "reset", classification: "restored", facts: preflight,
            messages: [{ step: "reset", status: "ok", message: "Your router was put back the way it was." }],
            needsPassword: false }
        : undefined),
    });
  show();
  const failed = await screen.findByRole("alert");
  expect(failed).toHaveTextContent(/only part of the new configuration took/);
  await waitFor(() => expect(document.activeElement).toBe(failed));
  await userEvent.click(screen.getByRole("button", { name: "Put back what you had" }));
  await waitFor(() => expect(posted.some((p) => p.includes("/takeover/recover") && p.includes('"restore"'))).toBe(true));
  // The outcome slot remounts with the new classification (role flips
  // alert → status) and takes the focus the unmounted button lost.
  const outcome = await screen.findByRole("status");
  expect(outcome).toHaveTextContent(/Your router has the settings it had before/);
  await waitFor(() => expect(document.activeElement).toBe(outcome));
  // And the failure step's own way out is on offer.
  expect(screen.getByRole("button", { name: "Start again" })).toBeInTheDocument();
});

test("factory defaults asks for the admin password before trying again", async () => {
  const posted: string[] = [];
  mockTakeover({ active: true, state: "failed", step: "wait", classification: "factory-defaults",
    error: "The router was cleared but the new configuration never ran. Your old settings are still on the router as aw-before-20260904-101500.",
    facts: preflight, messages: [], needsPassword: true },
    { onPost: (u, b) => { posted.push(u + " " + b); return {}; } });
  show();
  expect(await screen.findByRole("heading", { name: "The router was cleared but not set up" })).toBeInTheDocument();
  expect(screen.getByText(/aw-before-20260904-101500/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Put back what you had" })).not.toBeInTheDocument();
  const pw = screen.getByLabelText("Router admin password");
  await userEvent.type(pw, "label-password");
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  await waitFor(() => expect(posted.some((p) => p.includes('"retry"') && p.includes("label-password"))).toBe(true));
});

test("unreachable shows the reset-button instructions and a check button", async () => {
  mockTakeover({ active: true, state: "failed", step: "wait", classification: "unreachable",
    error: "The router did not come back within 5m0s.", facts: preflight, messages: [], needsPassword: false });
  show();
  expect(await screen.findByRole("heading", { name: "The router has not come back" })).toBeInTheDocument();
  expect(screen.getByText(/hold the reset button/i)).toBeInTheDocument();
  expect(screen.getByText(/Netinstall/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Check again" })).toBeInTheDocument();
});

test("nothing-changed says so and offers only another try", async () => {
  mockTakeover({ active: true, state: "failed", step: "render", classification: "nothing-changed",
    error: "the router did not accept the new configuration", facts: preflight, messages: [], needsPassword: false });
  show();
  expect(await screen.findByRole("heading", { name: "Nothing on your router has changed" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Put back what you had" })).not.toBeInTheDocument();
});

// "Finish setting up" (launch-safety spec T1): a router that ran every line
// of its new settings, which Amberwall never finished checking. Finishing
// runs the checks again and resets nothing, so it leads, and putting the
// router back comes second; "Try again" is unchanged. The job keeps the
// words of what stopped it.
const uncheckedStatus = {
  active: false, state: "failed", step: "verify", classification: "unchecked",
  error: "the router has an internet address", facts: preflight, intent: maskedYaml,
  messages: [{ step: "verify", status: "failed" }], needsPassword: true,
};

test.each([
  { c: "unchecked", buttons: ["Finish setting up", "Put back what you had", "Try again", "Close this set-up"], primary: ["Finish setting up"] },
  { c: "partial", buttons: ["Put back what you had", "Try again", "Close this set-up"], primary: ["Put back what you had"] },
])("the failure step for $c offers its ways on in order, the first one primary", async ({ c, buttons, primary }) => {
  mockTakeover({ ...uncheckedStatus, classification: c });
  show();
  const card = (await screen.findByRole("alert")).closest(".aw-card") as HTMLElement;
  const offered = within(card).getAllByRole("button");
  expect(offered.map((b) => b.textContent)).toEqual(buttons);
  expect(offered.filter((b) => b.classList.contains("aw-btn-primary")).map((b) => b.textContent)).toEqual(primary);
});

test("a router set up but not checked says so, and Finish setting up runs the set-up on from the wait", async () => {
  const posted: string[] = [];
  let finishing = false;
  mockTakeover(uncheckedStatus, {
    onPost: (u, b) => { posted.push(u + " " + b); finishing = true; return {}; },
    onGet: (u) => (finishing && u.endsWith("/takeover")
      ? { active: true, state: "running", step: "wait", facts: preflight, intent: maskedYaml, messages: [], needsPassword: false }
      : undefined),
  });
  show();
  expect(await screen.findByRole("heading", { name: "Your router is set up, but Amberwall has not checked it yet" }))
    .toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent(
    "The router finished its new settings, but Amberwall couldn't finish checking them. " +
    "Finish setting up runs the checks again and saves the settings. Nothing is reset.");
  expect(screen.getByText("the router has an internet address")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Finish setting up" }));
  await waitFor(() => expect(posted.some((p) => p.includes("/takeover/recover") && p.includes('"action":"finish"'))).toBe(true));
  // The set-up runs on from the wait, and its live line takes the focus.
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("status")));
  expect(screen.getByRole("status")).toHaveTextContent("Waiting for the router to come back…");
});

// Ruling PW-50: a certificate the router did not vouch for is an outcome of
// its own. The server's sentence is the whole message, in plain words rather
// than as an error's text, and the only way on is another try: nothing about
// a setting, nothing that puts the router back, and no password field, since
// another try signs in with Amberwall's own key.
const notVouchedSentence =
  "Your router says it is using a different certificate from the one Amberwall was shown. " +
  "Something on your network may be answering in its place. Amberwall has stopped sending anything to it. " +
  "Try again once your network is back to normal.";

test("a certificate the router did not vouch for says Amberwall stopped, and offers only another try", async () => {
  const posted: string[] = [];
  mockTakeover({ active: true, state: "failed", step: "wait", classification: "not-vouched",
    error: notVouchedSentence, facts: preflight, messages: [{ step: "wait", status: "failed" }], needsPassword: false },
    { onPost: (u, b) => { posted.push(u + " " + b); return {}; } });
  show();
  expect(await screen.findByRole("heading", { name: "Amberwall stopped the set-up" })).toBeInTheDocument();
  const said = screen.getByText(notVouchedSentence);
  expect(said.closest("code")).toBeNull();
  expect(screen.getByRole("alert")).toContainElement(said);
  expect(screen.getByRole("main")).not.toHaveTextContent(/setting/i);
  expect(screen.queryByRole("button", { name: "Put back what you had" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Check again" })).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Router admin password")).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  await waitFor(() => expect(posted.some((p) => p.includes("/takeover/recover") && p.includes('"retry"'))).toBe(true));
});

// An unreachable router the reset cut off from the computer running
// Amberwall by design, as the status's cutOff says: the computer was on the
// Wi-Fi the reset replaced, the settings moved its network off its address,
// or another router on the internet cable uses the same range as the main
// network. The server's sentence says what to do, and it is the panel's own
// sentence, as not-vouched's is, not an error's text under the reset-button
// instructions. Any other job keeps the instructions, with its error as the
// technical line: among them a computer on the Wi-Fi whose settings name no
// network to join, and a cut-off job with no sentence to show.
const rejoinSentence =
  'Connect the computer running Amberwall to your new Wi-Fi network, "Amberwall", with the password you chose, ' +
  "then press Check again.";
const renumberedSentence =
  "The router may be fine: the computer running Amberwall still has its old address, 192.168.88.20, which isn't " +
  "on the router's new network. Unplug that computer's network cable for ten seconds, then plug it back in, so " +
  "that it gets a new address. Put the new address in .env as AW_BIND_ADDR, run docker compose up -d, and open " +
  "Amberwall at the new address. Then press Check again. If it still can't find the router, the guide's " +
  '"If the wizard stops" section has the next steps.';
const notHeard = "Amberwall has not heard from your router since it restarted.";

test.each([
  { job: "unreachable, on the router's Wi-Fi", c: "unreachable", host: wifiHost, cutOff: true, error: rejoinSentence,
    sentence: rejoinSentence, technical: null, reset: false },
  { job: "unreachable, wired", c: "unreachable", host: wiredHost, cutOff: false, error: "The router is still not answering.",
    sentence: notHeard, technical: "The router is still not answering.", reset: true },
  { job: "unreachable, wired, its network moved", c: "unreachable", host: wiredHost, cutOff: true, error: renumberedSentence,
    sentence: renumberedSentence, technical: null, reset: false },
  { job: "unreachable, on the router's Wi-Fi, nothing to join", c: "unreachable", host: wifiHost, cutOff: false,
    error: "The router is still not answering.", sentence: notHeard, technical: "The router is still not answering.", reset: true },
  { job: "unreachable, cut off, with no sentence", c: "unreachable", host: wiredHost, cutOff: true, error: undefined,
    sentence: notHeard, technical: null, reset: true },
  { job: "partial, on the router's Wi-Fi", c: "partial", host: wifiHost, cutOff: true,
    error: "The router stopped part-way through: bad line",
    sentence: "Your router was cleared and only part of the new configuration took.",
    technical: "The router stopped part-way through: bad line", reset: false },
])("the failure step's sentence for a job $job", async ({ c, host, cutOff, error, sentence, technical, reset }) => {
  mockTakeover({ active: false, state: "failed", step: "wait", classification: c, error, cutOff,
    facts: { ...preflight, host }, messages: [{ step: "wait", status: "failed" }], needsPassword: false });
  show();
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent(sentence);
  const card = alert.closest(".aw-card") as HTMLElement;
  expect(card.querySelector("code")?.textContent ?? null).toBe(technical);
  expect(card.textContent?.includes("reset button")).toBe(reset);
});

// R31 still holds: "Start again" must be an action, not a Link to /takeover —
// the failure step already renders at /takeover, so a Link there would never
// remount. It closes the set-up first (P3), so a reload after Start again
// stays at sign-in instead of showing the put-back card again.
test("restored confirms the router is back the way it was, and Start again really starts again", async () => {
  const posted: { url: string; body: string }[] = [];
  mockTakeover({ id: 7, active: true, state: "restored", step: "reset", classification: "restored",
    facts: preflight, messages: [{ step: "reset", status: "ok", message: "Your router was put back the way it was." }],
    needsPassword: false },
    { onPost: (u, b) => {
      posted.push({ url: u, body: b });
      return u.endsWith("/takeover/close") ? new Response(null, { status: 204 }) : {};
    } });
  show();
  expect(await screen.findByRole("heading", { name: "Your router is back the way it was" })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Start again" }));
  expect(await screen.findByRole("heading", { name: "Set up a router from scratch" })).toBeInTheDocument();
  expect(screen.getByLabelText("Router address")).toBeInTheDocument();
  // One request, the close: the wizard then resets itself to sign-in, naming
  // the set-up it was showing.
  expect(posted.map((p) => p.url)).toEqual(["/api/v1/takeover/close"]);
  expect(JSON.parse(posted[0].body)).toEqual({ jobId: 7 });
});

test("Start again still opens sign-in when the close answers 404", async () => {
  mockTakeover({ active: true, state: "restored", step: "reset", classification: "restored",
    facts: preflight, messages: [{ step: "reset", status: "ok", message: "Your router was put back the way it was." }],
    needsPassword: false },
    { onPost: (u) => (u.endsWith("/takeover/close")
      ? new Response(JSON.stringify({ error: "no set-up" }), { status: 404 })
      : {}) });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Start again" }));
  expect(await screen.findByRole("heading", { name: "Set up a router from scratch" })).toBeInTheDocument();
  expect(screen.getByLabelText("Router address")).toBeInTheDocument();
});

// ── P3: the failed card's way out, and its before-copy ─────────────────────

const failedUnreachable = {
  id: 7, active: true, state: "failed", step: "wait", classification: "unreachable",
  error: "The router is still not answering.", facts: preflight,
  messages: [{ step: "wait", status: "failed" }], needsPassword: false,
};

const copiedUnreachable = {
  ...failedUnreachable,
  messages: [{ step: "snapshot", status: "ok" }],
};

test("the failure step's buttons name the set-up they are for", async () => {
  const posted: { url: string; body: string }[] = [];
  mockTakeover(failedUnreachable, {
    onPost: (u, b) => { posted.push({ url: u, body: b }); return {}; },
  });
  show();
  expect(await screen.findByRole("heading", { name: "The router has not come back" })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Check again" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0].url).toBe("/api/v1/takeover/recover");
  expect(JSON.parse(posted[0].body)).toEqual({ jobId: 7, action: "check" });
});

test("a failed set-up can be closed, and the wizard opens on sign-in", async () => {
  let body = "";
  mockTakeover(failedUnreachable, {
    onPost: (u, b) => {
      if (u.endsWith("/takeover/close")) body = b;
      return u.endsWith("/takeover/close") ? new Response(null, { status: 204 }) : {};
    },
  });
  show();
  expect(await screen.findByRole("heading", { name: "The router has not come back" })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Close this set-up" }));
  expect(screen.getByRole("alertdialog", { name: "Close this set-up?" })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Close it" }));
  expect(await screen.findByRole("heading", { name: "Set up a router from scratch" })).toBeInTheDocument();
  expect(screen.getByLabelText("Router address")).toBeInTheDocument();
  expect(fetchMethods().filter((m) => m.startsWith("POST"))).toEqual(["POST /api/v1/takeover/close"]);
  expect(JSON.parse(body)).toEqual({ jobId: 7 });
});

// C14: two presses that land before React re-renders must post the close
// only once.
test("pressing Close it twice closes once", async () => {
  mockTakeover(failedUnreachable, {
    onPost: (u) => (u.endsWith("/takeover/close") ? new Response(null, { status: 204 }) : {}),
  });
  show();
  expect(await screen.findByRole("heading", { name: "The router has not come back" })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Close this set-up" }));
  const closeIt = screen.getByRole("button", { name: "Close it" });
  fireEvent.click(closeIt);
  fireEvent.click(closeIt);
  await waitFor(() => expect(screen.getByLabelText("Router address")).toBeInTheDocument());
  expect(screen.getByRole("heading", { name: "Set up a router from scratch" })).toBeInTheDocument();
  expect(fetchMethods().filter((m) => m.startsWith("POST"))).toEqual(["POST /api/v1/takeover/close"]);
});

test("closing a set-up that is already closed still opens sign-in", async () => {
  mockTakeover(failedUnreachable, {
    onPost: (u) => (u.endsWith("/takeover/close")
      ? new Response(JSON.stringify({ error: "no set-up" }), { status: 404 })
      : {}),
  });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Close this set-up" }));
  await userEvent.click(screen.getByRole("button", { name: "Close it" }));
  expect(await screen.findByRole("heading", { name: "Set up a router from scratch" })).toBeInTheDocument();
  expect(screen.getByLabelText("Router address")).toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("a close the server refuses keeps the card and says why", async () => {
  mockTakeover(failedUnreachable, {
    onPost: (u) => (u.endsWith("/takeover/close")
      ? new Response(JSON.stringify({ error: "that step cannot run yet" }), { status: 409 })
      : {}),
  });
  show();
  expect(await screen.findByRole("heading", { name: "The router has not come back" })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Close this set-up" }));
  await userEvent.click(screen.getByRole("button", { name: "Close it" }));
  const said = await screen.findByText("that step cannot run yet");
  expect(said).toHaveAttribute("role", "alert");
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "The router has not come back" })).toBeInTheDocument();
});

const jobChangedSentence =
  "Nothing was done, because this page was out of date: its set-up has been closed, or a new one has started, " +
  "perhaps in another window.";
const newerSetUp = { ...failedUnreachable, id: 8, step: "verify", classification: "partial" };

test("a page out of date says so when it closes, and shows the set-up as it is now", async () => {
  let closed = false;
  mockTakeover(failedUnreachable, {
    onPost: (u) => {
      if (u.endsWith("/takeover/close")) {
        closed = true;
        return new Response(JSON.stringify({ error: jobChangedSentence, code: "job-changed" }), { status: 409 });
      }
      return {};
    },
    onGet: (u) => (closed && u.endsWith("/takeover") ? newerSetUp : undefined),
  });
  show();
  expect(await screen.findByRole("heading", { name: "The router has not come back" })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Close this set-up" }));
  expect(screen.getByRole("alertdialog", { name: "Close this set-up?" })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Close it" }));
  const said = await screen.findByText(jobChangedSentence);
  expect(said).toHaveAttribute("role", "alert");
  expect(await screen.findByRole("heading", { name: "The set-up did not finish" })).toBeInTheDocument();
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Router address")).not.toBeInTheDocument();
  expect(fetchMethods().filter((m) => m.startsWith("POST"))).toEqual(["POST /api/v1/takeover/close"]);
});

test("a page out of date says so when it recovers, and shows the set-up as it is now", async () => {
  let changed = false;
  mockTakeover(failedUnreachable, {
    onPost: (u) => {
      if (u.endsWith("/takeover/recover")) {
        changed = true;
        return new Response(JSON.stringify({ error: jobChangedSentence, code: "job-changed" }), { status: 409 });
      }
      return {};
    },
    onGet: (u) => (changed && u.endsWith("/takeover") ? newerSetUp : undefined),
  });
  show();
  expect(await screen.findByRole("heading", { name: "The router has not come back" })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Check again" }));
  const said = await screen.findByText(jobChangedSentence);
  expect(said).toHaveAttribute("role", "alert");
  expect(await screen.findByRole("heading", { name: "The set-up did not finish" })).toBeInTheDocument();
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Router address")).not.toBeInTheDocument();
  expect(fetchMethods().filter((m) => m.startsWith("POST"))).toEqual(["POST /api/v1/takeover/recover"]);
});

test("a page out of date that cannot read the set-up now still lets go of the old one", async () => {
  const readError = { error: "The current set-up could not be read." };
  mockTakeover(failedUnreachable, {
    onPost: () => new Response(JSON.stringify({ error: jobChangedSentence, code: "job-changed" }), { status: 409 }),
  });
  show();
  expect(await screen.findByRole("heading", { name: "The router has not come back" })).toBeInTheDocument();
  answerWith("GET /api/v1/takeover", 500, readError);
  await userEvent.click(screen.getByRole("button", { name: "Check again" }));
  expect(await screen.findByLabelText("Router address")).toBeInTheDocument();
  const said = await screen.findByText(readError.error);
  expect(said).toHaveAttribute("role", "alert");
  expect(screen.queryByRole("heading", { name: "The router has not come back" })).not.toBeInTheDocument();
  expect(fetchMethods().filter((m) => m.startsWith("POST"))).toEqual(["POST /api/v1/takeover/recover"]);
});

// The old set-up a recovery leaves behind: its settings step seeds the
// working copy, its review passes, and the phrase and tick are given for it.
const oldConfig = {
  id: 7, active: true, state: "configured", step: "preflight", facts: wifiFacts, intent: intentYaml,
  messages: [], needsPassword: false,
};
const newerIntent = intentYaml.replace("amber-cedar-harbour-maple-42", "birch-lantern-quartz-otter-88");
const newerConfig = {
  id: 8, active: true, state: "configured", step: "preflight", facts: wifiFacts, intent: newerIntent,
  messages: [], needsPassword: false,
};
const oldReviewed = {
  id: 7, active: true, state: "reviewed", step: "render", facts: wifiFacts, intent: maskedYaml,
  messages: [], needsPassword: false,
};
const newerReviewed = {
  id: 8, active: true, state: "reviewed", step: "render", facts: wifiFacts, intent: newerIntent,
  messages: [], needsPassword: false,
};
const oldFailed = { ...failedUnreachable, facts: wifiFacts };
const foundNew = {
  id: 9, active: true, state: "preflight", step: "preflight", facts: wifiFacts, intent: newerIntent,
  messages: [], needsPassword: false,
};
const reviewAnswer = { dryRun: "", script: "", routerBackup: "aw-before-20260904-101500", phrase: "take over" };
const recoverNoSetUp = "There is no set-up to check now.";

// mockOldSetUpThen stubs the server for set-up 7's settings, review and
// failure, then for a recover answered 404 whose re-read returns next.
function mockOldSetUpThen(next: unknown) {
  let now: unknown = oldConfig;
  let onNext = false;
  mockTakeover(oldConfig, {
    onPost: (u) => {
      if (u.endsWith("/takeover/intent")) return now;
      if (u.endsWith("/takeover/review")) {
        now = onNext ? newerReviewed : oldReviewed;
        return reviewAnswer;
      }
      if (u.endsWith("/takeover/confirm")) {
        now = oldFailed;
        return { started: true };
      }
      if (u.endsWith("/takeover/recover")) {
        onNext = true;
        now = next;
        return new Response(JSON.stringify({ error: recoverNoSetUp }), { status: 404 });
      }
      if (u.endsWith("/takeover") && onNext) {
        now = foundNew;
        return foundNew;
      }
      return {};
    },
    onGet: (u) => (u.endsWith("/takeover") ? now : undefined),
  });
}

// failOldSetUp runs set-up 7 from its settings step through a passed review
// and a failed confirm, leaving the tab on its failure card.
async function failOldSetUp() {
  show();
  expect(await screen.findByRole("heading", { name: "Your network" })).toBeInTheDocument();
  await waitFor(() => expect(screen.getByLabelText("Wi-Fi password")).toHaveValue("amber-cedar-harbour-maple-42"));
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "take over");
  await userEvent.click(within(card).getByRole("checkbox", { name: wifiTick }));
  await userEvent.click(within(card).getByRole("button", { name: "Set up my router" }));
  expect(await screen.findByRole("heading", { name: "The router has not come back" })).toBeInTheDocument();
}

test("a recovery that finds a newer set-up lets go of the old settings, phrase and tick", async () => {
  mockOldSetUpThen(newerConfig);
  await failOldSetUp();
  await userEvent.click(screen.getByRole("button", { name: "Check again" }));
  expect(await screen.findByRole("heading", { name: "Your network" })).toBeInTheDocument();
  await waitFor(() => expect(screen.getByLabelText("Wi-Fi password")).toHaveValue("birch-lantern-quartz-otter-88"));
  // The recovery's error stays on the settings step the seeding lands on (the
  // review of #18, B4).
  expect(screen.getByRole("alert")).toHaveTextContent(recoverNoSetUp);
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByLabelText('Type "take over" to confirm')).toHaveValue("");
  expect(within(card).getByRole("checkbox", { name: wifiTick })).not.toBeChecked();
  expect(within(card).getByRole("button", { name: "Set up my router" })).toHaveAttribute("aria-disabled", "true");
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("a page out of date that closes onto a newer set-up's settings step says why there", async () => {
  let closed = false;
  mockTakeover(failedUnreachable, {
    onPost: (u) => {
      if (u.endsWith("/takeover/close")) {
        closed = true;
        return new Response(JSON.stringify({ error: jobChangedSentence, code: "job-changed" }), { status: 409 });
      }
      return {};
    },
    onGet: (u) => (closed && u.endsWith("/takeover") ? newerConfig : undefined),
  });
  show();
  expect(await screen.findByRole("heading", { name: "The router has not come back" })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Close this set-up" }));
  await userEvent.click(screen.getByRole("button", { name: "Close it" }));
  expect(await screen.findByRole("heading", { name: "Your network" })).toBeInTheDocument();
  await waitFor(() => expect(screen.getByLabelText("Wi-Fi password")).toHaveValue("birch-lantern-quartz-otter-88"));
  expect(screen.getByRole("alert")).toHaveTextContent(jobChangedSentence);
  expect(fetchMethods().filter((m) => m.startsWith("POST"))).toEqual(["POST /api/v1/takeover/close"]);
});

test("a recovery that finds no set-up lets go of the old one and opens the next at its found step", async () => {
  mockOldSetUpThen(noJob);
  await failOldSetUp();
  await userEvent.click(screen.getByRole("button", { name: "Check again" }));
  expect(await screen.findByRole("heading", { name: "Set up a router from scratch" })).toBeInTheDocument();
  const said = await screen.findByRole("alert");
  expect(said).toHaveTextContent(recoverNoSetUp);
  await userEvent.type(screen.getByLabelText("Router admin password"), "router-admin-password");
  await userEvent.click(screen.getByRole("button", { name: "Look at my router" }));
  expect(await screen.findByRole("heading", { name: "What we found" })).toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: "Your network" })).not.toBeInTheDocument();
});

test("Keep it open sends nothing", async () => {
  mockTakeover(failedUnreachable);
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Close this set-up" }));
  expect(screen.getByRole("alertdialog", { name: "Close this set-up?" })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Keep it open" }));
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(fetchMethods().filter((m) => m.startsWith("POST"))).toEqual([]);
  expect(screen.getByRole("heading", { name: "The router has not come back" })).toBeInTheDocument();
});

test("the close dialog says to save the copy first, when there is one", async () => {
  mockTakeover(copiedUnreachable);
  const first = show();
  await userEvent.click(await screen.findByRole("button", { name: "Close this set-up" }));
  const withCopy = screen.getByRole("alertdialog", { name: "Close this set-up?" });
  expect(within(withCopy).getByText(/Nothing on your router changes/).textContent).toBe(
    "Nothing on your router changes. Amberwall stops showing this set-up, and the buttons on this step go with it. " +
    "If you might want the copy of your router's old settings, download it on this step first.",
  );
  first.unmount();
  mockTakeover(failedUnreachable);
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Close this set-up" }));
  const withoutCopy = screen.getByRole("alertdialog", { name: "Close this set-up?" });
  expect(within(withoutCopy).getByText(/Nothing on your router changes/).textContent).toBe(
    "Nothing on your router changes. Amberwall stops showing this set-up, and the buttons on this step go with it.",
  );
});

test("the failed card offers the old settings as text, never the full backup", async () => {
  mockTakeover(copiedUnreachable);
  const first = show();
  expect(await screen.findByRole("heading", { level: 3, name: "What your router had before" })).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Download the settings as text" }))
    .toHaveAttribute("href", "/api/v1/takeover/snapshot/export?reveal=1&job=7");
  expect(screen.queryByRole("link", { name: "Download the full backup" })).not.toBeInTheDocument();
  first.unmount();
  mockTakeover(failedUnreachable);
  show();
  expect(await screen.findByRole("heading", { name: "The router has not come back" })).toBeInTheDocument();
  expect(screen.queryByRole("heading", { level: 3, name: "What your router had before" })).not.toBeInTheDocument();
  expect(screen.queryByRole("link", { name: "Download the settings as text" })).not.toBeInTheDocument();
  expect(screen.queryByRole("link", { name: "Download the full backup" })).not.toBeInTheDocument();
});

test("every ending but put back offers Close this set-up, last", async () => {
  const endings: { c: string; state: string; step: string }[] = [
    { c: "nothing-changed", state: "failed", step: "render" },
    { c: "partial", state: "failed", step: "verify" },
    { c: "unchecked", state: "failed", step: "verify" },
    { c: "factory-defaults", state: "failed", step: "wait" },
    { c: "unreachable", state: "failed", step: "wait" },
    { c: "not-vouched", state: "failed", step: "wait" },
    { c: "restored", state: "restored", step: "reset" },
  ];
  for (const { c, state, step } of endings) {
    mockTakeover({ active: true, state, step, classification: c, error: "the router stopped",
      facts: preflight, messages: [], needsPassword: false });
    const view = show();
    const card = (await screen.findByRole("heading", { name: classificationTitle(c) })).closest(".aw-card") as HTMLElement;
    const buttons = within(card).getAllByRole("button").map((b) => b.textContent);
    if (c === "restored") {
      expect(buttons).not.toContain("Close this set-up");
    } else {
      expect(buttons.at(-1)).toBe("Close this set-up");
    }
    view.unmount();
  }
});

// ── Slice 3: "More settings" (Task 16) ──────────────────────────────────

// The whole document, exactly as intent.Defaults renders it for the bench
// hAP ax3 — the four shared forms are mapped out of the real thing here
// rather than a hand-written subset, so a key this screen reads by the wrong
// name fails the test instead of silently reading blank.
const defaultsIntent = readFileSync(join(process.cwd(), "src/testdata/defaults-hap-ax3.yaml"), "utf8");

const rb5009Preflight = {
  ...preflight, board: "RB5009UG+S+", model: "RB5009UG+S+IN",
  hardware: { board: "RB5009UG+S+", ports: ["ether1", "ether2", "ether3", "ether4"], radios: {} },
};
const rb5009Intent = `schemaVersion: 2
router: {profile: rb5009, identity: amberwall-router, timezone: Europe/London}
wan:
  interface: ether1
  type: dhcp
  ipv6: {enabled: true, prefixDelegation: true}
networks:
  - key: main
    name: Home
    kind: main
    vlan: 1
    subnet: 192.168.88.0/24
    gateway: 192.168.88.1
    dhcp: {rangeStart: 192.168.88.100, rangeEnd: 192.168.88.254, leaseTime: 1d}
    ports: [ether2, ether3]
    mdnsRelay: false
`;

test("more settings starts closed, and a network renumbered inside it reaches the server", async () => {
  const posted: string[] = [];
  const configured = { active: true, state: "configured", step: "preflight", facts: preflight,
    intent: defaultsIntent, messages: [], needsPassword: false };
  mockTakeover({ active: true, state: "preflight", step: "preflight", facts: preflight,
    intent: defaultsIntent, messages: [], needsPassword: false },
    { onPost: (u, b) => { posted.push(u + " " + b); return configured; } });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  // Closed by default: the essentials above it are the whole story for
  // anyone who does not want to know what a subnet is.
  const more = screen.getByText("More settings").closest("details") as HTMLDetailsElement;
  expect(more.open).toBe(false);
  await userEvent.click(screen.getByText("More settings"));
  expect(more.open).toBe(true);

  const guest = screen.getByRole("heading", { name: "Guests" }).closest(".card") as HTMLElement;
  const renumber: [string, string][] = [
    ["Subnet", "192.168.30.0/24"],
    ["Gateway", "192.168.30.1"],
    ["First address to hand out", "192.168.30.100"],
    ["Last address to hand out", "192.168.30.254"],
  ];
  for (const [label, text] of renumber) {
    const field = within(guest).getByLabelText(label);
    await userEvent.clear(field);
    await userEvent.type(field, text);
  }
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(posted.some((p) => p.includes("/takeover/intent"))).toBe(true));
  const body = posted.find((p) => p.includes("/takeover/intent"))!;
  for (const [, text] of renumber) expect(body).toContain(text);
  // The main network, and every section the wizard never shows, are still in
  // the document it sends — the edit is made in place, not re-generated.
  expect(body).toContain("192.168.88.0/24");
  expect(body).toContain("blockDnsBypass");
  expect(body).toContain("wireguard");
});

// The renumber warning (launch-safety spec T1). Amberwall's computer is at
// 10.10.0.50 on the router's own 10.10.0.0/24, and the settings put the main
// network on 192.168.88.0/24, as Defaults does when it falls back from the
// range the router has. The server places the warning at the main network's
// subnet, and it refuses nothing.
const renumberWarning =
  "The computer running Amberwall is on this network now, at 10.10.0.50. After this change it needs a new " +
  "address, which it gets the next time it renews its lease. If Amberwall can't find the router after the " +
  "restart, unplug that computer's network cable for ten seconds, then press Check again. If you open " +
  "Amberwall by its address, that address changes too, and AW_BASE_URL, which notification links use, may " +
  "need updating. Under Docker, put the new address in .env as AW_BIND_ADDR, then run docker compose up -d.";
const lanPreflight = {
  ...preflight, hostIp: "10.10.0.50", managementFromWan: false,
  host: { side: "lan", subnet: "10.10.0.0/24", routerAddress: "10.10.0.1" },
};
const renumbered = [{ path: "networks[main].subnet", message: renumberWarning }];

test("the network step says the renumber warning under the main network's subnet, and nowhere else", async () => {
  mockTakeover({ active: true, state: "configured", step: "preflight", facts: lanPreflight,
    intent: defaultsIntent, warnings: renumbered, messages: [], needsPassword: false });
  show();
  await screen.findByRole("heading", { name: "Your network" });
  await userEvent.click(screen.getByText("More settings"));
  const home = screen.getByRole("heading", { name: "Home" }).closest(".card") as HTMLElement;
  const subnet = within(home).getByLabelText("Subnet");
  const said = within(home).getByText(renumberWarning);
  expect(said).toHaveClass("warn");
  expect(subnet.nextElementSibling).toBe(said);
  expect(subnet).toHaveAccessibleDescription(renumberWarning);
  const guests = screen.getByRole("heading", { name: "Guests" }).closest(".card") as HTMLElement;
  expect(within(guests).getByLabelText("Subnet")).not.toHaveAttribute("aria-describedby");
  expect(screen.getAllByText(renumberWarning)).toHaveLength(1);
});

// Review says it again, directly above the phrase that starts the set-up:
// from the review's own answer, or after a reload, from the job's, which
// says the same. Neither row's other source holds it.
test.each([
  { from: "the review's own answer", reload: false },
  { from: "the job's, after a reload", reload: true },
])("Review says the renumber warning above the confirmation phrase, from $from", async ({ reload }) => {
  let reviewed = false;
  const job = (state: string) => ({ active: true, state, step: "preflight", facts: lanPreflight,
    intent: defaultsIntent, ...(reload ? { warnings: renumbered } : {}), messages: [], needsPassword: false });
  mockTakeover(job(reload ? "reviewed" : "configured"), {
    onPost: (u) => {
      if (!u.endsWith("/takeover/review")) return job("configured");
      reviewed = true;
      return { dryRun: "", script: "/system/reboot", routerBackup: "", phrase: "take over", warnings: [renumberWarning] };
    },
    onGet: (u) => (reviewed && u.endsWith("/takeover") ? job("reviewed") : undefined),
  });
  show();
  if (!reload) {
    await screen.findByRole("heading", { name: "Your network" });
    await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  }
  const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  const said = within(card).getByText(renumberWarning);
  expect(said).toHaveClass("warn");
  expect(said.nextElementSibling).toBe(within(card).getByLabelText('Type "take over" to confirm').closest("form"));
});

// Fix round 1, Important 4: the wizard runs the network cards' own checks
// over the whole document before it sends it, so a household member is told
// which field is wrong instead of being shown the server's own field path.
test("a network the wizard can see is wrong is caught at Continue, never sent", async () => {
  const posted: string[] = [];
  mockTakeover({ active: true, state: "preflight", step: "preflight", facts: preflight,
    intent: defaultsIntent, messages: [], needsPassword: false },
    { onPost: (u, b) => { posted.push(u + " " + b); return {}; } });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  await userEvent.click(screen.getByText("More settings"));
  const guest = screen.getByRole("heading", { name: "Guests" }).closest(".card") as HTMLElement;
  const gateway = within(guest).getByLabelText("Gateway");
  await userEvent.clear(gateway);
  await userEvent.type(gateway, "10.0.0.1");
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/inside 192.168.20.0\/24/);
  expect(posted).toHaveLength(0);
});

// The Task 25 carry-forward: the loop above ran the network cards' checks and
// nothing else, so More settings → "A fixed address I was given" → Continue
// wrote an empty wan.static and the step's alert showed the server's own
// field path ("wan.static.address: …") to a household member.
test("an internet connection the wizard can see is wrong is caught at Continue, never sent", async () => {
  const posted: string[] = [];
  mockTakeover({ active: true, state: "preflight", step: "preflight", facts: preflight,
    intent: defaultsIntent, messages: [], needsPassword: false },
    { onPost: (u, b) => { posted.push(u + " " + b); return {}; } });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  await userEvent.click(screen.getByText("More settings"));
  await userEvent.selectOptions(
    screen.getByLabelText("How the router gets its internet address"), "static");
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("A fixed address needs the address your provider gave you.");
  expect(alert.textContent).not.toMatch(/wan\.static/);
  expect(posted).toHaveLength(0);
});

// Nothing gives a fixed address's DNS servers to the router (M5c spec §2.4),
// so the card no longer asks for them. A document that has some still loads,
// and the wizard sends them back as it found them: it edits, it does not
// tidy up.
test("a fixed address's DNS servers are not asked for, and the document's own pass through untouched", async () => {
  const withDns = defaultsIntent.replace("  type: dhcp\n",
    "  type: static\n  static:\n    address: 203.0.113.10/24\n    gateway: 203.0.113.1\n    dns:\n      - 1.1.1.1\n");
  const sent: string[] = [];
  const configured = { active: true, state: "configured", step: "preflight", facts: preflight,
    intent: withDns, messages: [], needsPassword: false };
  mockTakeover({ ...configured, state: "preflight" }, {
    onPost: (u, b) => {
      if (u.endsWith("/takeover/intent")) sent.push(JSON.parse(b).intent);
      return configured;
    },
  });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  await userEvent.click(screen.getByText("More settings"));
  const wan = screen.getByRole("heading", { name: "Internet connection" }).closest(".card") as HTMLElement;
  expect(within(wan).queryByLabelText("DNS servers")).not.toBeInTheDocument();
  const gateway = within(wan).getByLabelText("Gateway");
  await userEvent.clear(gateway);
  await userEvent.type(gateway, "203.0.113.254");
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(sent).toHaveLength(1));
  expect((parseYamlDocument(sent[0]).get("wan") as YMap).get("static")).toEqual(new Map<string, unknown>([
    ["address", "203.0.113.10/24"], ["gateway", "203.0.113.254"], ["dns", ["1.1.1.1"]],
  ]));
});

test("a router with no radios shows the port assignment instead of the Wi-Fi settings", async () => {
  mockTakeover({ active: true, state: "preflight", step: "preflight", facts: rb5009Preflight,
    intent: rb5009Intent, messages: [], needsPassword: false });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  expect(screen.getByText(/connects over its network ports instead/)).toBeInTheDocument();
  expect(screen.getByText(/ether2, ether3, ether4/)).toBeInTheDocument();
  expect(screen.queryByLabelText("Wi-Fi name")).not.toBeInTheDocument();
  // …and no radio or Wi-Fi card is hiding inside More settings either.
  await userEvent.click(screen.getByText("More settings"));
  expect(screen.queryByRole("heading", { name: "5 GHz radio" })).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Wi-Fi network name")).not.toBeInTheDocument();
  // What it does show is the wired half: which socket is on which network.
  const home = screen.getByRole("heading", { name: "Home" }).closest(".card") as HTMLElement;
  expect(within(home).getByLabelText("ether2")).toBeChecked();
  expect(within(home).getByLabelText("ether4")).not.toBeChecked();
  // The internet port is a fact, not a choice, and is never offered as one.
  expect(within(home).queryByLabelText("ether1")).not.toBeInTheDocument();
});

// Spec D4's web list, finished: the same router with no radios, seen from
// both steps. The settings step's half is Task 7's gate, asserted again for
// this router; the done step's half is the change — a radio-less Defaults
// document carries no SSIDs, so the done step shows no Wi-Fi rows at all
// (not the empty rows a blank read once drew) and one sentence about the
// ports instead.
const radiolessIntent = (() => {
  const doc = parseYamlDocument(defaultsIntent);
  doc.delete("wifi");
  return stringifyYaml(doc);
})();
const radiolessPreflight = { ...preflight, hardware: { ...preflight.hardware, radios: {} } };

test("a router with no radios gets no Wi-Fi rows on the done step", async () => {
  mockTakeover({ active: true, state: "preflight", step: "preflight", facts: radiolessPreflight,
    intent: radiolessIntent, messages: [], needsPassword: false });
  const { unmount } = show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  expect(screen.getByText(/connects over its network ports instead/)).toBeInTheDocument();
  expect(screen.queryByLabelText("Wi-Fi name")).not.toBeInTheDocument();
  unmount();

  mockTakeover({ active: false, state: "done", step: "audit", facts: radiolessPreflight,
    intent: radiolessIntent,
    messages: [{ step: "audit", status: "ok", message: "14 checks passed, 2 worth fixing, 1 need fixing" }],
    needsPassword: false });
  show();
  expect(await screen.findByRole("heading", { name: "Your router is ready" })).toBeInTheDocument();
  expect(screen.queryByText("Wi-Fi name")).not.toBeInTheDocument();
  expect(screen.queryByText("Wi-Fi password")).not.toBeInTheDocument();
  expect(screen.queryByText("Guest Wi-Fi name")).not.toBeInTheDocument();
  expect(screen.queryByText("Guest Wi-Fi password")).not.toBeInTheDocument();
  expect(
    screen.getByText("This router has no Wi-Fi, so it connects over its network ports."),
  ).toHaveClass("muted");
});

// A router with no radios has no Wi-Fi to rejoin: the review says how its
// devices come back instead, and the wait says nothing about a phone on the
// old Wi-Fi. The review and progress tests above pin both Wi-Fi lines on a
// router with radios.
test("a router with no radios says nothing about Wi-Fi on the review or while it waits", async () => {
  mockTakeover({ active: true, state: "reviewed", step: "render", facts: radiolessPreflight, intent: radiolessIntent,
    messages: [{ step: "snapshot", status: "ok", message: "kept a copy as aw-before-20260904-101500" },
               { step: "render", status: "ok", message: "the router can read the new configuration" }],
    needsPassword: false });
  const { unmount } = show();
  const card = (await screen.findByRole("heading", { name: "Ready to set up your router" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByText("Devices on cables reconnect by themselves once the router is back.")).toBeInTheDocument();
  expect(within(card).queryByText(/Wi-Fi name and password/)).not.toBeInTheDocument();
  unmount();

  mockTakeover({ active: true, state: "running", step: "reset", facts: radiolessPreflight, intent: radiolessIntent,
    messages: [{ step: "reset", status: "ok", message: "the router is restarting" }], needsPassword: false });
  const { stream } = show();
  expect(await screen.findByText("Clearing the router")).toBeInTheDocument();
  act(() => stream.emit("takeover",
    { step: "wait", status: "running", message: "this takes about a minute" }));
  // The live line and the aside both follow the wait step, in one render.
  expect(await screen.findByText("this takes about a minute")).toBeInTheDocument();
  expect(screen.queryByText(/drop off the old Wi-Fi/)).not.toBeInTheDocument();
});

// M5c spec §4.8, the same alert on the wizard's radio card: guest Wi-Fi
// switched off above goes off the air with nothing, so the radio going off
// stops only the home network.
test("a radio switched off in more settings names only the Wi-Fi networks that are on", async () => {
  mockTakeover({ active: true, state: "preflight", step: "preflight", facts: preflight,
    intent: defaultsIntent, messages: [], needsPassword: false });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  await userEvent.click(screen.getByLabelText("Turn on guest Wi-Fi"));
  await userEvent.click(screen.getByText("More settings"));
  const radio = screen.getByRole("heading", { name: "2.4 GHz radio" }).closest(".card") as HTMLElement;
  await userEvent.click(within(radio).getByLabelText("This radio is on"));
  expect(within(radio).getByRole("alert").textContent).toBe("Amberwall will stop working on 2.4 GHz.");
});

// F14e: the shared forms' headings default to h3 — this wizard's own shape,
// since it nests the cards under its step headings ("Your network", an h2
// under the shell's h1). The Network screen passes headingLevel="h2";
// this pin is what stops a default drifting up to meet it and re-opening the
// skip the other way. Mutation-proved: flipping one form's default to "h2"
// fails here AND in forms.test.tsx's own default-heading test (Task 11's
// report first claimed "exactly here and nowhere else"; that was wrong).
test("the wizard's embedded forms keep their h3 headings", async () => {
  mockTakeover({ active: true, state: "preflight", step: "preflight", facts: preflight,
    intent: defaultsIntent, messages: [], needsPassword: false });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  await userEvent.click(screen.getByText("More settings"));
  // Every shape of card the document maps: the internet connection, both
  // networks, the one radio the hAP ax3 default carries, and both Wi-Fi
  // networks — each still an h3 under the wizard's own headings.
  for (const name of ["Internet connection", "Home", "Guests", "2.4 GHz radio", "Amberwall", "Amberwall Guest"]) {
    expect(screen.getByRole("heading", { name }).tagName).toBe("H3");
  }
});

// P12: DELETE /takeover existed and no screen
// called it, so the only way out before the reset was to close the tab — which
// leaves the job active and the take-over script, with every generated password
// in it, sitting in the router's file store.
test("stopping the set-up asks first, and Keep going sends nothing", async () => {
  mockTakeover({ id: 7, active: true, state: "preflight", step: "preflight", facts: preflight,
    intent: intentYaml, messages: [{ jobId: 7, step: "preflight", status: "ok" }], needsPassword: false });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Stop this set-up" }));
  expect(screen.getByText("Stop this set-up? Nothing has been changed on the router yet.")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Keep going" }));
  expect(screen.queryByText(/Nothing has been changed on the router yet/)).not.toBeInTheDocument();
  expect(fetchMethods()).not.toContain("DELETE /api/v1/takeover");
  // And the wizard is exactly where it was.
  expect(screen.getByRole("heading", { name: "What we found" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Stop this set-up" })).toBeInTheDocument();
});

test("confirming stops the set-up and the wizard goes back to its first step", async () => {
  mockTakeover({ id: 7, active: true, state: "configured", step: "preflight", facts: preflight,
    intent: intentYaml, messages: [{ jobId: 7, step: "preflight", status: "ok" }], needsPassword: false });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Stop this set-up" }));
  await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
  await waitFor(() => expect(fetchMethods()).toContain("DELETE /api/v1/takeover"));
  expect(await screen.findByRole("button", { name: "Look at my router" })).toBeInTheDocument();
  expect(screen.getByLabelText("Router address")).toHaveValue("192.168.88.1");
  expect(screen.queryByRole("button", { name: "Stop this set-up" })).not.toBeInTheDocument();
});

// A1: once an attempt has cleared the router, Job.Abandon refuses, and after
// Try again the steps before the reset come back. Each of the three says why
// in the place of Stop this set-up; a set-up whose router was not cleared
// (the server leaves routerCleared out) still offers it on each.
const CLEARED_LINE = "The last attempt already cleared the router, so this set-up can't be stopped now.";
const clearedMessages = [
  { jobId: 7, step: "reset", status: "ok", message: "the router is restarting" },
  { jobId: 7, step: "wait", status: "ok" },
  { jobId: 7, step: "verify", status: "failed", classification: "partial" },
  { jobId: 7, step: "render", status: "ok", message: "the router can read the new configuration" },
];
const beforeTheReset = [
  ["preflight", "preflight", "What we found"],
  ["configured", "render", "Your network"],
  ["reviewed", "render", "Ready to set up your router"],
];

test.each(beforeTheReset)("at %s, a set-up whose router was cleared says so where Stop this set-up would be", async (state, step, heading) => {
  mockTakeover({ id: 7, active: true, state, step, facts: preflight, intent: intentYaml,
    messages: clearedMessages, needsPassword: false, routerCleared: true });
  show();
  const card = (await screen.findByRole("heading", { name: heading })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByText(CLEARED_LINE)).toHaveClass("muted");
  expect(screen.queryByRole("button", { name: "Stop this set-up" })).not.toBeInTheDocument();
});

test.each(beforeTheReset)("at %s, a set-up whose router was not cleared still offers Stop this set-up", async (state, step, heading) => {
  mockTakeover({ id: 7, active: true, state, step, facts: preflight, intent: intentYaml,
    messages: [{ jobId: 7, step: "preflight", status: "ok" }], needsPassword: false });
  show();
  const card = (await screen.findByRole("heading", { name: heading })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByRole("button", { name: "Stop this set-up" })).toBeInTheDocument();
  expect(screen.queryByText(CLEARED_LINE)).not.toBeInTheDocument();
});

// A1, a second tab: one opened before Try again still shows Stop this set-up.
// The server refuses the stop with 409, and the wizard says so and stays on
// its step, with the set-up still there.
test("a stop the server refuses says why and leaves the set-up where it was", async () => {
  mockTakeover({ id: 7, active: true, state: "reviewed", step: "render", facts: preflight, intent: intentYaml,
    messages: [{ jobId: 7, step: "render", status: "ok", message: "the router can read the new configuration" }],
    needsPassword: false });
  answerWith("DELETE /api/v1/takeover", 409, { error: "that step cannot run yet" });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Stop this set-up" }));
  await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
  expect(await screen.findByText("that step cannot run yet")).toBeInTheDocument();
  saysNoDetails();
  expect(screen.getByRole("heading", { name: "Ready to set up your router" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Look at my router" })).not.toBeInTheDocument();
});

// Defect: every password field that is not the Amberwall account's must keep
// the browser from filling the saved Amberwall credential into it (Safari
// ignores "off" on password fields) and from offering to save the router's
// password over it. The take-over screen has two such fields.
test("the router's admin password on the first step is offered as a new secret", async () => {
  mockTakeover({ active: false, state: "", step: "", messages: [], needsPassword: false });
  show();
  expect(await screen.findByLabelText("Router admin password")).toHaveAttribute("autocomplete", "new-password");
});

test("the retry password on a failed set-up is offered as a new secret too", async () => {
  mockTakeover({ active: true, state: "failed", step: "wait", classification: "factory-defaults",
    error: "The router was cleared but the new configuration never ran. Your old settings are still on the router as aw-before-20260904-101500.",
    facts: preflight, messages: [], needsPassword: true });
  show();
  expect(await screen.findByLabelText("Router admin password")).toHaveAttribute("autocomplete", "new-password");
});

// The router's admin password is neither Amberwall's sign-in nor a new
// secret, yet a browser may offer the sign-in in the user field above the
// first step's, and a strong password in each field that asks for it. So
// each of those fields has one line under it that says so, tied to the field
// as its description: the first step's, and the one a set-up asks for again
// after Amberwall restarts, on the network, review and failure steps. The
// autocomplete token stays new-password.
const browserOffers =
  "Your browser may offer your Amberwall sign-in or a strong password here. Use neither: type the router's own password.";

test("the first step's admin password says not to take the browser's offers", async () => {
  mockTakeover({ active: false, state: "", step: "", messages: [], needsPassword: false });
  show();
  const field = await screen.findByLabelText("Router admin password");
  expect(field).toHaveAccessibleDescription(browserOffers);
  expect(screen.getAllByText(browserOffers)).toHaveLength(1);
  expect(field).toHaveAttribute("autocomplete", "new-password");
});

test.each([
  { step: "the network step", heading: "Your network", id: "net-pw",
    status: { active: true, state: "configured", step: "preflight", facts: preflight, intent: intentYaml,
      messages: [], needsPassword: true } },
  { step: "the review step", heading: "Ready to set up your router", id: "rev-pw",
    status: { active: true, state: "reviewed", step: "render", facts: preflight, intent: intentYaml,
      messages: [], needsPassword: true } },
  { step: "the failure step", heading: "The router was cleared but not set up", id: "tr-pw",
    status: { active: true, state: "failed", step: "wait", classification: "factory-defaults",
      error: "The router was cleared but the new configuration never ran. Your old settings are still on the router as aw-before-20260904-101500.",
      facts: preflight, messages: [], needsPassword: true } },
])("the admin password a set-up asks for again says so too: $step", async ({ heading, id, status }) => {
  mockTakeover(status);
  show();
  const card = (await screen.findByRole("heading", { name: heading })).closest(".aw-card") as HTMLElement;
  const field = within(card).getByLabelText("Router admin password");
  expect(field).toHaveAttribute("id", id);
  expect(field).toHaveAccessibleDescription(browserOffers);
  expect(within(card).getAllByText(browserOffers)).toHaveLength(1);
  expect(field).toHaveAttribute("autocomplete", "new-password");
});

// ── Wave B2: every outcome lands where the household is looking ────────────

const partialFailed = {
  active: true, state: "failed", step: "failed", facts: preflight, intent: intentYaml,
  messages: [], needsPassword: false, classification: "partial",
  error: "the router refused the new configuration",
};

// §1(b): the stop confirmation is an inline group that REPLACES the button
// that asked, so the safe answer is where the household's place goes; and
// "Keep going" hands the focus back to the "Stop this set-up" button that
// remounts when the group closes.
test("Stop this set-up opens on Keep going, and Keep going returns to Stop", async () => {
  mockTakeover({ active: true, state: "preflight", step: "preflight", facts: preflight, intent: intentYaml, messages: [], needsPassword: false });
  show();
  await screen.findByRole("heading", { name: "What we found" });
  await userEvent.click(screen.getByRole("button", { name: "Stop this set-up" }));
  expect(screen.getByRole("button", { name: "Keep going" })).toHaveFocus();
  // The two answers ride one group at the sheet's 12 px rhythm (review
  // round 1, ruling 3) — the same language as every .aw-dialog-actions row.
  const group = screen.getByRole("button", { name: "Confirm" }).closest(".aw-row-actions");
  expect(group).not.toBeNull();
  expect(group).toContainElement(screen.getByRole("button", { name: "Keep going" }));
  await userEvent.click(screen.getByRole("button", { name: "Keep going" }));
  expect(screen.getByRole("button", { name: "Stop this set-up" })).toHaveFocus();
});

// §1: Confirming the stop abandons the job and lands the wizard back on its
// first step — whose heading (StepHeading) is the landing.
test("Confirming the stop lands on the next step's heading", async () => {
  mockTakeover({ active: true, state: "preflight", step: "preflight", facts: preflight, intent: intentYaml, messages: [], needsPassword: false });
  show();
  await screen.findByRole("heading", { name: "What we found" });
  await userEvent.click(screen.getByRole("button", { name: "Stop this set-up" }));
  await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
  const heading = await screen.findByRole("heading", { name: "Set up a router from scratch" });
  await waitFor(() => expect(heading).toHaveFocus());
});

// §1: the failure step's outcome slot is keyed PER ATTEMPT, not per
// classification — a second failure with the SAME classification is a new
// event, and its sentence takes the focus the way the first did.
test("a second failure with the same classification takes the focus again", async () => {
  mockTakeover(partialFailed);
  show();
  const detail = "Your router was cleared and only part of the new configuration took. It is on the network, but Amberwall cannot manage it yet. You can put back what you had and start again with different settings, or try again with the same ones.";
  const slot = await screen.findByText(detail);
  // The slot's paragraph is the focus landing; the sentence is its text.
  await waitFor(() => expect(document.activeElement).toBe(slot.closest("p")));
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  await waitFor(() => expect(fetchMethods().some((c) => c.startsWith("POST /api/v1/takeover/recover"))).toBe(true));
  // The refresh lands: same status, same classification — a new attempt, a
  // freshly keyed slot, and the focus moves to it again.
  const slot2 = await screen.findByText(detail);
  await waitFor(() => expect(document.activeElement).toBe(slot2.closest("p")));
});

// ─── Wave C §6 (M3): the step list reads status FIRST no more ──────────────

test("the running step list reads each step's name before its status word", async () => {
  mockTakeover({ active: true, state: "running", step: "reset", facts: preflight, intent: intentYaml,
    messages: [{ step: "reset", status: "ok", message: "the router is restarting" }], needsPassword: false });
  const { stream } = show();
  // The "reset" row is the current one, and its message marks it done: the
  // row reads "Clearing the router Done", never "Done Clearing the
  // router", which read the state as the noun the household is tracking.
  expect(await screen.findByText("Clearing the router")).toBeInTheDocument();
  const row = screen.getByText("Clearing the router").closest("li") as HTMLElement;
  const name = within(row).getByText("Clearing the router");
  const statusWord = within(row).getByText("Done");
  expect(!!(name.compareDocumentPosition(statusWord) & Node.DOCUMENT_POSITION_FOLLOWING)).toBe(true);
  await act(async () => { stream.emit("takeover", { step: "verify", status: "ok" }); });
  expect(await screen.findByText("Checking everything works")).toBeInTheDocument();
});

// ── M5c: a refusal says every problem (spec §2.4) ──────────────────────────

// The rules and the router's own facts, checked at PutIntent and again at
// Review (spec §2.6), in the wizard's words for its own settings.
const WIZARD_PASSWORD = {
  path: "wifi.ssids[home].passphrase",
  message: "The Wi-Fi password for 'Amberwall' must be 8 to 63 characters.",
};
const NO_SUCH_PORT = {
  path: "wan.interface",
  message: "This router has no port called 'ether9', so the internet can't come in on it.",
};

test("settings the checks refuse at Continue say every problem, the wan side's beside the internet port", async () => {
  mockTakeover({ active: true, state: "preflight", step: "preflight", facts: preflight,
    intent: intentYaml, messages: [], needsPassword: false });
  const refused = refuseWrites(400, refusal(WIZARD_PASSWORD, NO_SUCH_PORT));
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  // The passphrase's problem has no field of its own on this step, so it
  // stays on the step's line; the wan side's is said under the internet
  // port it is about (Any MikroTik spec D2).
  expect(await screen.findByText(NO_SUCH_PORT.message)).toBeInTheDocument();
  expect(screen.getByLabelText("Internet port")).toHaveAccessibleDescription(NO_SUCH_PORT.message);
  expect(screen.getByText(WIZARD_PASSWORD.message)).toBeInTheDocument();
  expect(refused.map((r) => `${r.method} ${r.url}`)).toEqual(["PUT /api/v1/takeover/intent"]);
});

// Try again reviews the saved settings again, and Review renders them.
test("a retry the renderer refuses says every problem in the failure card", async () => {
  mockTakeover({ active: true, state: "failed", step: "render", classification: "nothing-changed",
    error: "the router did not accept the new configuration", facts: preflight, messages: [], needsPassword: false });
  refuseWrites(409, unrenderable(WIZARD_PASSWORD, NO_SUCH_PORT));
  show();
  const card = (await screen.findByRole("heading", { name: "Nothing on your router has changed" })).closest(".aw-card") as HTMLElement;
  await userEvent.click(within(card).getByRole("button", { name: "Try again" }));
  expect(await within(card).findByText(`${CANNOT_RENDER} ${WIZARD_PASSWORD.message} ${NO_SUCH_PORT.message}`))
    .toHaveAttribute("role", "alert");
});

// ── Launch safety: a failure's Technical details (spec T8) ──────────────────

// A failure to reach the router, sign in to it or finish talking to it
// answers with a sentence, a code and the error behind them, masked. The
// wizard says the sentence where it says every failure, and the error's own
// words under "Technical details", closed, directly after it. These are the
// answers the take-over's routes give.
const signInRefused = {
  error: SIGN_IN_REFUSED, code: "sign-in-refused",
  detail: "takeover: could not sign in to the router: ssh: handshake failed: ssh: unable to authenticate, " +
    "attempted methods [none password], no supported methods remain",
};
const routerFailed = { error: ROUTER_FAILED, code: "router", detail: "takeover: could not read the router: EOF" };
const reviewFailed = { error: REVIEW_FAILED, code: "router", detail: "takeover: uploading the new configuration failed: EOF" };

// answerWith makes the stubbed fetch answer one request, "<METHOD> <url>",
// with status and body each time it is asked, until the test sets on to
// false. Every other request goes to the stub it wraps.
function answerWith(request: string, status: number, body: unknown): { on: boolean } {
  const rule = { on: true };
  const inner = globalThis.fetch;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) =>
    rule.on && `${init?.method ?? "GET"} ${String(url)}` === request
      ? new Response(JSON.stringify(body), { status })
      : inner(url, init)));
  return rule;
}

const noJob = { active: false, state: "", step: "", messages: [], needsPassword: false };

// signIn fills the first step and presses Look at my router.
async function signIn() {
  expect(await screen.findByLabelText("Router address")).toHaveValue("192.168.88.1");
  await userEvent.type(screen.getByLabelText("Router admin password"), "a-mistyped-password");
  await userEvent.click(screen.getByRole("button", { name: "Look at my router" }));
}

// The failing-first web test of launch-safety spec T8: the take-over's first
// request, with a password the router does not take.
test("a sign-in the router refused says the sentence, and keeps the router's own words under Technical details", async () => {
  mockTakeover(noJob);
  answerWith("POST /api/v1/takeover", 400, signInRefused);
  show();
  await signIn();
  await saysWithDetails(signInRefused);
});

test("a sign-in that works after a refused one takes the sentence and its Technical details away", async () => {
  mockTakeover(noJob, { onPost: () => ({ active: true, state: "preflight", step: "preflight", facts: preflight,
    intent: intentYaml, messages: [{ step: "preflight", status: "ok" }], needsPassword: false }) });
  const refused = answerWith("POST /api/v1/takeover", 400, signInRefused);
  show();
  await signIn();
  await screen.findByText("Technical details");
  refused.on = false;
  await userEvent.click(screen.getByRole("button", { name: "Look at my router" }));
  expect(await screen.findByRole("heading", { name: "What we found" })).toBeInTheDocument();
  expect(screen.queryByText(SIGN_IN_REFUSED)).not.toBeInTheDocument();
  saysNoDetails();
});

// Only T8's answers carry a detail. A refusal without one is its sentence.
test("a refusal that carries no detail has no Technical details", async () => {
  mockTakeover(noJob);
  answerWith("POST /api/v1/takeover", 409, { error: "a set-up is already in progress" });
  show();
  await signIn();
  expect(await screen.findByRole("alert")).toHaveTextContent("a set-up is already in progress");
  saysNoDetails();
});

test("a first read that fails says the sentence with Technical details, and Try again takes both away", async () => {
  mockTakeover(noJob);
  const failing = answerWith("GET /api/v1/takeover", 502, routerFailed);
  show();
  await saysWithDetails(routerFailed);
  failing.on = false;
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("button", { name: "Look at my router" })).toBeInTheDocument();
  saysNoDetails();
});

test("a failed read after a step says the sentence in the running card, with Technical details", async () => {
  const next = mockRunningTakeover(routerFailed);
  const { stream } = show();
  const card = await runningCard();
  next.answer = "fail";
  await act(async () => { stream.emit("takeover", { step: "audit", status: "ok", message: "14 checks passed" }); });
  await saysWithDetails(routerFailed, card);
});

// Every other request the wizard makes, failed at the step that makes it.
// arrive brings the wizard to the step, and press makes the request.
const failedRequests: {
  name: string; request: string; answer: typeof routerFailed;
  arrive: () => Promise<void>; press: () => Promise<void>;
}[] = [
  {
    name: "Restore your saved settings", request: "POST /api/v1/takeover/restore-saved", answer: routerFailed,
    arrive: async () => {
      mockTakeover(offering(SAVED));
      show();
      await screen.findByRole("button", { name: "Restore your saved settings" });
    },
    press: () => userEvent.click(screen.getByRole("button", { name: "Restore your saved settings" })),
  },
  {
    name: "Continue on the settings step", request: "POST /api/v1/takeover/review", answer: reviewFailed,
    arrive: async () => {
      mockTakeover(configuredWith(intentYaml), { onPost: () => configuredWith(intentYaml) });
      show();
      await screen.findByLabelText("Wi-Fi name");
    },
    press: () => userEvent.click(screen.getByRole("button", { name: "Continue" })),
  },
  {
    name: "Set up my router", request: "POST /api/v1/takeover/confirm", answer: routerFailed,
    arrive: async () => {
      const card = await showReview();
      await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "take over");
    },
    press: () => userEvent.click(screen.getByRole("button", { name: "Set up my router" })),
  },
  {
    name: "Check it again", request: "POST /api/v1/takeover/review", answer: reviewFailed,
    arrive: async () => {
      const card = await showReview();
      answerWith("POST /api/v1/takeover/confirm", 409,
        { error: "This review has expired. Check it again.", code: "review-expired" });
      await userEvent.type(within(card).getByLabelText('Type "take over" to confirm'), "take over");
      await userEvent.click(within(card).getByRole("button", { name: "Set up my router" }));
      await within(card).findByRole("button", { name: "Check it again" });
    },
    press: () => userEvent.click(screen.getByRole("button", { name: "Check it again" })),
  },
  {
    name: "Try again on the failure step", request: "POST /api/v1/takeover/recover", answer: routerFailed,
    arrive: async () => {
      mockTakeover({ active: true, state: "failed", step: "render", classification: "nothing-changed",
        error: "the router did not accept the new configuration", facts: preflight, messages: [], needsPassword: false });
      show();
      await screen.findByRole("heading", { name: "Nothing on your router has changed" });
    },
    press: () => userEvent.click(screen.getByRole("button", { name: "Try again" })),
  },
  {
    name: "the re-read after Check again", request: "GET /api/v1/takeover", answer: routerFailed,
    arrive: async () => {
      mockTakeover({ active: true, state: "failed", step: "wait", classification: "unreachable",
        error: "The router did not come back within 5m0s.", facts: preflight, messages: [], needsPassword: false });
      show();
      await screen.findByRole("heading", { name: "The router has not come back" });
    },
    press: () => userEvent.click(screen.getByRole("button", { name: "Check again" })),
  },
  {
    name: "Stop this set-up", request: "DELETE /api/v1/takeover", answer: routerFailed,
    arrive: async () => {
      mockTakeover({ id: 7, active: true, state: "preflight", step: "preflight", facts: preflight,
        intent: intentYaml, messages: [{ jobId: 7, step: "preflight", status: "ok" }], needsPassword: false });
      show();
      await userEvent.click(await screen.findByRole("button", { name: "Stop this set-up" }));
    },
    press: () => userEvent.click(screen.getByRole("button", { name: "Confirm" })),
  },
];

test.each(failedRequests)("$name, failed, says the sentence with Technical details", async (row) => {
  await row.arrive();
  answerWith(row.request, 502, row.answer);
  await row.press();
  await saysWithDetails(row.answer);
});

// ── M5c: the time zone and the country are chosen from lists (spec §2.8) ────

// The wizard's answer to a PUT of its settings, which the tests below read.
const configuredWith = (intent: string) => ({ active: true, state: "configured", step: "preflight", facts: preflight,
  intent, messages: [], needsPassword: false });

// mockNetworkStep opens the wizard on what it found in intent, and collects
// the settings each PUT of the network step sends.
function mockNetworkStep(intent: string): string[] {
  const sent: string[] = [];
  mockTakeover({ ...configuredWith(intent), state: "preflight" }, {
    onPost: (u, b) => {
      if (u.endsWith("/takeover/intent")) sent.push(JSON.parse(b).intent);
      return configuredWith(intent);
    },
  });
  return sent;
}

const optionsOf = (select: HTMLElement) => within(select).getAllByRole("option").map((o) => o.textContent);

// Etc/GMT+1 is a time zone the router knows and the rules accept, and not
// one the list offers: it stays on show as it is, never silently replaced by
// the list's first entry.
test("the time zone is chosen from the router's list, and a stored one the list lacks stays on show", async () => {
  const sent = mockNetworkStep(intentYaml.replace("timezone: Europe/London", "timezone: Etc/GMT+1"));
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  const zone = screen.getByLabelText("Time zone");
  await within(zone).findByRole("option", { name: "UTC" });
  expect(optionsOf(zone)).toEqual([...CHOICES.timeZones, "Etc/GMT+1"]);
  expect(zone).toHaveValue("Etc/GMT+1");
  await userEvent.selectOptions(zone, "Asia/Kolkata");
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(sent).toHaveLength(1));
  expect((parseYamlDocument(sent[0]).get("router") as YMap).get("timezone")).toBe("Asia/Kolkata");
});

// UK 5.8 fixed is on the router's own list and the rules accept it, but it is
// a regional setting the list leaves out: a document that has it keeps it on
// show. A router is in one country, so the one chosen goes to every radio.
test("the country is chosen from the router's list, a stored one the list lacks stays on show, and every radio gets it", async () => {
  const sent = mockNetworkStep(defaultsIntent.replaceAll('country: ""', "country: UK 5.8 fixed"));
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  const country = screen.getByLabelText("Country");
  await within(country).findByRole("option", { name: "India" });
  expect(optionsOf(country)).toEqual([...CHOICES.countries, "UK 5.8 fixed"]);
  expect(country).toHaveValue("UK 5.8 fixed");
  await userEvent.selectOptions(country, "India");
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(sent).toHaveLength(1));
  const radios = (parseYamlDocument(sent[0]).get("wifi") as YMap).get("radios") as YMap;
  expect([...radios.values()].map((r) => (r as YMap).get("country"))).toEqual(["India", "India"]);
});

// A document with no time zone has none chosen for the household: the select
// says so, and the choice cannot be taken back to nothing.
test("a time zone the document lacks is not chosen for the household", async () => {
  mockNetworkStep(intentYaml.replace(", timezone: Europe/London", ""));
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  const zone = screen.getByLabelText("Time zone");
  await within(zone).findByRole("option", { name: "UTC" });
  expect(zone).toHaveDisplayValue("Not chosen yet");
  expect(within(zone).getByRole("option", { name: "Not chosen yet" })).toBeDisabled();
  expect(optionsOf(zone)).toEqual(["Not chosen yet", ...CHOICES.timeZones]);
});

// The lists come from Amberwall. A read that fails says so beside them and
// offers them again, and the stored values stay chosen meanwhile.
test("lists that fail to load say so, keep the stored values chosen, and load on Try again", async () => {
  const sent = mockNetworkStep(intentYaml);
  let down = true;
  const inner = globalThis.fetch;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    if (down && String(url).endsWith("/intent/choices")) throw new TypeError("Failed to fetch");
    return inner(url, init);
  }));
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  expect(await screen.findByText(
    "Amberwall could not load the time zones, countries, channels and widths to choose from: Amberwall can't be reached from this browser",
  )).toBeInTheDocument();
  expect(optionsOf(screen.getByLabelText("Time zone"))).toEqual(["Europe/London"]);
  expect(screen.getByLabelText("Time zone")).toHaveValue("Europe/London");
  down = false;
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  await within(screen.getByLabelText("Time zone")).findByRole("option", { name: "UTC" });
  expect(screen.queryByText(/could not load the time zones/)).not.toBeInTheDocument();
  expect(screen.getByLabelText("Time zone")).toHaveValue("Europe/London");
  // Try again sits inside the step's form, and only reads.
  expect(sent).toHaveLength(0);
});

// PW-51: the radio cards under More settings offer what the server accepts,
// from the read the step's own lists come from: each band's channels, in MHz,
// and its widths.
test("the radio cards under More settings offer each band's channels and widths", async () => {
  mockNetworkStep(defaultsIntent);
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  await userEvent.click(screen.getByText("More settings"));
  const radio = screen.getByRole("heading", { name: "5 GHz radio" }).closest(".card") as HTMLElement;
  await within(radio).findByRole("option", { name: "5745 MHz" });
  expect(optionsOf(within(radio).getByLabelText("Channel"))).toEqual(["Automatic", "5180 MHz", "5200 MHz", "5745 MHz"]);
  expect(optionsOf(within(radio).getByLabelText("Channel width"))).toEqual(["20 MHz", "20/40 MHz", "20/40/80 MHz"]);
});

// ── Launch safety: the country and the time zone, asked (spec T9) ───────────

// PLACES is CHOICES with the places the tests below put the browser in, spelt
// as the router's own lists spell them: Czech is RouterOS's name for the
// country a browser calls Czechia.
const PLACES: IntentChoices = {
  ...CHOICES,
  timeZones: ["Asia/Kolkata", "Europe/London", "Europe/Paris", "UTC"],
  countries: ["Czech", "France", "India", "United Kingdom", "United States"],
};

// inBrowser puts this browser somewhere: its time zone, as every
// DateTimeFormat reports it, and its languages, in order. Both go back when
// the test finishes.
function inBrowser(timeZone: string, languages: string[]) {
  const resolved = Intl.DateTimeFormat.prototype.resolvedOptions;
  const zone = vi.spyOn(Intl.DateTimeFormat.prototype, "resolvedOptions")
    .mockImplementation(function (this: Intl.DateTimeFormat) {
      return { ...resolved.call(this), timeZone };
    });
  const tags = vi.spyOn(navigator, "languages", "get").mockReturnValue(languages);
  onTestFinished(() => {
    zone.mockRestore();
    tags.mockRestore();
  });
}

// mockPlaces opens the wizard on intent with PLACES for the lists, and
// collects the settings each PUT of the network step sends.
function mockPlaces(status: Partial<TakeoverStatus> & { intent: string }): string[] {
  const sent: string[] = [];
  mockTakeover({ ...configuredWith(status.intent), ...status, state: "preflight" }, {
    onGet: (u) => (u.endsWith("/intent/choices") ? PLACES : undefined),
    onPost: (u, b) => {
      if (u.endsWith("/takeover/intent")) sent.push(JSON.parse(b).intent);
      return configuredWith(status.intent);
    },
  });
  return sent;
}

// openNetworkStep presses the found step's Continue and waits for the lists.
async function openNetworkStep() {
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  await within(screen.getByLabelText("Time zone")).findByRole("option", { name: "UTC" });
}

// suggestions is every suggestion button on the step, by its words.
const suggestions = () => screen.queryAllByRole("button", { name: /^Use / }).map((b) => b.textContent);

const USE_PARIS = "Use Europe/Paris (this browser's time zone)";
const USE_FRANCE = "Use France (this browser's region)";

// A suggestion is never a preselection (decisions DS1): the settings Start
// offers hold neither, both selects say so, and Continue sends neither.
test("the settings Start offers choose no country and no time zone, and the browser's suggestions do not choose them", async () => {
  inBrowser("Europe/Paris", ["fr-FR", "fr"]);
  const sent = mockPlaces({ intent: defaultsIntent });
  show();
  await openNetworkStep();
  const zone = screen.getByLabelText("Time zone");
  const country = screen.getByLabelText("Country");
  expect(zone).toHaveDisplayValue("Not chosen yet");
  expect(country).toHaveDisplayValue("Not chosen yet");
  expect(optionsOf(zone)).toEqual(["Not chosen yet", ...PLACES.timeZones]);
  expect(optionsOf(country)).toEqual(["Not chosen yet", ...PLACES.countries]);
  expect(suggestions()).toEqual([USE_FRANCE, USE_PARIS]);
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(sent).toHaveLength(1));
  const doc = parseYamlDocument(sent[0]);
  expect((doc.get("router") as YMap).get("timezone")).toBe("");
  const radios = (doc.get("wifi") as YMap).get("radios") as YMap;
  expect([...radios.values()].map((r) => (r as YMap).get("country"))).toEqual(["", ""]);
});

// The button goes once its select holds a place, so it hands the focus on
// rather than dropping it: to the select, which now says what it chose.
test("a suggestion, pressed, chooses its place, hands the focus to its select and goes", async () => {
  inBrowser("Europe/Paris", ["fr-FR", "fr"]);
  const sent = mockPlaces({ intent: defaultsIntent });
  show();
  await openNetworkStep();
  await userEvent.click(screen.getByRole("button", { name: USE_PARIS }));
  const zone = screen.getByLabelText("Time zone");
  expect(zone).toHaveValue("Europe/Paris");
  expect(document.activeElement).toBe(zone);
  expect(suggestions()).toEqual([USE_FRANCE]);
  await userEvent.click(screen.getByRole("button", { name: USE_FRANCE }));
  const country = screen.getByLabelText("Country");
  expect(country).toHaveValue("France");
  expect(document.activeElement).toBe(country);
  expect(suggestions()).toEqual([]);
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(sent).toHaveLength(1));
  const doc = parseYamlDocument(sent[0]);
  expect((doc.get("router") as YMap).get("timezone")).toBe("Europe/Paris");
  const radios = (doc.get("wifi") as YMap).get("radios") as YMap;
  expect([...radios.values()].map((r) => (r as YMap).get("country"))).toEqual(["France", "France"]);
});

// Each row is one reason for a suggestion or for none. The time zone is the
// browser's own, offered when the router's list has it. The country is the
// region of the first language tag that has one, looked up by its code in the
// router's spelling, and offered only when the list has exactly that name.
test.each([
  { why: "the first tag with a region", zone: "Europe/Paris", languages: ["fr", "en-GB", "fr-FR"],
    want: ["Use United Kingdom (this browser's region)", USE_PARIS] },
  { why: "a country the router spells its own way", zone: "Europe/Paris", languages: ["cs-CZ"],
    want: ["Use Czech (this browser's region)", USE_PARIS] },
  { why: "no tag with a region", zone: "Europe/Paris", languages: ["fr", "en"], want: [USE_PARIS] },
  { why: "a first region and a time zone the lists lack", zone: "Asia/Tokyo", languages: ["de-AT", "fr-FR"],
    want: [] },
])("suggestions: $why", async ({ zone, languages, want }) => {
  inBrowser(zone, languages);
  mockPlaces({ intent: defaultsIntent });
  show();
  await openNetworkStep();
  expect(suggestions()).toEqual(want);
});

// With no country to offer, the field is as it always starts: no suggestion
// and no error. The country is the household's to choose from the whole list,
// and Continue sends their choice to every radio.
test.each([
  { why: "names no region", languages: ["fr"] },
  { why: "names a region that is no country", languages: ["es-419"] },
])("a browser that $why leaves the country to the household", async ({ languages }) => {
  inBrowser("Europe/Paris", languages);
  const sent = mockPlaces({ intent: defaultsIntent });
  show();
  await openNetworkStep();
  const country = screen.getByLabelText("Country");
  expect(suggestions()).toEqual([USE_PARIS]);
  expect(country).not.toHaveAttribute("aria-invalid");
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(optionsOf(country)).toEqual(["Not chosen yet", ...PLACES.countries]);
  await userEvent.selectOptions(country, "India");
  expect(country).toHaveValue("India");
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(sent).toHaveLength(1));
  const radios = (parseYamlDocument(sent[0]).get("wifi") as YMap).get("radios") as YMap;
  expect([...radios.values()].map((r) => (r as YMap).get("country"))).toEqual(["India", "India"]);
});

// A place already chosen, by the household or in settings they kept, is
// theirs: no suggestion offers to change it.
test("a country and a time zone already chosen get no suggestion", async () => {
  inBrowser("Europe/Paris", ["fr-FR", "fr"]);
  mockPlaces({ intent: defaultsIntent.replace('timezone: ""', "timezone: Asia/Kolkata").replaceAll('country: ""', "country: India") });
  show();
  await openNetworkStep();
  expect(screen.getByLabelText("Time zone")).toHaveValue("Asia/Kolkata");
  expect(screen.getByLabelText("Country")).toHaveValue("India");
  expect(suggestions()).toEqual([]);
});

// The country rule is per radio (internal/intent/lists.go), so a router with
// no radio has no country to choose.
test("a router with no Wi-Fi asks only for the time zone", async () => {
  inBrowser("Europe/Paris", ["fr-FR", "fr"]);
  mockPlaces({ facts: rb5009Preflight, intent: rb5009Intent.replace(", timezone: Europe/London", "") });
  show();
  await openNetworkStep();
  expect(screen.getByLabelText("Time zone")).toHaveDisplayValue("Not chosen yet");
  expect(screen.queryByLabelText("Country")).not.toBeInTheDocument();
  expect(suggestions()).toEqual([USE_PARIS]);
});

// ── The internet port (Any MikroTik spec D2, task 19) ───────────────────

// foundWith is the found step's status with the finder's own answers laid
// over the shared fixture: internet and links are facts, not status fields.
function foundWith(overlay: { internet?: { port?: string; state: string }; links?: Record<string, boolean> }) {
  return { active: true, state: "preflight", step: "preflight",
    facts: { ...preflight, ...overlay }, intent: intentYaml, messages: [], needsPassword: false };
}

// The first screen's Internet line, in the finder's three states (spec D2).
test("the internet line says what the finder found", async () => {
  for (const [state, line] of [
    ["connected", "Comes in on ether1"],
    ["configured", "Set up on ether1, but not connected now"],
  ] as const) {
    mockTakeover(foundWith({ internet: { port: "ether1", state } }));
    const { unmount } = show();
    expect(await screen.findByText(line, { exact: false })).toBeInTheDocument();
    unmount();
  }
  // ether2's link is down: a cable in a port is not the same as a port.
  mockTakeover(foundWith({ internet: { state: "unknown" }, links: { ether1: true, ether2: false, ether3: true } }));
  show();
  expect(await screen.findByText(/couldn't tell\. Ports with a cable in: ether1, ether3\./)).toBeInTheDocument();
});

// A blocked router's found card (whole-branch review R21): the finder never
// ran, so there is no Internet line to show — the line said "Amberwall
// couldn't tell." beside the very blocker that did tell. The rest of the
// card stays.
test("a blocked router's found card has no Internet line", async () => {
  mockTakeover({ active: true, state: "preflight", step: "preflight", needsPassword: false, messages: [],
    facts: { ...preflight, internet: { state: "unknown" }, links: { ether1: true },
      blocker: "internet-vlan", blockerHelp: "The internet comes in on a VLAN, which Amberwall can't set up." } });
  show();
  const card = (await screen.findByRole("heading", { name: "What we found" })).closest(".aw-card") as HTMLElement;
  expect(within(card).queryByText("Internet")).not.toBeInTheDocument();
  expect(within(card).getByText(/hAP ax\^3/)).toBeInTheDocument();
});

// The same line's ports (whole-branch review R21): the order a household
// counts sockets in, ether2 before ether10 — not the map order the JSON's
// sorted keys arrive in.
test("ports with a cable in are named in natural order", async () => {
  mockTakeover(foundWith({ internet: { state: "unknown" },
    links: { ether1: true, ether10: true, ether2: true } }));
  show();
  expect(await screen.findByText(/couldn't tell\. Ports with a cable in: ether1, ether2, ether10\./)).toBeInTheDocument();
});

// The found card on a stale job (whole-branch review R22): the facts are an
// older look's, with no hardware part, so the card said "No Wi-Fi radio" of
// an ax3 and showed an empty Internet row. The stale card already asks for
// the new look; the hardware, radio and Internet lines go with it.
test("the found card on an out-of-date look shows no hardware, radio or Internet lines", async () => {
  mockTakeover({ active: true, state: "preflight", step: "preflight", facts: preflight,
    intent: maskedYaml, messages: [{ step: "preflight", status: "ok" }], needsPassword: false,
    factsOutOfDate: true });
  show();
  const card = (await screen.findByRole("heading", { name: "What we found" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByText(/has been updated since it looked at this router/)).toBeInTheDocument();
  expect(within(card).queryByText("Model")).not.toBeInTheDocument();
  expect(within(card).queryByText("Internet")).not.toBeInTheDocument();
  expect(within(card).queryByText("Wi-Fi")).not.toBeInTheDocument();
  // The software line is not one the stale card sends away: the review
  // names the hardware, radio and Internet lines, and this one stays.
  expect(within(card).getByText(/RouterOS 7\.24\.1/)).toBeInTheDocument();
});

// The settings step's field, above the Wi-Fi block, set to the found port.
test("the internet port is a choice of the router's ports", async () => {
  mockTakeover(foundWith({ internet: { port: "ether1", state: "connected" } }));
  const { unmount } = show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  const wan = screen.getByLabelText("Internet port");
  expect(wan).toHaveValue("ether1");
  expect(optionsOf(wan)).toEqual(["ether1", "ether2", "ether3", "ether4", "ether5"]);
  // Above the Wi-Fi block: the Wi-Fi name field follows it in the document.
  expect(wan.compareDocumentPosition(screen.getByLabelText("Wi-Fi name")) & Node.DOCUMENT_POSITION_FOLLOWING)
    .toBeTruthy();
  unmount();
  // Without the finder's answer, it starts at the port the offered settings
  // name.
  mockTakeover(configuredWith(defaultsIntent));
  show();
  await waitFor(() => expect(screen.getByLabelText("Internet port")).toHaveValue("ether1"));
});

// Another pick moves both ports: the old joins the main network, the new
// leaves whatever network had it (spec D2). The base facts name no port for
// the internet cable, so this is the move with no cable port known.
test("another pick moves the ports", async () => {
  const sent = mockNetworkStep(defaultsIntent);
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  await waitFor(() => expect(screen.getByLabelText("Internet port")).toHaveValue("ether1"));
  await userEvent.selectOptions(screen.getByLabelText("Internet port"), "ether3");
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(sent).toHaveLength(1));
  const tree = parseYamlDocument(sent[0]);
  expect((tree.get("wan") as YMap).get("interface")).toBe("ether3");
  const main = findByKey(tree.get("networks"), "main");
  expect(main).toBeDefined();
  const ports = main?.get("ports") as unknown as string[];
  expect(ports).toContain("ether1");
  expect(ports).not.toContain("ether3");
});

// The warning and the refusal show under the field (spec D2).
test("the port move warns, and a moved port on the wan side is refused", async () => {
  const movedWarning =
    "Your internet cable is in ether1 now. After the change it will come in on ether3, so move the cable across.";
  const wanRefusal = {
    path: "wan.interface",
    message: "The computer running Amberwall reaches this router through ether1, so the internet can't move to ether3.",
  };
  mockTakeover({ ...configuredWith(defaultsIntent),
    warnings: [{ path: "wan.interface", message: movedWarning }] });
  show();
  await waitFor(() => expect(screen.getByLabelText("Internet port")).toHaveValue("ether1"));
  expect(screen.getByText(movedWarning)).toBeInTheDocument();
  refuseWrites(400, refusal(wanRefusal));
  await userEvent.selectOptions(screen.getByLabelText("Internet port"), "ether3");
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  const wan = screen.getByLabelText("Internet port");
  await waitFor(() => expect(wan).toHaveAttribute("aria-invalid", "true"));
  // The refusal joins the move warning in the field's description
  // (whole-branch review R18).
  expect(wan).toHaveAccessibleDescription(`${movedWarning} ${wanRefusal.message}`);
  expect(screen.getByRole("alert")).toHaveTextContent(wanRefusal.message);
});

// portsOf is one network's ports in a sent document — five assertions
// across the three port-move tests below read it, in lockstep.
const portsOf = (tree: YMap, key: string) =>
  (findByKey(tree.get("networks"), key)?.get("ports") ?? []) as unknown as string[];

// movedDoc is the document the server stored after the household moved the
// internet off ether1, the port the cable is in (what the web itself sends on
// that pick): wan names the pick, ether3 unless a test says otherwise, and
// the main network holds main, which leaves ether1 out.
function movedDoc(wan = "ether3", main = ["ether2", "ether4", "ether5"]): string {
  const t = parseYamlDocument(defaultsIntent);
  (t.get("wan") as YMap).set("interface", wan);
  findByKey(t.get("networks"), "main")!.set("ports", main);
  return stringifyYaml(t) + "\n";
}

// A reload at the settings step after picking ether3 (whole-branch review
// R15, PROBE 1): the field seeds from the STORED settings, so the pick
// stands on the screen, and Continue with nothing touched sends ether3 with
// the ports unchanged — not ether1, quietly moving the ports back.
test("a reload at the settings step keeps the picked internet port, and Continue moves nothing", async () => {
  const stored = movedDoc();
  const moveWarning = "Your internet cable is in ether1 now. When the router restarts, move it to ether3. "
    + "Until you do, the router has no internet, and the set-up waits for it.";
  const st = { ...configuredWith(stored),
    facts: { ...preflight, internet: { port: "ether1", state: "connected", path: ["ether1"] } },
    warnings: [{ path: "wan.interface", message: moveWarning }] };
  const sent: string[] = [];
  mockTakeover(st, { onPost: (u, b) => {
    if (u.endsWith("/takeover/intent")) sent.push(JSON.parse(b).intent);
    return u.endsWith("/takeover/review")
      ? { dryRun: "", script: "", routerBackup: "b", phrase: "take over" }
      : st;
  } });
  show();
  await waitFor(() => expect(screen.getByLabelText("Internet port")).toHaveValue("ether3"));
  // The warning under the field is the one the stored pick earns.
  expect(screen.getByText(moveWarning)).toBeInTheDocument();
  // More settings' own view of the same setting agrees with the field.
  const card = screen.getByRole("heading", { name: "Internet connection" }).parentElement as HTMLElement;
  expect(within(card).getByText("Internet port").nextElementSibling).toHaveTextContent("ether3");
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(sent).toHaveLength(1));
  const t = parseYamlDocument(sent[0]);
  expect((t.get("wan") as YMap).get("interface")).toBe("ether3");
  expect(portsOf(t, "main")).toEqual(["ether2", "ether4", "ether5"]);
});

// Restored settings whose internet port this router lacks (whole-branch
// review R16, PROBE 3): settings saved on another router with the internet
// on ether8, as an RB5009's might be, restored here. The server lists
// internet-port-not-on-router at wan.interface for the household to choose
// another port (spec D1); each pick sends main WITHOUT the missing port —
// adding it is refused at networks[main].ports, and every choice refused
// leaves the restore no way out but Stop this set-up.
test("restored settings whose internet port this router lacks send main without it, pick after pick", async () => {
  const t0 = parseYamlDocument(defaultsIntent);
  (t0.get("wan") as YMap).set("interface", "ether8");
  findByKey(t0.get("networks"), "main")!.set("ports", ["ether1", "ether2", "ether3", "ether4", "ether5"]);
  const restoredDoc = stringifyYaml(t0) + "\n";
  const notOnRouter = {
    path: "wan.interface",
    message: "This router has no port called 'ether8', so the internet can't come in on it.",
  };
  const st = { ...configuredWith(restoredDoc), problems: [notOnRouter] };
  const sent: string[] = [];
  mockTakeover(st, { onPost: (u, b) => {
    if (u.endsWith("/takeover/intent")) sent.push(JSON.parse(b).intent);
    return u.endsWith("/takeover/review")
      ? { dryRun: "", script: "", routerBackup: "b", phrase: "take over" }
      : st;
  } });
  show();
  // The stored port is no router port of this one's, so the field starts at
  // the finder's port instead.
  await waitFor(() => expect(screen.getByLabelText("Internet port")).toHaveValue("ether1"));
  const wan = screen.getByLabelText("Internet port");
  const picks = ["ether1", "ether2", "ether3", "ether4", "ether5"];
  for (const [i, pick] of picks.entries()) {
    await userEvent.selectOptions(wan, pick);
    await userEvent.click(screen.getByRole("button", { name: "Continue" }));
    await waitFor(() => expect(sent.length).toBeGreaterThan(i));
    const t = parseYamlDocument(sent[sent.length - 1]);
    expect((t.get("wan") as YMap).get("interface")).toBe(pick);
    expect(portsOf(t, "main")).not.toContain("ether8");
  }
});

// The old port ticked into the guest network, then the move (whole-branch
// review R17, PROBE 2): the port already has a network, so the move must
// not land it in main too — the server refuses a port on two networks as
// port-duplicate. The base facts name no port for the internet cable, so
// this too is the move with no cable port known.
test("the old port ticked into another network is not moved into main too", async () => {
  const sent = mockNetworkStep(defaultsIntent);
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  await waitFor(() => expect(screen.getByLabelText("Internet port")).toHaveValue("ether1"));
  await userEvent.selectOptions(screen.getByLabelText("Internet port"), "ether3");
  const guest = screen.getByRole("heading", { name: "Guests" }).parentElement as HTMLElement;
  const box = within(guest).getByLabelText("ether1");
  expect(box).toBeEnabled();
  await userEvent.click(box);
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(sent).toHaveLength(1));
  const t = parseYamlDocument(sent[0]);
  expect((t.get("wan") as YMap).get("interface")).toBe("ether3");
  expect(portsOf(t, "guest")).toContain("ether1");
  expect(portsOf(t, "main")).not.toContain("ether1");
});

// mockCableInEther1 opens the settings step on stored, with the internet
// cable found in ether1, and collects the settings each PUT sends.
function mockCableInEther1(stored: string): string[] {
  const st = { ...configuredWith(stored), facts: { ...preflight, internet: { port: "ether1", state: "connected" } } };
  const sent: string[] = [];
  mockTakeover(st, { onPost: (u, b) => {
    if (u.endsWith("/takeover/intent")) sent.push(JSON.parse(b).intent);
    return u.endsWith("/takeover/review")
      ? { dryRun: "", script: "", routerBackup: "b", phrase: "take over" }
      : st;
  } });
  return sent;
}

// The cable is in ether1 and the household picks ether3. Until the cable
// moves, a network on ether1 would have the router hand out addresses on
// its internet side, so ether1 joins no network, and no card offers it.
test("another pick leaves the cable's port on no network", async () => {
  const sent = mockCableInEther1(defaultsIntent);
  show();
  await waitFor(() => expect(screen.getByLabelText("Internet port")).toHaveValue("ether1"));
  await userEvent.selectOptions(screen.getByLabelText("Internet port"), "ether3");
  for (const name of ["Home", "Guests"]) {
    const card = screen.getByRole("heading", { name }).parentElement as HTMLElement;
    expect(within(card).queryByLabelText("ether1"), name).toBeNull();
  }
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(sent).toHaveLength(1));
  const t = parseYamlDocument(sent[0]);
  expect((t.get("wan") as YMap).get("interface")).toBe("ether3");
  expect(portsOf(t, "main")).toEqual(["ether2", "ether4", "ether5"]);
  expect(portsOf(t, "guest")).toEqual([]);
});

// Settings stored before that rule, or restored ones, can list the cable's
// port on a network. The server refuses them, so the box stays on show for
// the household to untick.
test("a stored cable's port in a network stays on show so it can be unticked", async () => {
  const sent = mockCableInEther1(movedDoc("ether3", ["ether2", "ether4", "ether5", "ether1"]));
  show();
  await waitFor(() => expect(screen.getByLabelText("Internet port")).toHaveValue("ether3"));
  const home = screen.getByRole("heading", { name: "Home" }).parentElement as HTMLElement;
  const box = within(home).getByLabelText("ether1");
  expect(box).toBeChecked();
  await userEvent.click(box);
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(sent).toHaveLength(1));
  expect(portsOf(parseYamlDocument(sent[0]), "main")).toEqual(["ether2", "ether4", "ether5"]);
});

// ether1 (the cable's port), then ether2, then ether3. The first move was
// stored before that rule, with ether1 in main. The second still puts ether2
// into main, since the cable is not in ether2, and takes ether1 out.
test("a third pick still moves the second into main", async () => {
  const sent = mockCableInEther1(movedDoc("ether2", ["ether3", "ether4", "ether5", "ether1"]));
  show();
  await waitFor(() => expect(screen.getByLabelText("Internet port")).toHaveValue("ether2"));
  await userEvent.selectOptions(screen.getByLabelText("Internet port"), "ether3");
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(sent).toHaveLength(1));
  const t = parseYamlDocument(sent[0]);
  expect((t.get("wan") as YMap).get("interface")).toBe("ether3");
  expect(portsOf(t, "main")).toEqual(["ether4", "ether5", "ether2"]);
});

// The move warning is the internet port's accessible description
// (whole-branch review R18, PROBE 4), the way the subnet warning is its
// field's (NetworkForm), and the refusal joins it when both show.
test("the move warning is the internet port's description, with the refusal beside it", async () => {
  const moveWarning = "Your internet cable is in ether1 now. When the router restarts, move it to ether3. "
    + "Until you do, the router has no internet, and the set-up waits for it.";
  const wanRefusal = {
    path: "wan.interface",
    message: "The computer running Amberwall reaches this router through ether1, so the internet can't move to ether3.",
  };
  const st = { ...configuredWith(movedDoc()),
    facts: { ...preflight, internet: { port: "ether3", state: "connected" } },
    warnings: [{ path: "wan.interface", message: moveWarning }] };
  mockTakeover(st, { onPost: () => st });
  show();
  await waitFor(() => expect(screen.getByLabelText("Internet port")).toHaveValue("ether3"));
  expect(screen.getByLabelText("Internet port")).toHaveAccessibleDescription(moveWarning);
  refuseWrites(400, refusal(wanRefusal));
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  const wan = screen.getByLabelText("Internet port");
  await waitFor(() => expect(wan).toHaveAttribute("aria-invalid", "true"));
  expect(wan).toHaveAccessibleDescription(`${moveWarning} ${wanRefusal.message}`);
});

// The server's own refusal of the settings Start offers, unchanged
// (internal/intent's time-zone-required and country-required, which
// PutIntent runs), with a problem the internet-port field says under
// itself (Any MikroTik spec D2) after them.
const NO_TIME_ZONE = { path: "router.timezone", message: "The router needs a time zone, like Europe/London." };
const NO_COUNTRY_2G = {
  path: "wifi.radios[2g].country",
  message: "The 2.4 GHz radio needs the country the router is in, like United Kingdom.",
};
const NO_COUNTRY_5G = {
  path: "wifi.radios[5g].country",
  message: "The 5 GHz radio needs the country the router is in, like United Kingdom.",
};

test("Continue with neither chosen says each refusal beside its field", async () => {
  mockPlaces({ intent: defaultsIntent });
  refuseWrites(400, refusal(NO_TIME_ZONE, NO_COUNTRY_2G, NO_COUNTRY_5G, NO_SUCH_PORT));
  show();
  await openNetworkStep();
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  const zone = screen.getByLabelText("Time zone");
  const country = screen.getByLabelText("Country");
  const wan = screen.getByLabelText("Internet port");
  await waitFor(() => expect(zone).toHaveAttribute("aria-invalid", "true"));
  expect(zone).toHaveAccessibleDescription(NO_TIME_ZONE.message);
  expect(country).toHaveAttribute("aria-invalid", "true");
  expect(country).toHaveAccessibleDescription(`${NO_COUNTRY_2G.message} ${NO_COUNTRY_5G.message}`);
  expect(wan).toHaveAttribute("aria-invalid", "true");
  expect(wan).toHaveAccessibleDescription(NO_SUCH_PORT.message);
  // In the document's order: the internet port above the Wi-Fi block, then
  // the country's, then the time zone's.
  expect(screen.getAllByRole("alert").map((a) => a.textContent)).toEqual([
    NO_SUCH_PORT.message, `${NO_COUNTRY_2G.message} ${NO_COUNTRY_5G.message}`, NO_TIME_ZONE.message,
  ]);
});

// A refusal at a network's subnet, such as the server's refusal of a range
// the router in front already uses (at networks[<key>].subnet), is said under
// that network's Subnet field in More settings. The section opens, and the
// focus goes to the field. A path no card holds stays on the step's line.
const OVERLAP = "Your other router already uses 192.168.88.0/24, so this router's networks can't use it too. " +
  "Choose a different range.";
const overlapAt = (path: string) => ({ path, message: OVERLAP });

const moreSettings = () => screen.getByText("More settings").closest("details") as HTMLDetailsElement;

// subnetOf is the More settings card of the network called name, and its
// Subnet field.
const subnetOf = (name: string) => {
  const card = screen.getByRole("heading", { name }).closest(".card") as HTMLElement;
  return { card, subnet: within(card).getByLabelText("Subnet") };
};

// continueIntoRefusal opens the network step on Defaults' settings, More
// settings closed, and presses Continue into a refusal of these problems.
async function continueIntoRefusal(...problems: { path: string; message: string }[]) {
  mockNetworkStep(defaultsIntent);
  refuseWrites(400, refusal(...problems));
  show();
  await openNetworkStep();
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
}

test.each([
  { key: "main", name: "Home", other: "Guests" },
  { key: "guest", name: "Guests", other: "Home" },
])("a network on the upstream's range is refused beside its Subnet field ($name)", async ({ key, name, other }) => {
  await continueIntoRefusal(overlapAt(`networks[${key}].subnet`));
  await waitFor(() => expect(moreSettings().open).toBe(true));
  const { card, subnet } = subnetOf(name);
  expect(subnet).toHaveAttribute("aria-invalid", "true");
  expect(subnet).toHaveAccessibleDescription(OVERLAP);
  // Every alert is the card's own: the step's line says nothing.
  expect(screen.getAllByRole("alert").filter((a) => !card.contains(a))).toEqual([]);
  expect(subnet).toHaveFocus();
  expect(subnetOf(other).subnet).not.toHaveAttribute("aria-invalid");
});

// More settings stays the household's to close: the next refused subnet opens
// it again.
test("a refused subnet opens More settings again after the household closed it", async () => {
  await continueIntoRefusal(overlapAt("networks[main].subnet"));
  await waitFor(() => expect(moreSettings().open).toBe(true));
  await userEvent.click(screen.getByText("More settings"));
  await waitFor(() => expect(moreSettings().open).toBe(false));
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(moreSettings().open).toBe(true));
  expect(subnetOf("Home").subnet).toHaveFocus();
});

// The wizard has no card for the VPN's range, nor for a network without a
// key, whose path names it by its place in the list.
test.each(["vpn.wireguard.subnet", "networks[#1].subnet"])("a refusal at %s stays on the step's line", async (path) => {
  await continueIntoRefusal(overlapAt(path));
  await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent(OVERLAP));
  expect(moreSettings().open).toBe(false);
});

// The renumber warning stays the field's description, with the refusal joined
// after it, as the internet port joins its warning and its refusal.
test("a refused subnet that has the renumber warning is described by both, the warning first", async () => {
  mockTakeover({ active: true, state: "configured", step: "preflight", facts: lanPreflight,
    intent: defaultsIntent, warnings: renumbered, messages: [], needsPassword: false });
  refuseWrites(400, refusal(overlapAt("networks[main].subnet")));
  show();
  await screen.findByRole("heading", { name: "Your network" });
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(moreSettings().open).toBe(true));
  expect(subnetOf("Home").subnet).toHaveAccessibleDescription(`${renumberWarning} ${OVERLAP}`);
});

// Each problem beside its own field, so the step's line says nothing. The
// focus goes to the first refused Subnet in the cards' order, Home's, though
// the server listed the Guests one first; the time zone is above More
// settings, in view.
test("a refused time zone and two refused subnets are each said beside their own field", async () => {
  await continueIntoRefusal(NO_TIME_ZONE, overlapAt("networks[guest].subnet"), overlapAt("networks[main].subnet"));
  await waitFor(() => expect(moreSettings().open).toBe(true));
  const zone = screen.getByLabelText("Time zone");
  const home = subnetOf("Home");
  const guests = subnetOf("Guests");
  expect(zone).toHaveAccessibleDescription(NO_TIME_ZONE.message);
  expect(home.subnet).toHaveAccessibleDescription(OVERLAP);
  expect(guests.subnet).toHaveAccessibleDescription(OVERLAP);
  expect(screen.getAllByRole("alert").filter((a) => !home.card.contains(a) && !guests.card.contains(a))
    .map((a) => a.textContent)).toEqual([NO_TIME_ZONE.message]);
  expect(home.subnet).toHaveFocus();
});

// ── M5c: reset and restore (spec §3.9) ──────────────────────────────────────

// SAVED is the first step's offer: the settings Amberwall kept when it last
// disconnected from a router, recorded at noon, UTC, so the day is the same
// wherever the tests run.
const SAVED = { version: 7, savedAt: "2026-08-28T12:00:00Z" };

// offering is the first step with an offer on it, beside the settings Start
// offered.
const offering = (restore: unknown) => ({ active: true, state: "preflight", step: "preflight", facts: preflight,
  intent: intentYaml, restore, messages: [{ step: "preflight", status: "ok" }], needsPassword: false });

// restoredYaml is the saved settings as the restore's answer shows them: a
// Wi-Fi name and a time zone of their own, and both passwords masked, as every
// answer after Start's masks a password the server holds.
const restoredYaml = maskedYaml
  .replace("name: Amberwall,", "name: The Smiths,")
  .replace("timezone: Europe/London", "timezone: Asia/Kolkata");

// restored is that answer: the set-up moved on to its settings, with what
// doesn't fit this router, if anything.
const restored = (problems?: unknown[]) => ({ ...configuredWith(restoredYaml), problems });

// MISFITS leads the step's line when the settings don't fit this router, with
// the way out for one the network step can't change (PW-70), and NO_5G is a
// second problem from the facts check (spec §2.6), beside the port.
const MISFITS = "Some of your saved settings don't fit this router. Change them before you continue. "
  + "If you can't change one here, choose Stop this set-up, then Start with new settings.";
const NO_5G = { path: "wifi.radios[5g]", message: "This router has no 5 GHz radio." };

test("the first step offers the saved settings beside a fresh start, and says when they were saved", async () => {
  mockTakeover(offering(SAVED));
  show();
  const card = (await screen.findByRole("heading", { name: "What we found" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByText(`Amberwall kept your settings from ${fmtDate(SAVED.savedAt)}, Wi-Fi passwords included.`))
    .toBeInTheDocument();
  expect(within(card).getByRole("button", { name: "Restore your saved settings" })).toBeInTheDocument();
  expect(within(card).getByRole("button", { name: "Start with new settings" })).toBeInTheDocument();
  // The two choices take Continue's place.
  expect(within(card).queryByRole("button", { name: "Continue" })).not.toBeInTheDocument();
});

test("Restore your saved settings asks the server once, and the next step shows the saved settings", async () => {
  mockTakeover(offering(SAVED));
  // The answer waits for the test, so the button can be seen while it works.
  let answer = () => {};
  const inner = globalThis.fetch;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    if (!String(url).endsWith("/takeover/restore-saved")) return inner(url, init);
    await new Promise<void>((resolve) => { answer = resolve; });
    return new Response(JSON.stringify(restored()), { status: 200 });
  }));
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Restore your saved settings" }));
  const working = await screen.findByRole("button", { name: "Restoring…" });
  expect(working).toHaveAttribute("aria-disabled", "true");
  // Nor can the fresh start be chosen while the restore runs.
  expect(screen.getByRole("button", { name: "Start with new settings" })).toHaveAttribute("aria-disabled", "true");
  await userEvent.click(working);
  answer();
  expect(await screen.findByRole("heading", { name: "Your network" })).toBeInTheDocument();
  await waitFor(() => expect(screen.getByLabelText("Wi-Fi name")).toHaveValue("The Smiths"));
  expect(screen.getByLabelText("Wi-Fi password")).toHaveValue("••••••••");
  expect(screen.getByLabelText("Time zone")).toHaveValue("Asia/Kolkata");
  // Settings with nothing out of place put nothing on the step's line.
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(fetchMethods().filter((c) => !c.startsWith("GET "))).toEqual(["POST /api/v1/takeover/restore-saved"]);
});

// Spec §3.9: the Wi-Fi passwords come back as saved. The server holds them
// and shows the placeholder; sent back unchanged, the placeholder keeps them.
test("Continue after a restore sends the saved settings back, their passwords as the placeholder the server keeps", async () => {
  const sent: string[] = [];
  mockTakeover(offering(SAVED), {
    onPost: (u, b) => {
      if (u.endsWith("/takeover/intent")) sent.push(JSON.parse(b).intent);
      return restored();
    },
  });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Restore your saved settings" }));
  await waitFor(() => expect(screen.getByLabelText("Wi-Fi name")).toHaveValue("The Smiths"));
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(sent).toHaveLength(1));
  const doc = parseYamlDocument(sent[0]);
  expect((doc.get("router") as YMap).get("timezone")).toBe("Asia/Kolkata");
  const ssids = (doc.get("wifi") as YMap).get("ssids") as YMap[];
  expect(ssids.map((s) => [s.get("name"), s.get("passphrase")])).toEqual([
    ["The Smiths", "••••••••"],
    ["Amberwall Guest", "••••••••"],
  ]);
});

test("the restore offer says what will be left out", async () => {
  const withLeft = JSON.parse(JSON.stringify(offering(SAVED)));
  withLeft.restore.left = ["Amberwall won't come back on 5 GHz: this router has no 5 GHz radio."];
  mockTakeover(withLeft);
  show();
  const card = (await screen.findByRole("heading", { name: "What we found" })).closest(".aw-card") as HTMLElement;
  const sentence = await within(card).findByText(/won't come back on 5 GHz/);
  // The sentence shows under the offer's, muted.
  expect(sentence).toHaveClass("muted");
  expect(within(card).getByRole("button", { name: "Restore your saved settings" })).toBeInTheDocument();
});

test("Start with new settings takes the settings Amberwall offered, and asks the server nothing", async () => {
  mockTakeover(offering(SAVED));
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Start with new settings" }));
  expect(await screen.findByRole("heading", { name: "Your network" })).toBeInTheDocument();
  expect(screen.getByLabelText("Wi-Fi name")).toHaveValue("Amberwall");
  expect(screen.getByLabelText("Wi-Fi password")).toHaveValue("amber-cedar-harbour-maple-42");
  expect(fetchMethods().filter((c) => !c.startsWith("GET "))).toEqual([]);
});

// Spec §3.9: a restore's settings come back unchecked, and whatever doesn't
// fit this router is listed in place. In the wizard, the place is the step's
// own line, as for a refusal (§2.8).
test("restored settings that don't fit this router are listed on the step's line, every one", async () => {
  mockTakeover(offering(SAVED), { onPost: () => restored([NO_SUCH_PORT, NO_5G]) });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Restore your saved settings" }));
  await screen.findByRole("heading", { name: "Your network" });
  expect(screen.getByRole("alert").textContent).toBe(`${MISFITS} ${NO_SUCH_PORT.message} ${NO_5G.message}`);
});

test("a reload lists them too, and a Continue the checks turn away says its own problems in the list's place", async () => {
  mockTakeover(restored([NO_SUCH_PORT, NO_5G]));
  refuseWrites(400, refusal(NO_5G));
  show();
  await waitFor(() => expect(screen.getByLabelText("Wi-Fi name")).toHaveValue("The Smiths"));
  expect(screen.getByRole("alert").textContent).toBe(`${MISFITS} ${NO_SUCH_PORT.message} ${NO_5G.message}`);
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await waitFor(() => expect(screen.getByRole("alert").textContent).toBe(NO_5G.message));
});

test("a restore the server turns away says why on the step's line, and both choices stay", async () => {
  mockTakeover(offering(SAVED));
  refuseWrites(409, { error: "there are no saved settings to restore", problems: [] });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Restore your saved settings" }));
  expect((await screen.findByRole("alert")).textContent).toBe("there are no saved settings to restore");
  expect(screen.getByRole("button", { name: "Restore your saved settings" })).not.toHaveAttribute("aria-disabled");
  expect(screen.getByRole("button", { name: "Start with new settings" })).toBeInTheDocument();
});

// The step's line is the whole wizard's (§2.8), so what the first step said
// must not be left on it for the next.
test("a restore the server turned away is not said on the next step", async () => {
  mockTakeover(offering(SAVED));
  refuseWrites(409, { error: "there are no saved settings to restore", problems: [] });
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Restore your saved settings" }));
  await screen.findByRole("alert");
  await userEvent.click(screen.getByRole("button", { name: "Start with new settings" }));
  expect(await screen.findByRole("heading", { name: "Your network" })).toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("Restore again after a failure clears the step's line while it runs", async () => {
  mockTakeover(offering(SAVED));
  // The first press never reaches Amberwall; the second waits for the test.
  let presses = 0;
  let answer = () => {};
  const inner = globalThis.fetch;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    if (!String(url).endsWith("/takeover/restore-saved")) return inner(url, init);
    presses++;
    if (presses === 1) throw new TypeError("Failed to fetch");
    await new Promise<void>((resolve) => { answer = resolve; });
    return new Response(JSON.stringify(restored()), { status: 200 });
  }));
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Restore your saved settings" }));
  expect((await screen.findByRole("alert")).textContent).toBe("Amberwall can't be reached from this browser");
  await userEvent.click(screen.getByRole("button", { name: "Restore your saved settings" }));
  await screen.findByRole("button", { name: "Restoring…" });
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  answer();
  await waitFor(() => expect(screen.getByLabelText("Wi-Fi name")).toHaveValue("The Smiths"));
});

// ── PW-70, PW-72: what the done step says of each Wi-Fi password ────────────

// KEPT is what the done step says, after a restore in this tab, for a Wi-Fi
// password the household didn't retype; HIDDEN is what it says for any other
// password this tab doesn't hold in clear.
const KEPT = "Kept from your saved settings — see Manage configuration.";
const HIDDEN = "Hidden after a reload — see Manage configuration.";

// finished is the set-up done with the saved settings in it, its passwords
// masked as in every answer after Start's.
const finished = { ...doneStatus, intent: restoredYaml };

// passwordSaid is what the done step says for one of its two passwords.
const passwordSaid = (term: string) => screen.getByText(term, { selector: "dt" }).nextElementSibling?.textContent;

test("after a restore, the done step says a Wi-Fi password the household didn't retype was kept from the saved settings", async () => {
  let done = false;
  mockTakeover(offering(SAVED), {
    onPost: () => restored(),
    onGet: (u) => (done && u.endsWith("/takeover") ? finished : undefined),
  });
  const { stream } = show();
  await userEvent.click(await screen.findByRole("button", { name: "Restore your saved settings" }));
  await waitFor(() => expect(screen.getByLabelText("Wi-Fi name")).toHaveValue("The Smiths"));
  // The set-up finishes: the last step's event, and the read after it.
  done = true;
  act(() => stream.emit("takeover", { step: "audit", status: "ok" }));
  expect(await screen.findByRole("heading", { name: "Your router is ready" })).toBeInTheDocument();
  expect(passwordSaid("Wi-Fi password")).toBe(KEPT);
  expect(passwordSaid("Guest Wi-Fi password")).toBe(KEPT);
});

// The server masks a retyped password too, but this tab holds it, as it holds
// one it generated, so the done step shows it (PW-72). The password left alone
// is the saved one.
test("a Wi-Fi password retyped after a restore shows on the done step as retyped", async () => {
  let done = false;
  mockTakeover(offering(SAVED), {
    onPost: () => restored(),
    onGet: (u) => (done && u.endsWith("/takeover") ? finished : undefined),
  });
  const { stream } = show();
  await userEvent.click(await screen.findByRole("button", { name: "Restore your saved settings" }));
  const home = await screen.findByLabelText("Wi-Fi password");
  await waitFor(() => expect(home).toHaveValue("••••••••"));
  await userEvent.clear(home);
  await userEvent.type(home, "juniper-lantern-quartz-81");
  done = true;
  act(() => stream.emit("takeover", { step: "audit", status: "ok" }));
  expect(await screen.findByRole("heading", { name: "Your router is ready" })).toBeInTheDocument();
  expect(passwordSaid("Wi-Fi password")).toBe("juniper-lantern-quartz-81");
  expect(passwordSaid("Guest Wi-Fi password")).toBe(KEPT);
  // The same password draws that network's code.
  expect(await screen.findByAltText("Scan this to join The Smiths")).toBeInTheDocument();
});

// After a reload the wizard can't know the settings were restored: the
// network step shows them masked, as after any reload, and so does the done
// step.
test("after a reload, the done step says what it always has, restored settings or not", async () => {
  let done = false;
  mockTakeover(restored(), { onGet: (u) => (done && u.endsWith("/takeover") ? finished : undefined) });
  const { stream } = show();
  await waitFor(() => expect(screen.getByLabelText("Wi-Fi password")).toHaveValue("••••••••"));
  done = true;
  act(() => stream.emit("takeover", { step: "audit", status: "ok" }));
  expect(await screen.findByRole("heading", { name: "Your router is ready" })).toBeInTheDocument();
  expect(passwordSaid("Wi-Fi password")).toBe(HIDDEN);
  expect(passwordSaid("Guest Wi-Fi password")).toBe(HIDDEN);
});

// The first step read back after a reload offers Start's settings masked.
// A restore turned away there, then the fresh start, restored nothing, so the
// done step must not say the passwords were kept from the saved settings.
test("a restore the server turned away is not remembered on the done step", async () => {
  let done = false;
  mockTakeover({ ...offering(SAVED), intent: maskedYaml }, {
    onGet: (u) => (done && u.endsWith("/takeover") ? doneStatus : undefined),
  });
  refuseWrites(409, { error: "there are no saved settings to restore", problems: [] });
  const { stream } = show();
  await userEvent.click(await screen.findByRole("button", { name: "Restore your saved settings" }));
  await screen.findByRole("alert");
  await userEvent.click(screen.getByRole("button", { name: "Start with new settings" }));
  await waitFor(() => expect(screen.getByLabelText("Wi-Fi password")).toHaveValue("••••••••"));
  done = true;
  act(() => stream.emit("takeover", { step: "audit", status: "ok" }));
  expect(await screen.findByRole("heading", { name: "Your router is ready" })).toBeInTheDocument();
  expect(passwordSaid("Wi-Fi password")).toBe(HIDDEN);
  expect(passwordSaid("Guest Wi-Fi password")).toBe(HIDDEN);
});

// The step's line sends the household the long way round for a setting the
// network step can't change: Stop this set-up, then Start with new settings.
// The set-up they start has restored nothing. Its first step can hold Start's
// settings masked, as a later read of it shows them (Check again, on a router
// a blocker stopped, reads it again); Start's answer stands in for that read
// here, so the fresh start seeds the placeholders a restore would.
test("a set-up started again after a restore does not remember it on the done step", async () => {
  let done = false;
  mockTakeover(offering(SAVED), {
    onPost: (u) => (u.endsWith("/takeover/restore-saved") ? restored() : { ...offering(SAVED), intent: maskedYaml }),
    onGet: (u) => (done && u.endsWith("/takeover") ? doneStatus : undefined),
  });
  const { stream } = show();
  await userEvent.click(await screen.findByRole("button", { name: "Restore your saved settings" }));
  await waitFor(() => expect(screen.getByLabelText("Wi-Fi name")).toHaveValue("The Smiths"));
  await userEvent.click(screen.getByRole("button", { name: "Stop this set-up" }));
  await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
  await userEvent.click(await screen.findByRole("button", { name: "Look at my router" }));
  await userEvent.click(await screen.findByRole("button", { name: "Start with new settings" }));
  await waitFor(() => expect(screen.getByLabelText("Wi-Fi password")).toHaveValue("••••••••"));
  done = true;
  act(() => stream.emit("takeover", { step: "audit", status: "ok" }));
  expect(await screen.findByRole("heading", { name: "Your router is ready" })).toBeInTheDocument();
  expect(passwordSaid("Wi-Fi password")).toBe(HIDDEN);
  expect(passwordSaid("Guest Wi-Fi password")).toBe(HIDDEN);
});

// A set-up run from start to finish in one tab, answered as the server answers
// (PW-72). Start's answer is the only one that carries the generated passwords
// in clear (R11); every answer after it masks them, the done step's included.
// This tab holds them from Start's answer, and the done step shows them from
// that copy, the one it draws the codes from.
test("a set-up run in one tab shows its Wi-Fi passwords on the done step, though every answer after Start's masks them", async () => {
  const at = (state: string, step: string) => ({ active: true, state, step, facts: preflight, intent: maskedYaml,
    messages: [], needsPassword: false });
  let now: unknown = { active: false, state: "", step: "", messages: [], needsPassword: false };
  mockTakeover(now, {
    onPost: (u) => {
      if (u.endsWith("/takeover")) return { ...at("preflight", "preflight"), intent: intentYaml };
      if (u.endsWith("/takeover/intent")) return at("configured", "preflight");
      if (u.endsWith("/takeover/review")) {
        now = at("reviewed", "render");
        return { dryRun: "", script: "", routerBackup: "aw-before-20260904-101500", phrase: "take over" };
      }
      if (u.endsWith("/takeover/confirm")) {
        now = at("running", "reset");
        return { started: true };
      }
      return {};
    },
    onGet: (u) => (u.endsWith("/takeover") ? now : undefined),
  });
  const { stream } = show();
  expect(await screen.findByLabelText("Router address")).toHaveValue("192.168.88.1");
  await userEvent.type(screen.getByLabelText("Router admin password"), "router-admin-password");
  await userEvent.click(screen.getByRole("button", { name: "Look at my router" }));
  await userEvent.click(await screen.findByRole("button", { name: "Continue" }));
  await waitFor(() => expect(screen.getByLabelText("Wi-Fi password")).toHaveValue("amber-cedar-harbour-maple-42"));
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  await userEvent.type(await screen.findByLabelText('Type "take over" to confirm'), "take over");
  await userEvent.click(screen.getByRole("button", { name: "Set up my router" }));
  expect(await screen.findByRole("heading", { name: "Setting up your router" })).toBeInTheDocument();
  now = { ...doneStatus, active: false };
  act(() => stream.emit("takeover", { step: "audit", status: "ok" }));
  expect(await screen.findByRole("heading", { name: "Your router is ready" })).toBeInTheDocument();
  expect(passwordSaid("Wi-Fi password")).toBe("amber-cedar-harbour-maple-42");
  expect(passwordSaid("Guest Wi-Fi password")).toBe("velvet-orchid-pebble-yarrow-17");
  expect(screen.queryByText(KEPT)).not.toBeInTheDocument();
  expect(screen.queryByText(HIDDEN)).not.toBeInTheDocument();
  expect(await screen.findByAltText("Scan this to join Amberwall")).toBeInTheDocument();
});

// ── M5c (W5): the read after a step's end can fail ─────────────────────────

// The read that follows each step's end is the only thing that moves the
// wizard off "running": phaseOf reads status.state alone, and nothing polls.
// It used to be swallowed (.catch(() => {})), so a failed one left every
// step green on a screen that never moved until a reload. Now it is said in
// the running card with a Try again (F11). `next.answer` is what the next
// GET /takeover says, and failed is the body of a read that fails.
function mockRunningTakeover(failed: unknown = { error: "router unreachable" }) {
  const running = { active: true, state: "running", step: "audit", facts: preflight, intent: intentYaml,
    messages: [{ step: "record", status: "ok", message: "saved as change 4" }], needsPassword: false };
  const next: { answer: "running" | "fail" | "done" } = { answer: "running" };
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method && init.method !== "GET") return new Response(JSON.stringify({}), { status: 200 });
    if (u.endsWith("/takeover")) {
      if (next.answer === "fail") return new Response(JSON.stringify(failed), { status: 502 });
      return new Response(JSON.stringify(next.answer === "done" ? doneStatus : running), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 404 });
  }));
  return next;
}

// runningCard is the card the running phase draws, found by its heading.
async function runningCard(): Promise<HTMLElement> {
  return (await screen.findByRole("heading", { name: "Setting up your router" })).closest(".aw-card") as HTMLElement;
}

test("a failed read after the set-up's last step says so, and Try again moves the wizard on", async () => {
  const next = mockRunningTakeover();
  const { stream } = show();
  const card = await runningCard();
  next.answer = "fail";
  await act(async () => { stream.emit("takeover", { step: "audit", status: "ok", message: "14 checks passed" }); });
  // Said in the running card, beside the steps it could not bring up to date.
  expect(await within(card).findByRole("alert")).toHaveTextContent("router unreachable");
  next.answer = "done";
  await userEvent.click(within(card).getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("heading", { name: "Your router is ready" })).toBeInTheDocument();
});

test("a step that ends in failure is read after too, and a failed read after it says so", async () => {
  const next = mockRunningTakeover();
  const { stream } = show();
  const card = await runningCard();
  next.answer = "fail";
  await act(async () => { stream.emit("takeover", { step: "verify", status: "failed", message: "the router did not answer" }); });
  expect(await within(card).findByRole("alert")).toHaveTextContent("router unreachable");
});

test("a Try again that fails again keeps the sentence, and the focus stays on Try again", async () => {
  const next = mockRunningTakeover();
  const { stream } = show();
  const card = await runningCard();
  next.answer = "fail";
  await act(async () => { stream.emit("takeover", { step: "audit", status: "ok" }); });
  await within(card).findByRole("alert");
  const again = within(card).getByRole("button", { name: "Try again" });
  const reads = fetchMethods().filter((m) => m === "GET /api/v1/takeover").length;
  await userEvent.click(again);
  await waitFor(() => expect(fetchMethods().filter((m) => m === "GET /api/v1/takeover")).toHaveLength(reads + 1));
  await act(async () => {});
  expect(within(card).getByRole("alert")).toHaveTextContent("router unreachable");
  // The same button: the sentence never went away while the read was out,
  // so the control the household pressed never unmounted under them.
  expect(document.activeElement).toBe(again);
});

test("a Try again that lands while the set-up still runs takes the sentence away, and the live line takes the focus", async () => {
  const next = mockRunningTakeover();
  const { stream } = show();
  const card = await runningCard();
  next.answer = "fail";
  await act(async () => { stream.emit("takeover", { step: "verify", status: "ok" }); });
  await within(card).findByRole("alert");
  next.answer = "running";
  await userEvent.click(within(card).getByRole("button", { name: "Try again" }));
  await waitFor(() => expect(within(card).queryByRole("alert")).not.toBeInTheDocument());
  // Try again went with the sentence; the running step's own reading
  // position has the focus, never <body>.
  await waitFor(() => expect(document.activeElement).toBe(within(card).getByRole("status")));
});

test("the next step's read, when it lands, takes the sentence away and leaves the focus where it was", async () => {
  const next = mockRunningTakeover();
  const opened = FakeEventSource.all.length;
  render(<MemoryRouter><button type="button">Elsewhere</button><Takeover /></MemoryRouter>);
  const stream = FakeEventSource.all[opened] as FakeEventSource;
  const card = await runningCard();
  next.answer = "fail";
  await act(async () => { stream.emit("takeover", { step: "verify", status: "ok" }); });
  await within(card).findByRole("alert");
  const elsewhere = screen.getByRole("button", { name: "Elsewhere" });
  act(() => elsewhere.focus());
  next.answer = "running";
  await act(async () => { stream.emit("takeover", { step: "cleanup", status: "ok" }); });
  await waitFor(() => expect(within(card).queryByRole("alert")).not.toBeInTheDocument());
  // Nobody pressed Try again, so nothing takes the focus from where it is.
  expect(document.activeElement).toBe(elsewhere);
});
