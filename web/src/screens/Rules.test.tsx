import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { PendingCountProvider } from "../components/PendingBanner";
import { vi } from "vitest";
import { passwordOnlyPreview } from "../testdata/preview";
import { REFUSED, refuseWrites, SAYS_REFUSED, SAYS_UNRENDERABLE, UNRENDERABLE } from "../test/refusal";
import { addressLine, nextJoinLine, Rules } from "./Rules";

// The whole view GET /rules answers with (reconcile's RulesView): one rule
// the counters have reported, one they have never reported, and one paused
// with a deadline — which is also an off rule, because a paused rule IS a
// disabled rule (D8) and only the deadline tells them apart.
// Every rule carries its parts beside its phrasing, which is what the edit
// form seeds itself from. includeSubdomains and protocol are omitempty on the
// Go side, so a rule that does not use them has no such key at all — the
// second and third rules below are written that way on purpose.
const view = {
  rules: [
    { key: "no-tiktok", name: "No TikTok", enabled: true, action: "block",
      target: "tiktok.com and everything under it", scope: "the Kids group", schedule: "",
      targetRaw: { type: "domain", value: "tiktok.com", includeSubdomains: true },
      scheduleRaw: null, scopeKind: "group", scopeId: 1,
      hits: 1204, paused: false, pausedUntil: null, reachesNobody: false, countable: true },
    { key: "homework", name: "Minecraft at homework time", enabled: true, action: "block",
      target: "ports 25565 over TCP", scope: "Tim's laptop", schedule: "16:00 to 18:00, weekdays",
      targetRaw: { type: "port", value: "25565", protocol: "tcp" },
      scheduleRaw: { days: ["mon", "tue", "wed", "thu", "fri"], from: "16:00", to: "18:00" },
      scopeKind: "device", scopeId: 2,
      hits: null, paused: false, pausedUntil: null, reachesNobody: false, countable: true },
    { key: "lab-range", name: "The lab range", enabled: false, action: "block",
      target: "192.168.4.0/24", scope: "every device", schedule: "",
      targetRaw: { type: "cidr", value: "192.168.4.0/24" },
      scheduleRaw: null, scopeKind: "all", scopeId: null,
      hits: 0, paused: true, pausedUntil: "2026-09-16T15:30:00Z", reachesNobody: false, countable: true },
  ],
  pending: false,
};

const groups = [{ id: 1, name: "Kids", icon: "" }];
const dev = (id: number, name: string, groupId: number | null) => ({
  id, mac: `AA:BB:CC:DD:EE:0${id}`, name, icon: "", vendor: "Apple, Inc.", hostname: "",
  groupId, firstSeen: "2026-09-01T10:00:00Z", lastSeen: "2026-09-01T10:05:00Z", online: true,
  randomized: false, mergedInto: null, notes: "", notifyPresence: false,
  presenceOnlineS: null, presenceOfflineS: null, paused: false,
});
const devices = [dev(2, "Tim's laptop", 1), dev(3, "Ada's tablet", 1), dev(4, "The printer", null)];

// jsdom has no EventSource, and the screen opens the stream on mount: the
// pause path is an instant apply that reports on it. Same shape
// Protect.test.tsx and Maintain.test.tsx already use.
class FakeEventSource {
  // Wave C §2: the shell's pending provider opens a SECOND stream beside the
  // screen's, exactly as two connections would in the browser. The daemon
  // broadcasts to every subscriber, so tests emit through broadcast() and
  // each open instance delivers to its own handlers.
  static all: FakeEventSource[] = [];
  static last: FakeEventSource | null = null;
  handlers: Record<string, (ev: MessageEvent) => void> = {};
  constructor(public url: string) {
    FakeEventSource.all.push(this);
    FakeEventSource.last = this;
  }
  addEventListener(name: string, fn: (ev: MessageEvent) => void) { this.handlers[name] = fn; }
  close() {}
  emit(name: string, data: unknown) {
    this.handlers[name]?.(new MessageEvent(name, { data: JSON.stringify(data) }));
  }
  static broadcast(name: string, data: unknown) {
    for (const instance of FakeEventSource.all) instance.emit(name, data);
  }
}

function mockRules(
  v: unknown,
  posted: string[] = [],
  opts: { status?: number; error?: string; addressed?: number; warning?: string; nextJoin?: string[]; then?: unknown } = {},
) {
  FakeEventSource.last = null;
  FakeEventSource.all = [];
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  let reads = 0;
  // R-C-1: nothing is parked until a save parks it. The three writing rules
  // routes answer the draft envelope and flip this; the pause routes answer
  // 202 instantly and park nothing, so the tray stays honest about them.
  let parked = false;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    const method = init?.method ?? "GET";
    // The docked tray reads the same preview Maintain confirms with — a POST,
    // but a read: answered before the recorder, never counted as a write.
    if (u.includes("/draft/preview")) {
      return new Response(JSON.stringify(parked ? passwordOnlyPreview : { ...passwordOnlyPreview, opCount: 0 }), { status: 200 });
    }
    if (method !== "GET") {
      posted.push(`${method} ${u} ${String(init?.body ?? "")}`);
      if (opts.status && opts.status >= 400) {
        return new Response(JSON.stringify({ error: opts.error }), { status: opts.status });
      }
      // The pause routes answer 202 before the apply is done (spec §9), with
      // internal/api/rules.go's pauseResponse — paused and the deadline, not
      // a "started" flag; the three writing routes answer the draft and the
      // promotion count.
      if (u.includes("/pause")) {
        return new Response(JSON.stringify({ paused: true, until: null }), { status: 202 });
      }
      parked = true;
      return new Response(JSON.stringify({
        draft: { at: "", user: "ajay", source: "rules", baseVersion: 1, intent: "" },
        addressed: opts.addressed ?? 0,
        ...(opts.warning ? { warning: opts.warning } : {}),
        ...(opts.nextJoin ? { nextJoin: opts.nextJoin } : {}),
      }), { status: 200 });
    }
    if (u.includes("/groups")) return new Response(JSON.stringify(groups), { status: 200 });
    if (u.includes("/devices")) return new Response(JSON.stringify(devices), { status: 200 });
    if (u.includes("/rules")) {
      reads++;
      return new Response(JSON.stringify(reads > 1 && opts.then !== undefined ? opts.then : v), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  }));
}

// sent() reads the body out of one recorded call; the method and the URL are
// the first two words. A DELETE carries no body, so its entry is asserted as
// the whole string instead.
function sent(entry: string): unknown {
  return JSON.parse(entry.split(" ").slice(2).join(" "));
}

function ruleReads(): number {
  return (globalThis.fetch as unknown as { mock: { calls: [RequestInfo | URL, RequestInit?][] } }).mock.calls
    .filter((c) => String(c[0]).endsWith("/rules") && (c[1]?.method ?? "GET") === "GET").length;
}

async function cardFor(name: string): Promise<HTMLElement> {
  return (await screen.findByRole("heading", { name })).closest("section") as HTMLElement;
}

test("with no rules, the screen says what a rule is for", async () => {
  mockRules({ rules: [], pending: false });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  expect(await screen.findByText(
    "No rules yet. A rule blocks or allows something for some of your devices.",
  )).toBeInTheDocument();
});

test("each rule card says what it does, who to, when, and how often it has matched", async () => {
  mockRules(view);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const first = await cardFor("No TikTok");
  expect(within(first).getByText("tiktok.com and everything under it")).toBeInTheDocument();
  expect(within(first).getByText("the Kids group")).toBeInTheDocument();
  expect(within(first).getByText("Matched 1,204 times")).toBeInTheDocument();
  // selector: the switch added two steps from now is ALSO labelled "On", and
  // a bare getByText would then match both it and the dot's own word.
  expect(within(first).getByText("On", { selector: "span" })).toBeInTheDocument();

  // A rule the counters have never reported is not a rule that matched
  // nothing (spec §7), and its schedule phrasing is the server's own.
  const second = await cardFor("Minecraft at homework time");
  expect(within(second).getByText("16:00 to 18:00, weekdays")).toBeInTheDocument();
  expect(within(second).getByText("Not counted yet")).toBeInTheDocument();

  // Paused wins over off: D8 renders a paused rule as a disabled one, and
  // the deadline row is the only thing that tells them apart — so the card
  // is what says which. The clock is the household's own locale, computed
  // here the same way HealthCard.test.tsx computes its own.
  const third = await cardFor("The lab range");
  const until = new Date("2026-09-16T15:30:00Z").toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  expect(within(third).getByText(`Paused until ${until}`)).toBeInTheDocument();
  expect(within(third).getByText("Matched 0 times")).toBeInTheDocument();
});

// Finding 23 (P5): a rule whose scope renders an empty address list is
// loaded and matches nothing at all, so "Matched 0 times" — a rule that is
// working and quiet — is the wrong sentence for it. The view is the only
// thing that can tell the two apart, and it does so with counts to match: a
// rule that reaches nobody never counted a packet. It is read before the
// never-counted sentence as well, so the first minute after a restart does
// not answer this question with "we have not looked yet".
test("a rule that reaches nobody says so instead of counting zero", async () => {
  mockRules({ rules: [
    { ...view.rules[2], paused: false, enabled: true, reachesNobody: true, hits: 0 },
    { ...view.rules[1], reachesNobody: true, hits: null },
  ], pending: false });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const counted = await cardFor("The lab range");
  expect(within(counted).getByText("Matches no device yet")).toBeInTheDocument();
  expect(within(counted).queryByText("Matched 0 times")).not.toBeInTheDocument();
  const never = await cardFor("Minecraft at homework time");
  expect(within(never).getByText("Matches no device yet")).toBeInTheDocument();
  expect(within(never).queryByText("Not counted yet")).not.toBeInTheDocument();
});

// Finding 40i: an allow on a website name, and a block on a name for every
// device with no times, are a lookup row and nothing else, and the router
// counts no lookup. Such a rule's count would say "Not counted yet" or
// "Matched 0 times" for ever, so the card says why there is none instead —
// whatever the count says. A rule that reaches nobody still says that first.
test("a rule the router does not count says so instead of a count", async () => {
  mockRules({ rules: [
    { ...view.rules[0], countable: false, hits: null },
    { ...view.rules[1], countable: false, hits: 0 },
    { ...view.rules[2], countable: false, reachesNobody: true, hits: 0 },
  ], pending: false });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const never = await cardFor("No TikTok");
  expect(within(never).getByText("The router doesn't count this kind of rule")).toBeInTheDocument();
  expect(within(never).queryByText("Not counted yet")).not.toBeInTheDocument();
  const zero = await cardFor("Minecraft at homework time");
  expect(within(zero).getByText("The router doesn't count this kind of rule")).toBeInTheDocument();
  expect(within(zero).queryByText("Matched 0 times")).not.toBeInTheDocument();
  const nobody = await cardFor("The lab range");
  expect(within(nobody).getByText("Matches no device yet")).toBeInTheDocument();
  expect(within(nobody).queryByText("The router doesn't count this kind of rule")).not.toBeInTheDocument();
});

test("a pause with no deadline reads Paused, with no time after it", async () => {
  mockRules({ rules: [{ ...view.rules[0], paused: true, enabled: false, pausedUntil: null }], pending: false });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("No TikTok");
  expect(within(card).getByText("Paused")).toBeInTheDocument();
  expect(within(card).queryByText(/Paused until/)).not.toBeInTheDocument();
});

test("the switch sends only that rule's own change, and the offer to review appears at once", async () => {
  const posted: string[] = [];
  mockRules(view, posted);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("No TikTok");
  await userEvent.click(within(card).getByRole("checkbox", { name: "On" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0].startsWith("PATCH /api/v1/rules/no-tiktok ")).toBe(true);
  expect(sent(posted[0])).toEqual({ enabled: false });
  // PatchRules always leaves a draft behind, so the offer appears the moment
  // the save lands rather than waiting on a re-read that may still be
  // serving the snapshot from before it (the rule Protect and Network share).
  expect(await screen.findByRole("link", { name: "Review & apply" })).toBeInTheDocument();
});

// M5c Task 21: every problem of the refusal, not only the first (spec §2.4).
test("a refusal lands on the card that caused it and nowhere else", async () => {
  mockRules(view);
  refuseWrites(400, REFUSED);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("No TikTok");
  await userEvent.click(within(card).getByRole("checkbox", { name: "On" }));
  expect((await within(card).findByRole("alert")).textContent).toBe(SAYS_REFUSED);
  const other = await cardFor("The lab range");
  expect(within(other).queryByRole("alert")).not.toBeInTheDocument();
});

test("pausing a rule sends exactly one of the three, and the card waits for the apply", async () => {
  const posted: string[] = [];
  mockRules(view, posted, { then: { rules: [{ ...view.rules[0], paused: true, enabled: false, pausedUntil: "2026-09-17T06:00:00Z" }, ...view.rules.slice(1)], pending: false } });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("No TikTok");
  await userEvent.selectOptions(within(card).getByLabelText("Pause for"), "tomorrow");
  await userEvent.click(within(card).getByRole("button", { name: "Pause" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0].startsWith("POST /api/v1/rules/no-tiktok/pause ")).toBe(true);
  // Exactly one key: none or several is 400 "say how long for".
  expect(sent(posted[0])).toEqual({ untilTomorrow: true });
  // The route answered 202 and the apply is still running: the card says so
  // rather than pretending the rule is already paused.
  expect(await within(card).findByText("Pausing this rule now…")).toBeInTheDocument();
  // The route answered 202 and the apply is still running: the control that
  // sent it is off until the card settles, so a second press cannot send a
  // second pause for a rule that is already pausing.
  expect(within(card).getByRole("button", { name: "Pause" })).toHaveAttribute("aria-disabled", "true");
  const reads = ruleReads();
  // The apply reports on the stream every other apply reports on, and the
  // card settles on what the next read says — it never assumes.
  await waitFor(() => expect(FakeEventSource.last).not.toBeNull());
  await act(async () => { FakeEventSource.broadcast("apply", { phase: "done", index: 1, total: 1 }); });
  await waitFor(() => expect(ruleReads()).toBe(reads + 1));
  expect(within(card).queryByText("Pausing this rule now…")).not.toBeInTheDocument();
});

test("a second pause leaves the first rule's own progress line alone", async () => {
  const posted: string[] = [];
  mockRules(view, posted);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const first = await cardFor("No TikTok");
  await userEvent.click(within(first).getByRole("button", { name: "Pause" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  const second = await cardFor("Minecraft at homework time");
  await userEvent.click(within(second).getByRole("button", { name: "Pause" }));
  await waitFor(() => expect(posted).toHaveLength(2));
  // Both applies are in flight, and the stream carries no id to say which is
  // which — so each card has to go on saying what IT is doing. One shared slot
  // meant the second press wiped the first card's line while its apply ran.
  expect(within(first).getByText("Pausing this rule now…")).toBeInTheDocument();
  expect(within(second).getByText("Pausing this rule now…")).toBeInTheDocument();
  expect(within(first).getByRole("button", { name: "Pause" })).toHaveAttribute("aria-disabled", "true");
  expect(within(second).getByRole("button", { name: "Pause" })).toHaveAttribute("aria-disabled", "true");
});

test("the four durations are the four D13 fixes, and resuming sends the delete", async () => {
  const posted: string[] = [];
  mockRules(view, posted);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("No TikTok");
  expect(within(card).getAllByRole("option").map((o) => o.textContent))
    .toEqual(["30 minutes", "1 hour", "Until tomorrow", "Until I say"]);
  const paused = await cardFor("The lab range");
  await userEvent.click(within(paused).getByRole("button", { name: "Resume" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0]).toBe("DELETE /api/v1/rules/lab-range/pause ");
});

test("the form offers four kinds of target and never a list", async () => {
  mockRules(view);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Add a rule" }));
  const kinds = screen.getByLabelText("What to block or allow");
  expect(within(kinds).getAllByRole("option").map((o) => o.textContent)).toEqual([
    "A website name", "An address", "A range of addresses", "A port",
  ]);
  // D15: the intent and the renderer both support `list` targets; nothing
  // creates those lists, so the form must not offer one.
  expect(within(kinds).queryByText(/list/i)).not.toBeInTheDocument();
});

// Fix wave, finding 2 (F3): the target value is typed to match exactly, and
// it is the one member of that class with neither a client keyboard guard
// nor a server-side normalisation — manager_rules.go runs TrimSpace only, so
// "Tiktok.com" as an iPhone types it is what reaches the router. The three
// attributes are the opt-out every other typed-to-match field carries; the
// input is one field shared by all four target kinds, so the guard holds
// whichever is selected.
test("the target value opts out of the keyboard's rewriting", async () => {
  mockRules(view);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Add a rule" }));
  const value = screen.getByLabelText("Website name");
  expect(value).toHaveAttribute("autocapitalize", "none");
  expect(value).toHaveAttribute("autocorrect", "off");
  expect(value).toHaveAttribute("spellcheck", "false");
  // The keyboard follows the target kind's FULL grammar (fix wave round 3):
  // only a bare address gets the decimal pad. A port accepts comma-separated
  // hyphenated ranges (validPorts) and a CIDR needs its slash — the decimal
  // pad offers digits and one separator, the numeric pad digits alone, so
  // neither may claim an inputMode; a domain needs letters. Absence is the
  // assertion because jsdom has no keyboard to prove what a pad lacks — the
  // comment at the attribute is the durable half.
  await userEvent.selectOptions(screen.getByLabelText("What to block or allow"), "port");
  expect(screen.getByLabelText("Port")).not.toHaveAttribute("inputmode");
  await userEvent.selectOptions(screen.getByLabelText("What to block or allow"), "ip");
  expect(screen.getByLabelText("Address")).toHaveAttribute("inputmode", "decimal");
  await userEvent.selectOptions(screen.getByLabelText("What to block or allow"), "cidr");
  expect(screen.getByLabelText("Range")).not.toHaveAttribute("inputmode");
  await userEvent.selectOptions(screen.getByLabelText("What to block or allow"), "domain");
  expect(screen.getByLabelText("Website name")).not.toHaveAttribute("inputmode");
});

test("adding a rule sends the action, target, scope and times it collected", async () => {
  const posted: string[] = [];
  mockRules(view, posted);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Add a rule" }));
  await userEvent.type(screen.getByLabelText("Name"), "No social at night");
  await userEvent.type(screen.getByLabelText("Website name"), "instagram.com");
  await userEvent.selectOptions(screen.getByLabelText("Who it applies to"), "group:1");
  await userEvent.selectOptions(screen.getByLabelText("When it applies"), "times");
  await userEvent.click(screen.getByRole("button", { name: "Add this rule" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0].startsWith("POST /api/v1/rules ")).toBe(true);
  expect(sent(posted[0])).toEqual({
    name: "No social at night",
    action: "block",
    target: { type: "domain", value: "instagram.com", includeSubdomains: true },
    scope: { type: "group", groupId: 1 },
    schedule: { days: ["mon", "tue", "wed", "thu", "fri"], from: "09:00", to: "17:00" },
  });
});

test("a port target carries its protocol and a domain target does not", async () => {
  const posted: string[] = [];
  mockRules(view, posted);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Add a rule" }));
  await userEvent.type(screen.getByLabelText("Name"), "No Minecraft");
  await userEvent.selectOptions(screen.getByLabelText("What to block or allow"), "port");
  await userEvent.type(screen.getByLabelText("Port"), "25565");
  await userEvent.selectOptions(screen.getByLabelText("Protocol"), "udp");
  await userEvent.click(screen.getByRole("button", { name: "Add this rule" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({
    name: "No Minecraft",
    action: "block",
    target: { type: "port", value: "25565", protocol: "udp" },
    scope: { type: "all" },
  });
});

// O5 of the launch-safety spec: a website allow is a lookup row alone, which
// lets the name through for every device at all times (render/firewall.go's
// rule), so its form asks neither who it is for nor when, and says why. A
// block on a website, and an allow on an address, have a filter row that
// carries both, and keep both questions.
const WEBSITE_ALLOWS = "Website allows apply to every device, at all times: they let the name through Amberwall's blocklists.";

test("a website allow's form asks neither who it is for nor when, and says why", async () => {
  mockRules(view);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Add a rule" }));
  expect(screen.getByLabelText("Who it applies to")).toBeInTheDocument();
  expect(screen.getByLabelText("When it applies")).toBeInTheDocument();
  expect(screen.queryByText(WEBSITE_ALLOWS)).not.toBeInTheDocument();

  await userEvent.selectOptions(screen.getByLabelText("What this rule does"), "allow");
  expect(screen.queryByLabelText("Who it applies to")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("When it applies")).not.toBeInTheDocument();
  expect(screen.getByText(WEBSITE_ALLOWS)).toBeInTheDocument();

  await userEvent.selectOptions(screen.getByLabelText("What to block or allow"), "ip");
  expect(screen.getByLabelText("Who it applies to")).toBeInTheDocument();
  expect(screen.getByLabelText("When it applies")).toBeInTheDocument();
  expect(screen.queryByText(WEBSITE_ALLOWS)).not.toBeInTheDocument();
});

// The hidden questions keep what they held, so turning the rule back into a
// block gives them back; but a website allow is sent as the form shows it, for
// every device and at all times, and the days and times go with the fields.
test("a website allow is sent for every device and at all times, whatever the hidden questions held", async () => {
  const posted: string[] = [];
  mockRules(view, posted);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Add a rule" }));
  await userEvent.type(screen.getByLabelText("Name"), "Homework site");
  await userEvent.type(screen.getByLabelText("Website name"), "homework.example");
  await userEvent.selectOptions(screen.getByLabelText("Who it applies to"), "group:1");
  await userEvent.selectOptions(screen.getByLabelText("When it applies"), "times");
  await userEvent.selectOptions(screen.getByLabelText("What this rule does"), "allow");
  expect(screen.queryByRole("group", { name: "Days and times" })).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Add this rule" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({
    name: "Homework site",
    action: "allow",
    target: { type: "domain", value: "homework.example", includeSubdomains: true },
    scope: { type: "all" },
  });
});

// A website allow saved with times or for some devices before O5 keeps them,
// and its card says under each that it isn't used. A block with times for one
// device, an allow on an address with times for one device, and a website
// allow for every device at all times say neither.
const keptAllow = {
  ...view.rules[0], key: "tiktok-evenings", name: "TikTok in the evening", action: "allow",
  schedule: "18:00 to 21:00, weekdays",
  scheduleRaw: { days: ["mon", "tue", "wed", "thu", "fri"], from: "18:00", to: "21:00" },
  countable: false,
};
const plainAllow = {
  ...view.rules[2], key: "homework-site", name: "Homework site", action: "allow", enabled: true,
  paused: false, pausedUntil: null, target: "homework.example",
  targetRaw: { type: "domain", value: "homework.example" }, countable: false,
};
const addressAllow = {
  ...view.rules[1], key: "lab-evenings", name: "The lab in the evening", action: "allow",
  target: "192.168.4.0/24", targetRaw: { type: "cidr", value: "192.168.4.0/24" },
};
const TIMES_UNUSED = "Times aren't used: website allows apply at all times.";
const SCOPE_UNUSED = "Who it's for isn't used: website allows apply to every device.";

test("a website allow's card says its times and who it's for aren't used, each under its own line", async () => {
  mockRules({ rules: [keptAllow, view.rules[1], addressAllow, plainAllow], pending: false });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const kept = await cardFor("TikTok in the evening");
  expect(within(kept).getByText("the Kids group").closest("p")?.nextElementSibling).toHaveTextContent(SCOPE_UNUSED);
  expect(within(kept).getByText("18:00 to 21:00, weekdays").nextElementSibling).toHaveTextContent(TIMES_UNUSED);
  for (const name of ["Minecraft at homework time", "The lab in the evening", "Homework site"]) {
    const card = await cardFor(name);
    expect(within(card).queryByText(TIMES_UNUSED)).not.toBeInTheDocument();
    expect(within(card).queryByText(SCOPE_UNUSED)).not.toBeInTheDocument();
  }
});

// A save of a website allow sends it as the form shows it, so an edit to one
// kept with times and a scope clears them: they were never used, and the
// rules refuse neither going. Save is on before anything is typed, because
// the rule as stored is not yet what the form shows. A website allow that
// already has neither sends only what moved.
test("saving a website allow kept with times and for some devices clears both", async () => {
  const posted: string[] = [];
  mockRules({ rules: [keptAllow, plainAllow], pending: false }, posted);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const kept = await cardFor("TikTok in the evening");
  await userEvent.click(within(kept).getByRole("button", { name: "Edit" }));
  expect(within(kept).getByText(WEBSITE_ALLOWS)).toBeInTheDocument();
  expect(within(kept).getByRole("button", { name: "Save" })).not.toHaveAttribute("aria-disabled");
  await userEvent.clear(within(kept).getByLabelText("Name"));
  await userEvent.type(within(kept).getByLabelText("Name"), "TikTok");
  await userEvent.click(within(kept).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0].startsWith("PATCH /api/v1/rules/tiktok-evenings ")).toBe(true);
  expect(sent(posted[0])).toEqual({ name: "TikTok", scope: { type: "all" }, schedule: { days: [], from: "", to: "" } });

  const plain = await cardFor("Homework site");
  await userEvent.click(within(plain).getByRole("button", { name: "Edit" }));
  expect(within(plain).getByRole("button", { name: "Save" })).toHaveAttribute("aria-disabled", "true");
  await userEvent.type(within(plain).getByLabelText("Name"), " for school");
  await userEvent.click(within(plain).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(2));
  expect(sent(posted[1])).toEqual({ name: "Homework site for school" });
});

test("the addressed sentence names one device and counts the rest", () => {
  expect(addressLine(0, "Tim's laptop")).toBe("");
  expect(addressLine(1, "Tim's laptop")).toBe("Tim's laptop will be given a fixed address.");
  expect(addressLine(2, "Tim's laptop")).toBe("Tim's laptop and one other device will be given fixed addresses.");
  expect(addressLine(4, "Tim's laptop")).toBe("Tim's laptop and three other devices will be given fixed addresses.");
  // Nothing to name — a group this screen has no device for — still says how
  // many, because the count is the part the household has to agree to.
  expect(addressLine(1, "")).toBe("One device will be given a fixed address.");
  expect(addressLine(3, "")).toBe("Three devices will be given fixed addresses.");
  expect(addressLine(40, "")).toBe("40 devices will be given fixed addresses.");
});

// D2's sentence: a device the router holds no lease for is given a band
// address, and that address only lands when the device next joins — so the
// save names the devices it is waiting on. No names is no sentence: the field
// is absent rather than empty when nobody is waiting, and a list of nobody
// would be a sentence about nobody.
test("the next-join sentence names one device, two, or a list", () => {
  expect(nextJoinLine([])).toBe("");
  expect(nextJoinLine(["Ajays-MBP"]))
    .toBe("This rule reaches Ajays-MBP when it next joins the network.");
  expect(nextJoinLine(["Ajays-MBP", "Tim's laptop"]))
    .toBe("This rule reaches Ajays-MBP and Tim's laptop when they next join the network.");
  expect(nextJoinLine(["Ajays-MBP", "Tim's laptop", "Ada's tablet"]))
    .toBe("This rule reaches Ajays-MBP, Tim's laptop and Ada's tablet when they next join the network.");
});

test("a scope that gives devices fixed addresses says so at the save, and the tray offers the review", async () => {
  const posted: string[] = [];
  // Two devices are in the Kids group here, so scoping to it addresses them
  // both plus two the screen cannot see; the server counts, the screen names.
  mockRules(view, posted, { addressed: 4 });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Add a rule" }));
  await userEvent.type(screen.getByLabelText("Name"), "No social at night");
  await userEvent.type(screen.getByLabelText("Website name"), "instagram.com");
  await userEvent.selectOptions(screen.getByLabelText("Who it applies to"), "group:1");
  await userEvent.click(screen.getByRole("button", { name: "Add this rule" }));
  const said = await screen.findByText("Tim's laptop and three other devices will be given fixed addresses.");
  // Spec §5's "before the draft is parked": the count can only come back WITH
  // the answer, so the sentence is part of the save's own feedback — rendered
  // beside the form, not folded into the review offer. The offer itself is
  // the docked tray (§5.1): page chrome, like the tab bar, no longer an
  // inline step in the flow — which is why this is no longer an order pin
  // between the two. Wave B2: the save's own outcome is a role="status" slot
  // in the card now, so the tray is picked out by its review link.
  const statuses = await screen.findAllByRole("status");
  const tray = statuses.find((s) => within(s).queryByRole("link", { name: "Review & apply" }));
  expect(tray).toBeTruthy();
  // The sentence is the save feedback, not part of the tray's announcement:
  // it belongs to the card the save happened in.
  expect(tray!.contains(said)).toBe(false);
});

// Decision 6 (2026-09-17): the server warns, it does not refuse, so the save
// succeeds and the household is told at the point of saving — beside the
// addressed sentence, in the same place and for the same reason.
test("a rule whose target a blocklist already covers says so when it saves", async () => {
  const warned =
    "tiktok.com is already blocked for every device by HaGeZi Light. " +
    "This rule makes it reachable again for every device it does not cover.";
  mockRules(view, [], { addressed: 1, warning: warned });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Add a rule" }));
  await userEvent.type(screen.getByLabelText("Name"), "TikTok for the teens");
  await userEvent.type(screen.getByLabelText("Website name"), "tiktok.com");
  await userEvent.selectOptions(screen.getByLabelText("Who it applies to"), "group:1");
  await userEvent.click(screen.getByRole("button", { name: "Add this rule" }));
  expect(await screen.findByText(warned)).toBeInTheDocument();
  // Warned, not refused: the count still shows and the offer to review still
  // appears, because the draft was parked.
  expect(screen.getByText("Tim's laptop will be given a fixed address.")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Review & apply" })).toBeInTheDocument();
});

// A later save with nothing to warn about must clear the last one's sentence,
// or a household reads a warning about a rule they have already moved on from.
test("a save with nothing to warn about clears the last warning", async () => {
  const warned =
    "tiktok.com is already blocked for every device by HaGeZi Light. " +
    "This rule makes it reachable again for every device it does not cover.";
  mockRules(view, [], { warning: warned });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("No TikTok");
  await userEvent.click(within(card).getByRole("checkbox", { name: "On" }));
  expect(await screen.findByText(warned)).toBeInTheDocument();
  mockRules(view, [], {});
  await userEvent.click(within(card).getByRole("checkbox", { name: "On" }));
  await waitFor(() => expect(screen.queryByText(warned)).not.toBeInTheDocument());
});

// D2's other sentence, said where the addressed one is: a save that gave a
// device a band address has to tell the household that nothing is on the
// router yet — the device picks that address up when it next joins. It is
// cleared by the next save for the reason the warning is: a sentence about
// the last save's devices has nothing to do with this one's.
test("a save says which devices get their address when they next join", async () => {
  mockRules(view, [], { addressed: 1, nextJoin: ["Ajays-MBP"] });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("No TikTok");
  await userEvent.click(within(card).getByRole("checkbox", { name: "On" }));
  expect(await screen.findByText("This rule reaches Ajays-MBP when it next joins the network."))
    .toBeInTheDocument();
  // The next save reached a device the router already holds an address for,
  // so nobody is waiting to join and the last save's sentence is a lie.
  mockRules(view, [], { addressed: 1 });
  await userEvent.click(within(card).getByRole("checkbox", { name: "On" }));
  await waitFor(() =>
    expect(screen.queryByText("This rule reaches Ajays-MBP when it next joins the network."))
      .not.toBeInTheDocument());
});

// Wave B2 §1: the forms open onto their first field, and each Cancel hands
// the focus back to the opener that asked — the control a form replaces.
test("Add a rule opens the form onto its first field", async () => {
  mockRules(view);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Add a rule" }));
  expect(screen.getByLabelText("Name")).toHaveFocus();
});

test("the new form's Cancel hands focus back to Add a rule", async () => {
  mockRules(view);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Add a rule" }));
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByLabelText("Name")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Add a rule" })).toHaveFocus();
});

test("Edit opens the edit form onto its first field, and Cancel hands focus back to that Edit", async () => {
  mockRules(view);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("No TikTok");
  await userEvent.click(within(card).getByRole("button", { name: "Edit" }));
  const field = within(card).getByLabelText("Name");
  await waitFor(() => expect(field).toHaveFocus());
  await userEvent.click(within(card).getByRole("button", { name: "Cancel" }));
  expect(within(card).getByRole("button", { name: "Edit" })).toHaveFocus();
});

// Wave B2 §1 + §2: the save's outcome lives in the card of the save that
// produced it, keyed per save. A form's submit unmounts with the form, so
// the outcome takes the focus; a second save is a new event and takes it
// again.
test("a rule added lands the outcome in the New rule card and takes the focus, on every save", async () => {
  mockRules(view, [], { addressed: 1 });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Add a rule" }));
  await userEvent.type(screen.getByLabelText("Name"), "No social at night");
  await userEvent.type(screen.getByLabelText("Website name"), "instagram.com");
  await userEvent.click(screen.getByRole("button", { name: "Add this rule" }));
  const newCard = await cardFor("New rule");
  const said = await within(newCard).findByText("One device will be given a fixed address.");
  // The slot's paragraph is the focus landing; the sentence is its text.
  await waitFor(() => expect(document.activeElement).toBe(said.closest("p")));

  // The second save is a new event: the slot is keyed per save, so it takes
  // the focus again instead of being reconciled in place.
  await userEvent.click(screen.getByRole("button", { name: "Add a rule" }));
  await userEvent.type(screen.getByLabelText("Name"), "No streaming either");
  await userEvent.type(screen.getByLabelText("Website name"), "tiktok.com");
  await userEvent.click(screen.getByRole("button", { name: "Add this rule" }));
  const said2 = await within(newCard).findByText("One device will be given a fixed address.");
  await waitFor(() => expect(document.activeElement).toBe(said2.closest("p")));
});

test("an edit saved lands the outcome in that rule's card and takes the focus", async () => {
  mockRules(view, [], { addressed: 1 });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("No TikTok");
  await userEvent.click(within(card).getByRole("button", { name: "Edit" }));
  // An untouched Save sends an empty patch and is refused — move something.
  await userEvent.type(within(card).getByLabelText("Name"), " (old)");
  await userEvent.click(within(card).getByRole("button", { name: "Save" }));
  const said = await within(card).findByText("Tim's laptop will be given a fixed address.");
  await waitFor(() => expect(document.activeElement).toBe(said.closest("p")));
});

// Wave B2 §2: a save whose control SURVIVES its own action — the switch —
// announces in the card without moving the focus (rule a).
test("a switch save announces the outcome in its own card and the switch keeps the focus", async () => {
  mockRules(view, [], { addressed: 1 });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("No TikTok");
  const on = within(card).getByRole("checkbox", { name: "On" });
  await userEvent.click(on);
  // The switch's save carries no scope, so the count comes back unnamed.
  const said = await within(card).findByText("One device will be given a fixed address.");
  expect(said).toBeInTheDocument();
  expect(on).toHaveFocus();
});

// Wave B2 §1: Remove parks a draft and the card stays in the list (the
// working document keeps the rule until the removal is applied), so the
// save's outcome announces in that card and the Remove button — which
// survives — keeps the focus.
test("removing a rule announces the outcome in its own card and Remove keeps the focus", async () => {
  mockRules(view, [], { addressed: 1 });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("No TikTok");
  await userEvent.click(within(card).getByRole("button", { name: "Remove" }));
  const said = await within(card).findByText("One device will be given a fixed address.");
  expect(said).toBeInTheDocument();
  expect(within(card).getByRole("button", { name: "Remove" })).toHaveFocus();
});

// The view carries each rule twice — phrased, and in parts — so the edit form
// opens FILLED IN. This is the test that proves the raw half of the view is
// really being read: every control below is seeded from targetRaw,
// scheduleRaw, scopeKind and scopeId and from nothing else.
test("the edit form opens filled in from the rule's own parts", async () => {
  mockRules(view);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const domain = await cardFor("No TikTok");
  await userEvent.click(within(domain).getByRole("button", { name: "Edit" }));
  expect(within(domain).getByLabelText("Name")).toHaveValue("No TikTok");
  expect(within(domain).getByLabelText("What this rule does")).toHaveValue("block");
  expect(within(domain).getByLabelText("What to block or allow")).toHaveValue("domain");
  expect(within(domain).getByLabelText("Website name")).toHaveValue("tiktok.com");
  expect(within(domain).getByLabelText("Everything under it too")).toBeChecked();
  expect(within(domain).getByLabelText("Who it applies to")).toHaveValue("group:1");
  expect(within(domain).getByLabelText("When it applies")).toHaveValue("any");

  // The other kind: a port target with a protocol, a device scope and a
  // schedule — each of which a phrasing-only view could never have refilled.
  const port = await cardFor("Minecraft at homework time");
  await userEvent.click(within(port).getByRole("button", { name: "Edit" }));
  expect(within(port).getByLabelText("What to block or allow")).toHaveValue("port");
  expect(within(port).getByLabelText("Port")).toHaveValue("25565");
  expect(within(port).getByLabelText("Protocol")).toHaveValue("tcp");
  expect(within(port).getByLabelText("Who it applies to")).toHaveValue("device:2");
  expect(within(port).getByLabelText("When it applies")).toHaveValue("times");
  const days = within(port).getByRole("group", { name: "Days and times" });
  expect(within(days).getByLabelText("Mon")).toBeChecked();
  expect(within(days).getByLabelText("Sat")).not.toBeChecked();
  expect(within(days).getByLabelText("From")).toHaveValue("16:00");
  expect(within(days).getByLabelText("To")).toHaveValue("18:00");
});

test("editing sends only what moved", async () => {
  const posted: string[] = [];
  mockRules(view, posted);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("No TikTok");
  await userEvent.click(within(card).getByRole("button", { name: "Edit" }));
  await userEvent.clear(within(card).getByLabelText("Name"));
  await userEvent.type(within(card).getByLabelText("Name"), "No TikTok on school nights");
  await userEvent.click(within(card).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0].startsWith("PATCH /api/v1/rules/no-tiktok ")).toBe(true);
  // The target, the scope and the times were seeded and left alone, so none
  // of them is sent: re-sending an unchanged scope would set promotion and
  // address allocation running again for nothing.
  expect(sent(posted[0])).toEqual({ name: "No TikTok on school nights" });
});

test("a target that moved is sent whole, and times that were cleared are sent as an empty window", async () => {
  const posted: string[] = [];
  mockRules(view, posted);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Minecraft at homework time");
  await userEvent.click(within(card).getByRole("button", { name: "Edit" }));
  const days = within(card).getByRole("group", { name: "Days and times" });
  fireEvent.change(within(days).getByLabelText("To"), { target: { value: "19:00" } });
  await userEvent.click(within(card).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({
    schedule: { days: ["mon", "tue", "wed", "thu", "fri"], from: "16:00", to: "19:00" },
  });

  await userEvent.click(within(card).getByRole("button", { name: "Edit" }));
  await userEvent.clear(within(card).getByLabelText("Port"));
  await userEvent.type(within(card).getByLabelText("Port"), "19132");
  await userEvent.selectOptions(within(card).getByLabelText("When it applies"), "any");
  await userEvent.click(within(card).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(2));
  // An empty window — not a JSON null, which the route cannot tell apart
  // from an absent key — is how a rule's times are cleared (spec §4.1).
  expect(sent(posted[1])).toEqual({
    target: { type: "port", value: "19132", protocol: "tcp" },
    schedule: { days: [], from: "", to: "" },
  });
});

// A schedule is CLEARED by a present but EMPTY window, not by a JSON null:
// RulePatch.Schedule is a pointer, so null and an absent key are the same
// value once decoded and the route reads both as "not touched". The screen
// offers "at any time" as the way back from a rule's times, so this is the
// only way that edit can reach the server at all.
test("editing a rule back to 'at any time' clears its schedule with an empty window", async () => {
  const posted: string[] = [];
  mockRules(view, posted);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Minecraft at homework time");
  await userEvent.click(within(card).getByRole("button", { name: "Edit" }));
  await userEvent.selectOptions(within(card).getByLabelText("When it applies"), "any");
  await userEvent.click(within(card).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0].startsWith("PATCH /api/v1/rules/homework ")).toBe(true);
  // Present, and empty in all three fields: that is what
  // reconcile's applyRulePatch reads as a clear (manager_rules.go:214-220).
  expect(sent(posted[0])).toEqual({ schedule: { days: [], from: "", to: "" } });
});

// Spec §4.1: a scope whose store row has been deleted keeps its key. The
// select has no option that can stand for it, so the form says so and refuses
// to save rather than falling back to its first option — which would silently
// widen the rule to every device.
test("a scope whose store row is gone is never silently widened", async () => {
  const posted: string[] = [];
  const gone = {
    rules: [{ ...view.rules[1], scopeKind: "device", scopeId: null, scope: "Tim's old tablet" }],
    pending: false,
  };
  mockRules(gone, posted);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Minecraft at homework time");
  await userEvent.click(within(card).getByRole("button", { name: "Edit" }));
  expect(within(card).getByLabelText("Who it applies to")).toHaveValue("gone");
  expect(within(card).getByText(/no longer in your list/)).toBeInTheDocument();
  // The placeholder is the rule's current state, not a choice: re-selecting it
  // would put a rule back on a scope Amberwall cannot name.
  expect(within(card).getByRole("option", { name: "Something Amberwall no longer knows" })).toBeDisabled();
  await userEvent.clear(within(card).getByLabelText("Name"));
  await userEvent.type(within(card).getByLabelText("Name"), "Minecraft");
  await userEvent.click(within(card).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({ name: "Minecraft" });
});

test("removing a rule sends the delete and parks a draft", async () => {
  const posted: string[] = [];
  mockRules(view, posted);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("The lab range");
  await userEvent.click(within(card).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0]).toBe("DELETE /api/v1/rules/lab-range ");
  expect(await screen.findByRole("link", { name: "Review & apply" })).toBeInTheDocument();
});

// The corrected F5 (spec §9): confirm what acts instantly and cannot be
// undone; never confirm what parks a draft. deleteRule answers with a
// RulesResult carrying a draft, so a removed rule passes through the same
// review-and-apply gate as every other change — a dialog would be a second
// gate in front of the first. Pinned so a later "consistency" pass cannot
// add one because "remove" sounds irreversible.
test("removing a rule asks for no confirmation", async () => {
  const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(false);
  const posted: string[] = [];
  mockRules(view, posted);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("The lab range");
  await userEvent.click(within(card).getByRole("button", { name: "Remove" }));
  // The delete really went, on the click itself — nothing stood in front of
  // it — and no dialog was raised on the way.
  await waitFor(() => expect(posted).toEqual(["DELETE /api/v1/rules/lab-range "]));
  expect(await screen.findByRole("link", { name: "Review & apply" })).toBeInTheDocument();
  expect(confirmSpy).not.toHaveBeenCalled();
});

// Task 4's ruling: the shell's app-bar title IS the page's h1 (spec §4.1),
// and no sweep catches a second one — axe's page-has-heading-one only checks
// that at least one exists. So the pin lives here.
test("the screen renders no heading of its own", async () => {
  mockRules(view);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  await cardFor("No TikTok");
  expect(document.querySelectorAll("h1")).toHaveLength(0);
});

// The two states around the cards: "Loading…" until the first read lands,
// and a failed read said out loud instead — never an empty screen, and never
// "Loading…" for ever (the house's mature pattern, pinned because Rules had
// no test for either).
test("the screen says Loading until the rules read lands, then the cards", async () => {
  let resolveRules!: (r: Response) => void;
  FakeEventSource.last = null;
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn((url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/rules")) {
      return new Promise<Response>((res) => { resolveRules = res; });
    }
    if (u.includes("/draft/preview")) {
      return Promise.resolve(new Response(JSON.stringify(passwordOnlyPreview), { status: 200 }));
    }
    return Promise.resolve(new Response("[]", { status: 200 }));
  }));
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  expect(screen.getByText("Loading…")).toBeInTheDocument();
  await act(async () => {
    resolveRules(new Response(JSON.stringify(view), { status: 200 }));
  });
  expect(await screen.findByRole("heading", { name: "No TikTok" })).toBeInTheDocument();
});

// A failed first read must say so instead of loading for ever (the pattern
// the polish brief found missing from six older screens — Rules is one of
// the two that already had it, and now it is pinned here too).
test("a failed read says so instead of loading for ever", async () => {
  mockRules(view);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/rules")) return new Response(JSON.stringify({ error: "the router did not answer" }), { status: 500 });
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(passwordOnlyPreview), { status: 200 });
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("the router did not answer");
});

// D8 is two different states with two different words: "off" is a rule
// somebody switched off, and "paused until 15:30" is one that is off with a
// deadline that will bring it back. Only this screen says which, so a rule
// that is off WITHOUT a pause has to read Off.
test("a rule that is off without a pause reads Off", async () => {
  mockRules({ rules: [
    { ...view.rules[0], enabled: false, paused: false, hits: 1 },
    { ...view.rules[2], paused: false },
  ], pending: false });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("No TikTok");
  expect(within(card).getByText("Off", { selector: "span" })).toBeInTheDocument();
  expect(within(card).getByText("Matched 1 time")).toBeInTheDocument();
  // The same rule with its pause gone is off, not paused: the deadline is
  // what told the two apart.
  const lab = await cardFor("The lab range");
  expect(within(lab).getByText("Off", { selector: "span" })).toBeInTheDocument();
});

// includeSubdomains and protocol are omitempty on the Go side, so a rule that
// does not use them arrives with no such key at all. Absent must be read as
// its own default — off for the checkbox — and never as undefined or true:
// the box is what the household sees before deciding whether to save.
test("an absent includeSubdomains seeds the box unchecked", async () => {
  mockRules({ rules: [{ ...view.rules[0], targetRaw: { type: "domain", value: "tiktok.com" } }], pending: false });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("No TikTok");
  await userEvent.click(within(card).getByRole("button", { name: "Edit" }));
  expect(within(card).getByLabelText("Everything under it too")).not.toBeChecked();
});

// The stream carries no id, so the guard has to be "a phase that means
// finished": any other phase is an apply still running, and settling on one
// would drop the sentence that says this rule's pause has not landed yet.
test("an apply that is still running does not settle the card", async () => {
  const posted: string[] = [];
  mockRules(view, posted, { then: { rules: [{ ...view.rules[0], paused: true, enabled: false, pausedUntil: null }, ...view.rules.slice(1)] } });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("No TikTok");
  await userEvent.click(within(card).getByRole("button", { name: "Pause" }));
  expect(await within(card).findByText("Pausing this rule now…")).toBeInTheDocument();
  const reads = ruleReads();
  await act(async () => { FakeEventSource.broadcast("apply", { phase: "op", index: 1, total: 4 }); });
  expect(within(card).getByText("Pausing this rule now…")).toBeInTheDocument();
  expect(ruleReads()).toBe(reads);
  await act(async () => { FakeEventSource.broadcast("apply", { phase: "failed", index: 4, total: 4 }); });
  await waitFor(() => expect(ruleReads()).toBe(reads + 1));
  expect(within(card).queryByText("Pausing this rule now…")).not.toBeInTheDocument();
});

// A pause the server refuses must not leave the card claiming it is pausing:
// the refusal and the sentence would contradict each other, and the card
// would wait for ever for an apply that was never started.
test("a refused pause says so and stops waiting", async () => {
  mockRules(view, [], { status: 409, error: "an apply is already running" });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("No TikTok");
  await userEvent.click(within(card).getByRole("button", { name: "Pause" }));
  expect(await within(card).findByRole("alert")).toHaveTextContent("an apply is already running");
  expect(within(card).queryByText("Pausing this rule now…")).not.toBeInTheDocument();
});

// --- D11 (P6): the counts move while the screen is open ---
//
// Every read below is driven by a fake clock, so no test waits a minute for
// one. jsdom's own page is always "visible"; the test that needs the other
// answer shadows the getter and puts it back.
const COUNTS_EVERY = 60_000;

// @testing-library/react's own async wrapper only advances fake timers when a
// Jest global exists, and under Vitest there is none — without this stand-in
// every findBy/waitFor would wait on a timer that never fires.
// Devices.test.tsx carries the same one for the same reason.
function stubJestTimers() {
  vi.stubGlobal("jest", { advanceTimersByTime: (ms: number) => vi.advanceTimersByTime(ms) });
}

// moved is the same view with the counters further along: all the poller is
// allowed to bring back.
const moved = {
  ...view,
  rules: view.rules.map((r) => (r.key === "no-tiktok" ? { ...r, hits: 14 } : r)),
};

test("the counters are re-read every minute", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    mockRules(view, [], { then: moved });
    render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
    const card = await cardFor("No TikTok");
    expect(within(card).getByText("Matched 1,204 times")).toBeInTheDocument();

    await act(async () => { vi.advanceTimersByTime(COUNTS_EVERY); });
    expect(ruleReads()).toBe(2);
    expect(within(card).getByText("Matched 14 times")).toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});

// What comes back is the count and nothing else: a rule's own words are what
// the household is reading, and a read nobody asked for must not rewrite
// them. The second view renames the rule on purpose.
test("the minute's read moves the count and nothing else on the card", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    const renamed = {
      ...moved,
      rules: moved.rules.map((r) => (r.key === "no-tiktok" ? { ...r, name: "No TikTok at all" } : r)),
    };
    mockRules(view, [], { then: renamed });
    render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
    const card = await cardFor("No TikTok");

    await act(async () => { vi.advanceTimersByTime(COUNTS_EVERY); });
    expect(within(card).getByText("Matched 14 times")).toBeInTheDocument();
    expect(within(card).getByRole("heading", { name: "No TikTok" })).toBeInTheDocument();
    expect(within(card).queryByRole("heading", { name: "No TikTok at all" })).not.toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});

// An open form belongs to the household: a read that re-seeded it would throw
// away what they were in the middle of typing, at a moment they cannot
// predict.
test("the minute's read leaves an open form's typing alone", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    mockRules(view, [], { then: moved });
    render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
    const card = await cardFor("No TikTok");
    fireEvent.click(within(card).getByRole("button", { name: "Edit" }));
    fireEvent.change(within(card).getByLabelText("Name"), { target: { value: "No TikTok on school nights" } });

    await act(async () => { vi.advanceTimersByTime(COUNTS_EVERY); });
    expect(within(card).getByLabelText("Name")).toHaveValue("No TikTok on school nights");
  } finally {
    vi.useRealTimers();
  }
});

// hitsLine reads reachesNobody BEFORE the count, so a rule that stops reaching
// nobody is a sentence the page owes the household the moment it is true — and
// it becomes true through another session's apply (a device reserved into a
// group this rule scopes), which this page never sees as a form or a save. A
// refresh that merged only hits would leave "Matches no device yet" sitting
// over a rule that is now matching packets, and the count beside it would be
// the only thing that moved. Like failing on Protect, it is server-decided and
// a sentence rather than a field the household types into.
test("the minute's read follows a rule that has started reaching somebody", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    const nobody = {
      ...view,
      rules: view.rules.map((r) =>
        r.key === "lab-range" ? { ...r, paused: false, enabled: true, reachesNobody: true, hits: 0 } : r),
    };
    const somebody = {
      ...nobody,
      rules: nobody.rules.map((r) => (r.key === "lab-range" ? { ...r, reachesNobody: false, hits: 12 } : r)),
    };
    mockRules(nobody, [], { then: somebody });
    render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
    const card = await cardFor("The lab range");
    expect(within(card).getByText("Matches no device yet")).toBeInTheDocument();

    await act(async () => { vi.advanceTimersByTime(COUNTS_EVERY); });
    expect(ruleReads()).toBe(2);
    expect(within(card).queryByText("Matches no device yet")).not.toBeInTheDocument();
    expect(within(card).getByText("Matched 12 times")).toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});

// countable is the same kind of fact (finding 40i): the server's, a sentence
// rather than something the household types, and it changes through an apply
// this page never made — another session gives a block for every device its
// times, and the rule gains the filter row the router counts on. A refresh
// that merged only hits would leave "The router doesn't count this kind of
// rule" over a rule that is now counted.
test("the minute's read follows a rule the router has started counting", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    const uncounted = {
      ...view,
      rules: view.rules.map((r) => (r.key === "no-tiktok" ? { ...r, countable: false, hits: null } : r)),
    };
    const counted = {
      ...uncounted,
      rules: uncounted.rules.map((r) => (r.key === "no-tiktok" ? { ...r, countable: true, hits: 3 } : r)),
    };
    mockRules(uncounted, [], { then: counted });
    render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
    const card = await cardFor("No TikTok");
    expect(within(card).getByText("The router doesn't count this kind of rule")).toBeInTheDocument();

    await act(async () => { vi.advanceTimersByTime(COUNTS_EVERY); });
    expect(ruleReads()).toBe(2);
    expect(within(card).queryByText("The router doesn't count this kind of rule")).not.toBeInTheDocument();
    expect(within(card).getByText("Matched 3 times")).toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});

// A hidden tab is a page nobody is looking at, and every read costs the
// router a request. The second half of this test is what proves the first
// half means anything: an interval that never fired at all would also send
// no request while hidden.
test("a page nobody is looking at is not read", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "hidden" });
  try {
    mockRules(view, [], { then: moved });
    render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
    await cardFor("No TikTok");
    await act(async () => { vi.advanceTimersByTime(COUNTS_EVERY); });
    expect(ruleReads()).toBe(1);

    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
    await act(async () => { vi.advanceTimersByTime(COUNTS_EVERY); });
    expect(ruleReads()).toBe(2);
  } finally {
    // jsdom's own getter lives on Document.prototype: deleting the own
    // property this test defined is what puts it back.
    Reflect.deleteProperty(document, "visibilityState");
    vi.useRealTimers();
  }
});

// The timer belongs to the screen, so it stops with the screen: an interval
// left behind would keep reading the view for a page nobody is on.
test("unmounting stops the minute's read", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    mockRules(view, [], { then: moved });
    const { unmount } = render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
    await cardFor("No TikTok");
    expect(ruleReads()).toBe(1);

    unmount();
    await act(async () => { vi.advanceTimersByTime(COUNTS_EVERY * 3); });
    expect(ruleReads()).toBe(1);
  } finally {
    vi.useRealTimers();
  }
});

// Wave B2 fix round 1, finding 2: an announcement WITHOUT a focus move —
// the rule switch, Remove, any save whose control survives — must land in a
// live region that EXISTS BEFORE the outcome arrives (empty until it has
// something to say), because a role="status" paragraph inserted already
// populated is not reliably announced. Only a save that unmounted its own
// control (a form closing) may insert a claiming FocusOnMount.
test("a switch save's sentence arrives in a region that was already on the card", async () => {
  mockRules(view, [], { addressed: 1 });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("No TikTok");
  const region = within(card).getByRole("status");
  expect(region).toBeEmptyDOMElement();
  const on = within(card).getByRole("checkbox", { name: "On" });
  await userEvent.click(on);
  const said = await within(card).findByText("One device will be given a fixed address.");
  // The SAME element that was empty now carries the sentence.
  expect(said.closest("p")).toBe(region);
  expect(on).toHaveFocus();
});

// Wave B2 fix round 2, finding 1: a card's outcome region is ONE node for
// the life of the card. A claiming outcome (the edit save — its submit
// unmounted with the form) followed by an announcing one (the switch — the
// card survives) must hand the sentence to the SAME element, not remount a
// fresh paragraph inserted already populated; and a second claiming outcome
// takes the focus again, per event.
test("one region per rule card: claiming and announcing outcomes share the same node", async () => {
  mockRules(view, [], { addressed: 1 });
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("No TikTok");
  const region = within(card).getByRole("status");
  expect(region).toBeEmptyDOMElement();
  // Claiming: the edit save.
  await userEvent.click(within(card).getByRole("button", { name: "Edit" }));
  await userEvent.type(within(card).getByLabelText("Name"), " (old)");
  await userEvent.click(within(card).getByRole("button", { name: "Save" }));
  const said = await within(card).findByText("Tim's laptop will be given a fixed address.");
  await waitFor(() => expect(document.activeElement).toBe(said.closest("p")));
  expect(said.closest("p")).toBe(region);
  // Announcing: the switch — same node, new sentence, the focus stays.
  const on = within(card).getByRole("checkbox", { name: "On" });
  await userEvent.click(on);
  const said2 = await within(card).findByText("One device will be given a fixed address.");
  expect(said2.closest("p")).toBe(region);
  expect(on).toHaveFocus();
  // Claiming again: the next edit save takes the focus once more.
  await userEvent.click(within(card).getByRole("button", { name: "Edit" }));
  await userEvent.type(within(card).getByLabelText("Name"), " (older)");
  await userEvent.click(within(card).getByRole("button", { name: "Save" }));
  const said3 = await within(card).findByText("Tim's laptop will be given a fixed address.");
  await waitFor(() => expect(document.activeElement).toBe(said3.closest("p")));
  expect(said3.closest("p")).toBe(region);
});

// ── M5c Task 21: every problem of a refusal, in place (spec §2.4, §2.8) ─────

// Each of a rule card's other saves says every problem on that card. A pause
// applies at once, so it meets the renderer's refusal too: its sentence
// leads, once.
test.each([
  ["an edit", "No TikTok", 400, REFUSED, SAYS_REFUSED, async (card: HTMLElement) => {
    await userEvent.click(within(card).getByRole("button", { name: "Edit" }));
    await userEvent.type(within(card).getByLabelText("Name"), " (old)");
    await userEvent.click(within(card).getByRole("button", { name: "Save" }));
  }],
  ["a removal", "The lab range", 400, REFUSED, SAYS_REFUSED, async (card: HTMLElement) => {
    await userEvent.click(within(card).getByRole("button", { name: "Remove" }));
  }],
  ["a pause", "No TikTok", 409, UNRENDERABLE, SAYS_UNRENDERABLE, async (card: HTMLElement) => {
    await userEvent.click(within(card).getByRole("button", { name: "Pause" }));
  }],
])("%s says every problem of a refusal on its own card", async (_what, name, status, body, says, edit) => {
  mockRules(view);
  const refused = refuseWrites(status, body);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor(name);
  await edit(card);
  expect((await within(card).findByRole("alert")).textContent).toBe(says);
  expect(refused).toHaveLength(1);
  expect(screen.getAllByRole("alert")).toHaveLength(1);
});

test("a new rule's refusal says every problem in the New rule card", async () => {
  mockRules(view);
  const refused = refuseWrites(400, REFUSED);
  render(<MemoryRouter><PendingCountProvider><Rules /></PendingCountProvider></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Add a rule" }));
  await userEvent.type(screen.getByLabelText("Name"), "No social at night");
  await userEvent.type(screen.getByLabelText("Website name"), "instagram.com");
  await userEvent.click(screen.getByRole("button", { name: "Add this rule" }));
  const card = await cardFor("New rule");
  expect((await within(card).findByRole("alert")).textContent).toBe(SAYS_REFUSED);
  expect(refused.map((r) => r.method)).toEqual(["POST"]);
  expect(screen.getAllByRole("alert")).toHaveLength(1);
});
