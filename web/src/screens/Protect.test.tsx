import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { PendingCountProvider } from "../components/PendingBanner";
import { vi } from "vitest";
import { passwordOnlyPreview } from "../testdata/preview";
import { REFUSED, refuseWrites, SAYS_REFUSED } from "../test/refusal";
import { Protect } from "./Protect";

// The whole view GET /protect answers with (internal/reconcile's ProtectView).
const view = {
  upstream: { mode: "doh", provider: "quad9", url: "", bootstrap: [], servers: [],
    failing: false, lastFailure: null, lookups: "" },
  adlists: [
    { key: "hagezi-light", name: "HaGeZi Light", url: "https://lists.example/hagezi/light.txt",
      enabled: true, curated: true, description: "Ads, trackers and telemetry from the busiest sites, with their subdomains listed too.",
      hostEntries: 79491, roughEntries: 79491, routerNames: 79491, routerMatches: 412,
      lastFetch: new Date().toISOString(), lastOk: new Date().toISOString(), error: "" },
    { key: "oisd-small", name: "OISD Small", url: "https://small.oisd.nl/domainswild2",
      enabled: false, curated: true, description: "Blocks the main names ad and tracker networks answer on, without their subdomains.",
      hostEntries: 0, roughEntries: 60585, routerNames: null, routerMatches: null,
      lastFetch: "0001-01-01T00:00:00Z", lastOk: "0001-01-01T00:00:00Z", error: "" },
    // Fetched two hours ago, tried again ten minutes ago and failing since:
    // the two whens spec §12's sentence prints are two different timestamps.
    { key: "my-own-list", name: "my-own-list", url: "https://mine.example/list.txt",
      enabled: true, curated: false, description: "A list you added.",
      hostEntries: 0, roughEntries: 0, routerNames: 0, routerMatches: 0,
      lastFetch: new Date(Date.now() - 600000).toISOString(),
      lastOk: new Date(Date.now() - 7200000).toISOString(),
      error: "the address answered 502 Bad Gateway" },
    // Never fetched AND failing: store.FeedsRepo.SetError writes last_fetch
    // and error and deliberately leaves last_ok alone, so a list that has
    // failed every attempt since it was added has a zero lastOk and a reason
    // to show. Spec §12's fourth bullet is exactly this row.
    { key: "stevenblack", name: "StevenBlack Unified", url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
      enabled: true, curated: true, description: "A merged list of long-known ad, tracker and malware hosts, with their subdomains.",
      hostEntries: 0, roughEntries: 79809, routerNames: null, routerMatches: null,
      lastFetch: new Date(Date.now() - 600000).toISOString(),
      lastOk: "0001-01-01T00:00:00Z",
      error: "that address does not answer with a blocklist" },
  ],
  switches: { safeSearch: true, forceLocalDns: true, blockDnsBypass: true },
  blockedDomains: [{ domain: "ads.example.com", includeSubdomains: true }],
  allowedDomains: [{ domain: "needed.example.net", includeSubdomains: true }],
  resolvers: { v4Entries: 250, v6Entries: 250, lastFetch: new Date().toISOString(), error: "" },
  cache: { kib: 23289, approximate: false, pending: true },
  log: { enabled: true, retentionDays: 7, storedRows: 1200 },
  // The Threats card's own view, populated in every state it can render at
  // once: a fetched feed with the router's numbers beside it, one that has
  // never fetched, one that is failing, one the budget cut short and one it
  // left over budget altogether.
  threats: {
    feeds: [
      { key: "feodo", name: "Feodo Tracker", description: "Command-and-control servers for banking malware, tracked by abuse.ch.",
        enabled: true, entries: 5, rows: 5, roughEntries: 5,
        lastFetch: new Date().toISOString(), error: "", cutShort: false, overBudget: false,
        onRouter: 5, routerDrops: { packets: 12, since: new Date(Date.now() - 7200000).toISOString() } },
      { key: "spamhaus-drop", name: "Spamhaus DROP", description: "Networks Spamhaus says are wholly controlled by criminals.",
        enabled: true, entries: 0, rows: 0, roughEntries: 1707,
        lastFetch: "0001-01-01T00:00:00Z", error: "the address did not answer in time",
        cutShort: false, overBudget: false, onRouter: null, routerDrops: null },
      { key: "dshield", name: "DShield", description: "The twenty networks scanning the most of the internet in the last three days.",
        enabled: false, entries: 0, rows: 0, roughEntries: 20,
        lastFetch: "0001-01-01T00:00:00Z", error: "", cutShort: false, overBudget: false,
        onRouter: null, routerDrops: null },
      { key: "cins-army", name: "CINS Army", description: "Addresses seen attacking other networks, scored and published by CINS.",
        enabled: true, entries: 15000, rows: 200, roughEntries: 15000,
        lastFetch: new Date().toISOString(), error: "", cutShort: true, overBudget: false,
        onRouter: 200, routerDrops: null },
      { key: "firehol-level1", name: "FireHOL level 1", description: "A merged list of the best-known attack sources, with almost no false alarms.",
        enabled: true, entries: 4661, rows: 0, roughEntries: 4661,
        lastFetch: new Date().toISOString(), error: "", cutShort: false, overBudget: true,
        onRouter: null, routerDrops: null },
    ],
    budget: { used: 60000, max: 60000 },
    logHits: true,
    portScanDetection: true,
    lists: [{ menu: "/ip/firewall/address-list", list: "aw-threat-feodo", wanted: 5, present: 5,
              lastSync: new Date().toISOString(), lastOk: new Date().toISOString(), method: "rest", error: "" }],
    lastDay: { outbound: 7, inbound: 3, bypass: 2, devices: 2 },
  },
  pending: false,
};

// jsdom has no EventSource, and the screen opens the stream on mount, so
// every test needs this — the same shape Dashboard.test.tsx, Alerts.test.tsx
// and Maintain.test.tsx already use, plus a count of closes so unmount can be
// asserted.
class FakeEventSource {
  static last: FakeEventSource | null = null;
  static closed = 0;
  // Wave C §2: the shell's pending provider opens a SECOND stream beside the
  // screen's, exactly as two connections would in the browser. The daemon
  // broadcasts to every subscriber, so tests emit through broadcast() and
  // each open instance delivers to its own handlers.
  static all: FakeEventSource[] = [];
  handlers: Record<string, (ev: MessageEvent) => void> = {};
  constructor(public url: string) {
    FakeEventSource.all.push(this);
    FakeEventSource.last = this;
  }
  addEventListener(name: string, fn: (ev: MessageEvent) => void) {
    this.handlers[name] = fn;
  }
  close() {
    FakeEventSource.closed++;
  }
  emit(name: string, data: unknown) {
    this.handlers[name]?.(new MessageEvent(name, { data: JSON.stringify(data) }));
  }
  static broadcast(name: string, data: unknown) {
    for (const instance of FakeEventSource.all) instance.emit(name, data);
  }
}

// A "protect" payload (internal/feeds' Summary). Its contents are only a
// nudge — the screen re-reads the view — so the tests vary what the *reads*
// answer, not this.
const summary = {
  at: new Date().toISOString(),
  lists: [{ key: "oisd-small", entries: 60585, lastFetch: new Date().toISOString(), error: "" }],
  // The feeds service publishes the threat rows and the budget on the same
  // event (internal/feeds' Summary): the Protect screen re-reads the view
  // rather than trusting any of it, but the payload has to be the shape the
  // service really sends or this fixture would be testing a wire that does
  // not exist.
  threats: [],
  budget: { used: 0, max: 60000 },
  v4Entries: 250,
  v6Entries: 250,
};

function mockProtect(
  v: unknown,
  posted: string[] = [],
  opts: {
    patchStatus?: number; patchError?: string;
    refreshStatus?: number; refreshError?: string;
    // then is what the second and later reads of the view answer: what a
    // finished fetch cycle left behind.
    then?: unknown;
  } = {},
) {
  FakeEventSource.last = null;
  FakeEventSource.all = [];
  FakeEventSource.closed = 0;
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  let reads = 0;
  // R-C-1: nothing is parked until a save parks it. PATCH /protect and the
  // lookup allow/block posts park drafts and flip this; the log switch is a
  // host setting applied at once (D3) and a fetch cycle starts no draft, so
  // neither may summon the tray.
  let parked = false;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    // The docked tray reads the same preview Maintain confirms with — a POST,
    // but a read: answered before the recorder, never counted as a write.
    if (u.includes("/draft/preview")) {
      return new Response(JSON.stringify(parked ? passwordOnlyPreview : { ...passwordOnlyPreview, opCount: 0 }), { status: 200 });
    }
    if (init?.method && init.method !== "GET") {
      posted.push(u + " " + String(init.body ?? ""));
      if (u.includes("/feeds/refresh")) {
        if (opts.refreshStatus && opts.refreshStatus >= 400) {
          return new Response(JSON.stringify({ error: opts.refreshError }), { status: opts.refreshStatus });
        }
        // 202: the answer comes back before the cycle is done.
        return new Response(JSON.stringify({ started: true }), { status: 202 });
      }
      if (opts.patchStatus && opts.patchStatus >= 400) {
        // A refused write parked nothing (§12: the screen stays as it was),
        // so the count must not hear of it either (R-C-1).
        return new Response(JSON.stringify({ error: opts.patchError }), { status: opts.patchStatus });
      }
      if (u.includes("/protect/log") || u.includes("/feeds/refresh")) {
        // A host setting applied at once, and a fetch-cycle kick: neither
        // parks a draft, so neither may flip the tray's count (R-C-1).
      } else if (u.includes("/protect") || u.includes("/dns/queries")) {
        parked = true;
      }
      return new Response(JSON.stringify({ at: "", user: "ajay", source: "protect", baseVersion: 1, intent: "" }), { status: 200 });
    }
    if (u.includes("/dns/queries")) return new Response(JSON.stringify({ items: [], next: 0 }), { status: 200 });
    if (u.includes("/dns/summary")) return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    if (u.includes("/protect")) {
      reads++;
      return new Response(JSON.stringify(reads > 1 && opts.then !== undefined ? opts.then : v), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 404 });
  }));
}

function sent(entry: string): unknown {
  return JSON.parse(entry.split(" ").slice(1).join(" "));
}

// protectReads counts the reads of the view. A "protect" event is only a
// nudge, so what proves the screen followed it is a second GET.
function protectReads(): number {
  return (globalThis.fetch as unknown as { mock: { calls: [RequestInfo | URL, RequestInit?][] } }).mock.calls
    .filter((c) => String(c[0]).endsWith("/protect") && (c[1]?.method ?? "GET") === "GET").length;
}

async function cardFor(heading: string): Promise<HTMLElement> {
  return (await screen.findByRole("heading", { name: heading })).closest("section") as HTMLElement;
}

test("the ads and trackers card shows every list, curated first", async () => {
  mockProtect(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Ads and trackers");
  const names = within(card).getAllByRole("checkbox").map((el) => el.getAttribute("name"));
  expect(names).toEqual(["hagezi-light", "oisd-small", "my-own-list", "stevenblack"]);
  expect(within(card).getByText("HaGeZi Light")).toBeInTheDocument();
  expect(within(card).getByText("Ads, trackers and telemetry from the busiest sites, with their subdomains listed too.")).toBeInTheDocument();
  // Fetched: the real count, when, and the router's own matches.
  expect(within(card).getByText("79,491 names")).toBeInTheDocument();
  expect(within(card).getByText("Fetched just now.")).toBeInTheDocument();
  expect(within(card).getByText("the router has matched 412 lookups since it loaded the list")).toBeInTheDocument();
  // routerMatches is a *int on the Go side: null is "the router did not say"
  // and 0 is "it said none today" (ruling R18). A loaded list with nothing
  // matched reads the sentence with a zero — information, not silence — and
  // only the list the router never reported on stays quiet.
  expect(within(card).getByText("the router has matched 0 lookups since it loaded the list")).toBeInTheDocument();
  const unreported = within(card).getByRole("checkbox", { name: /OISD Small/ }).closest("li") as HTMLElement;
  expect(within(unreported).queryByText(/the router has matched/)).not.toBeInTheDocument();
  // Never fetched: the catalogue's rough size, and the word "about".
  expect(within(card).getByText("about 60,585 names")).toBeInTheDocument();
  expect(within(card).getByText("Not fetched yet.")).toBeInTheDocument();
  // Failing: the last good fetch, then when it last tried, then the reason —
  // two different timestamps, which is why the row carries both.
  expect(within(card).getByText(
    "Last fetched 2 h ago. Failing since 10 min ago: the address answered 502 Bad Gateway.",
  )).toBeInTheDocument();
  // Never fetched AND failing: the reason is shown, not swallowed by the
  // never-fetched sentence (spec §12's fourth bullet).
  expect(within(card).getByText(
    "Not fetched yet. Failing since 10 min ago: that address does not answer with a blocklist.",
  )).toBeInTheDocument();
  // The router has not loaded the custom one.
  expect(within(card).getByText("The router has not loaded this list yet.")).toBeInTheDocument();
  // Only a list the household added can be removed.
  expect(within(card).getAllByRole("button", { name: "Remove" })).toHaveLength(1);
  // cache.approximate is false here: every enabled list's size is the real
  // count, so the sentence does not hedge (spec §4's own rule for "about").
  expect(within(card).getByText("Your router will set aside 23 MB of memory for these lists after the next apply.")).toBeInTheDocument();
});

test("a size that is still a guess says about", async () => {
  mockProtect({ ...view, cache: { kib: 23289, approximate: true, pending: true } });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Ads and trackers");
  expect(within(card).getByText("Your router will set aside about 23 MB of memory for these lists after the next apply.")).toBeInTheDocument();
});

test("a big cache size says so in words as well as amber", async () => {
  mockProtect({ ...view, cache: { kib: 88000, approximate: false, pending: true } });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Ads and trackers");
  expect(within(card).getByText("Your router will set aside 86 MB of memory for these lists after the next apply.")).toBeInTheDocument();
  expect(within(card).getByText("That is a lot for a small router.")).toBeInTheDocument();
});

test("a size the router is already running says so without hedging", async () => {
  // D12: "after the next apply" is about a size the router is not running
  // yet. This one it already set aside, so neither hedge belongs on the
  // card — not even "about", which the data still marks as a guess.
  mockProtect({ ...view, cache: { kib: 24576, approximate: true, pending: false } });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Ads and trackers");
  expect(within(card).getByText("Your router sets aside 24 MB of memory for these lists.")).toBeInTheDocument();
  expect(within(card).queryByText(/after the next apply/)).not.toBeInTheDocument();
});

test("switching a list on sends only that list", async () => {
  const posted: string[] = [];
  mockProtect(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Ads and trackers");
  await userEvent.click(within(card).getByRole("checkbox", { name: /OISD Small/ }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({ adlist: { key: "oisd-small", enabled: true } });
  expect(await screen.findByRole("link", { name: "Review & apply" })).toBeInTheDocument();
});

test("adding a list sends its name and address, and removing one sends its key", async () => {
  const posted: string[] = [];
  mockProtect(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Ads and trackers");
  await userEvent.type(within(card).getByLabelText("Name"), "Ajay's own list");
  await userEvent.type(within(card).getByLabelText("Address"), "https://mine.example/other.txt");
  await userEvent.click(within(card).getByRole("button", { name: "Add a list" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({ adlist: { name: "Ajay's own list", url: "https://mine.example/other.txt" } });
  await userEvent.click(within(card).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(posted).toHaveLength(2));
  expect(sent(posted[1])).toEqual({ adlist: { key: "my-own-list", remove: true } });
});

// Fix wave, finding 5 (F3): both addresses are https:// URLs, case-sensitive
// in the path — an iPhone's default keyboard capitalises the first letter
// into "Https://…", and the refusal ("must be an https:// URL") then reads
// as nonsense to a household who believe they typed exactly that. The
// bootstrap and plain-server fields hold only addresses — digits and dots,
// which no keyboard capitalises — so they need no guard; the blocked and
// allowed names are lowercased by the server (applyDomainPatch), so they
// need none either.
test("the two URL fields opt out of the keyboard's rewriting", async () => {
  mockProtect(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const lists = await cardFor("Ads and trackers");
  const lu = within(lists).getByLabelText("Address");
  expect(lu).toHaveAttribute("autocapitalize", "none");
  expect(lu).toHaveAttribute("autocorrect", "off");
  expect(lu).toHaveAttribute("spellcheck", "false");
  const upstream = await cardFor("Where lookups go");
  await userEvent.click(within(upstream).getByRole("radio", { name: "Encrypted, to an address I give" }));
  const du = within(upstream).getByLabelText("Address");
  expect(du).toHaveAttribute("autocapitalize", "none");
  expect(du).toHaveAttribute("autocorrect", "off");
  expect(du).toHaveAttribute("spellcheck", "false");
});

test("where lookups go offers the six choices in words", async () => {
  const posted: string[] = [];
  mockProtect(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Where lookups go");
  for (const label of ["Plain, to Quad9", "Encrypted, to Quad9", "Encrypted, to Cloudflare", "Encrypted, to Mullvad",
    "Encrypted, to an address I give", "Plain, to servers I give"]) {
    expect(within(card).getByRole("radio", { name: label })).toBeInTheDocument();
  }
  // The choice follows the server's own upstream, which arrives a tick after
  // the card itself: nothing is selected until it has.
  await waitFor(() => expect(within(card).getByRole("radio", { name: "Encrypted, to Quad9" })).toBeChecked());
  expect(within(card).getByText("Encrypted lookups are checked against the certificate bundle Amberwall installed on the router.")).toBeInTheDocument();
  // The address and bootstrap fields only exist for the choice that needs them.
  expect(within(card).queryByLabelText("Address")).not.toBeInTheDocument();
  await userEvent.click(within(card).getByRole("radio", { name: "Encrypted, to an address I give" }));
  await userEvent.type(within(card).getByLabelText("Address"), "https://doh.example/dns-query");
  await userEvent.type(within(card).getByLabelText("Bootstrap addresses"), "198.51.100.1");
  await userEvent.click(within(card).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({
    upstream: { mode: "doh", provider: "custom", url: "https://doh.example/dns-query", bootstrap: ["198.51.100.1"] },
  });
});

// D28: while the router's encrypted lookups are failing it has fallen back to
// the plain servers the renderer wrote beside its DoH address, and the
// household is owed that sentence on the card that chose the encryption —
// the configuration still looks right and names still resolve. A real lookup
// through the router said so.
test("the lookups card says when encrypted DNS has fallen back to plain", async () => {
  mockProtect({ ...view, upstream: { ...view.upstream, failing: true, lastFailure: "2026-09-18T23:30:32Z", lookups: "answered" } });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Where lookups go");
  expect(within(card).getByText("Falling back")).toBeInTheDocument();
  expect(within(card).getByText(
    "Encrypted lookups are failing, so the router is using plain DNS. Lookups still work.")).toBeInTheDocument();
  expect(within(card).queryByText("Failing")).not.toBeInTheDocument();
});

// A router whose clock is before its provider's certificate does not fall
// back: a real lookup gets no answer, and the card must say websites won't
// open, and how to get them back, rather than "Lookups still work".
test("a router that can't look up names says so and names the way out", async () => {
  mockProtect({ ...view, upstream: { ...view.upstream, failing: true, lastFailure: "2026-09-18T23:30:32Z", lookups: "failed" } });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Where lookups go");
  const label = within(card).getByText("Not working");
  expect(label.closest("p")).toHaveClass("err");
  expect(label.querySelector(".dot")).toHaveClass("bad");
  expect(within(card).getByText(
    "Encrypted lookups are failing, and the router can't look up names, so websites won't open. To get them back now, " +
    "choose “Plain, to Quad9” above, save, then review and apply the change.")).toBeInTheDocument();
  expect(within(card).queryByText("Falling back")).not.toBeInTheDocument();
  expect(within(card).queryByText(/Lookups still work/)).not.toBeInTheDocument();
  expect(within(card).queryByText("Failing")).not.toBeInTheDocument();
});

// No answer to read (AW_PROBE_DNS=off, or a router that doesn't let
// Amberwall's lookups in): the card can't tell, and says so.
test("a lookup Amberwall could not make says it can't tell", async () => {
  mockProtect({ ...view, upstream: { ...view.upstream, failing: true, lastFailure: "2026-09-18T23:30:32Z", lookups: "unknown" } });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Where lookups go");
  expect(within(card).getByText("Failing")).toBeInTheDocument();
  expect(within(card).getByText(
    "Encrypted lookups are failing. Amberwall could not ask the router for a name, so it can't tell whether lookups " +
    "still work. If websites won't open, choose “Plain, to Quad9” above, save, then review and apply the change.")).toBeInTheDocument();
  expect(within(card).queryByText("Falling back")).not.toBeInTheDocument();
  expect(within(card).queryByText("Not working")).not.toBeInTheDocument();
});

// The other half of "iff": a card that carried the warning anyway would send
// a household whose encrypted DNS is working off looking for a problem it
// does not have.
test("the lookups card says nothing while lookups stay encrypted", async () => {
  mockProtect(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Where lookups go");
  expect(within(card).queryByText("Falling back")).not.toBeInTheDocument();
  expect(within(card).queryByText(/Encrypted lookups are failing/)).not.toBeInTheDocument();
});

test("plain servers send only the servers", async () => {
  const posted: string[] = [];
  mockProtect(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Where lookups go");
  await userEvent.click(within(card).getByRole("radio", { name: "Plain, to servers I give" }));
  await userEvent.type(within(card).getByLabelText("Servers"), "192.0.2.53, 192.0.2.54");
  await userEvent.click(within(card).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({ upstream: { mode: "plain", servers: ["192.0.2.53", "192.0.2.54"] } });
});

// Launch-safety spec T10: plain lookups to Quad9 are what Amberwall sets up
// now, and a choice of their own, with no schema of their own: mode plain
// with exactly Quad9's two addresses. The choice sends both, and the card
// knows it by both.
const QUAD9_PLAIN = ["9.9.9.9", "149.112.112.112"];

test("plain to Quad9 sends Quad9's two addresses and asks for none", async () => {
  const posted: string[] = [];
  mockProtect(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Where lookups go");
  await waitFor(() => expect(within(card).getByRole("radio", { name: "Encrypted, to Quad9" })).toBeChecked());
  await userEvent.click(within(card).getByRole("radio", { name: "Plain, to Quad9" }));
  expect(within(card).queryByLabelText("Servers")).not.toBeInTheDocument();
  await userEvent.click(within(card).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({ upstream: { mode: "plain", servers: QUAD9_PLAIN } });
});

// Exactly the two; one fewer and one more are servers the household gave;
// and the two beside an encrypted choice are that choice, which the mode
// tells apart.
test.each([
  { why: "plain, to exactly Quad9's two", upstream: { mode: "plain", provider: "", servers: QUAD9_PLAIN },
    want: "Plain, to Quad9" },
  { why: "plain, to one of them", upstream: { mode: "plain", provider: "", servers: ["9.9.9.9"] },
    want: "Plain, to servers I give" },
  { why: "plain, to both and one more", upstream: { mode: "plain", provider: "", servers: [...QUAD9_PLAIN, "192.0.2.53"] },
    want: "Plain, to servers I give" },
  { why: "encrypted, to Quad9, with the two beside it", upstream: { mode: "doh", provider: "quad9", servers: QUAD9_PLAIN },
    want: "Encrypted, to Quad9" },
])("the card knows $why", async ({ upstream, want }) => {
  mockProtect({ ...view, upstream: { ...view.upstream, ...upstream } });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Where lookups go");
  await waitFor(() => expect(within(card).getByRole("radio", { name: want })).toBeChecked());
  expect(within(card).getAllByRole("radio").filter((r) => (r as HTMLInputElement).checked)).toHaveLength(1);
});

// The encrypted choices fail on the one router that has been tried (the
// hAP ax3's "SSL: internal error (6)"), so a line above them says they may.
test("one line above the encrypted choices says they may not work on every router", async () => {
  mockProtect(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Where lookups go");
  const line = within(card).getByText("Encrypted lookups may not work on every router.");
  const radios = within(card).getAllByRole("radio");
  const above = radios.filter((r) => !!(r.compareDocumentPosition(line) & Node.DOCUMENT_POSITION_FOLLOWING));
  const below = radios.filter((r) => !!(line.compareDocumentPosition(r) & Node.DOCUMENT_POSITION_FOLLOWING));
  const name = (r: HTMLElement) => r.closest("label")?.textContent?.trim();
  expect(above.map(name)).toEqual(["Plain, to Quad9"]);
  expect(below.map(name)).toEqual(["Encrypted, to Quad9", "Encrypted, to Cloudflare", "Encrypted, to Mullvad",
    "Encrypted, to an address I give", "Plain, to servers I give"]);
});

test("the three protections carry their own sentences", async () => {
  const posted: string[] = [];
  mockProtect(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Protection");
  expect(within(card).getByText("Google, YouTube, Bing and DuckDuckGo show restricted results on every device.")).toBeInTheDocument();
  expect(within(card).getByText("A device that sets its own DNS server is redirected to the router.")).toBeInTheDocument();
  expect(within(card).getByText("DNS over TLS and known DNS-over-HTTPS resolvers are blocked; an app that insists on its own may fail until it falls back.")).toBeInTheDocument();
  // Both families: 250 IPv4 and 250 IPv6 are 500 addresses the router will
  // carry, and the sentence spec §11 gives says "N resolver addresses".
  expect(within(card).getByText(/^500 resolver addresses, fetched /)).toBeInTheDocument();
  await userEvent.click(within(card).getByRole("checkbox", { name: "Safe search" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({ switches: { safeSearch: false } });
});

// D17 (bench-2026-09-19 finding 29): while every lookup goes through the
// router, that switch also turns iCloud Private Relay off for the network,
// and the household has to be told — an iPhone with the relay on takes
// Safari's lookups round SafeSearch and the blocklists.
test("the switch that sends lookups through the router says it turns the relay off", async () => {
  mockProtect(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Protection");
  const relay = within(card).getByRole("checkbox", { name: "Send every lookup through the router" });
  await waitFor(() => expect(relay).toBeChecked());
  expect(within(card).getByText("iPhones' iCloud Private Relay is turned off on this network, so these protections apply to Safari too.")).toBeInTheDocument();
});

test("with that switch off the relay sentence is gone", async () => {
  mockProtect({ ...view, switches: { ...view.switches, forceLocalDns: false } });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Protection");
  const relay = within(card).getByRole("checkbox", { name: "Send every lookup through the router" });
  await waitFor(() => expect(relay).not.toBeChecked());
  expect(within(card).queryByText("iPhones' iCloud Private Relay is turned off on this network, so these protections apply to Safari too.")).not.toBeInTheDocument();
});

// A household that allowed one of the relay names has not turned Private
// Relay off: the sentence must not claim the router did (fix round ruling on
// D17's allowed-list conflict).
test("with a relay name allowed the sentence is gone", async () => {
  mockProtect({ ...view, allowedDomains: [...view.allowedDomains, { domain: "mask.icloud.com", includeSubdomains: false }] });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Protection");
  const relay = within(card).getByRole("checkbox", { name: "Send every lookup through the router" });
  await waitFor(() => expect(relay).toBeChecked());
  expect(within(card).queryByText("iPhones' iCloud Private Relay is turned off on this network, so these protections apply to Safari too.")).not.toBeInTheDocument();
});

test("the same for the other relay name", async () => {
  mockProtect({ ...view, allowedDomains: [...view.allowedDomains, { domain: "mask-h2.icloud.com", includeSubdomains: false }] });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Protection");
  const relay = within(card).getByRole("checkbox", { name: "Send every lookup through the router" });
  await waitFor(() => expect(relay).toBeChecked());
  expect(within(card).queryByText("iPhones' iCloud Private Relay is turned off on this network, so these protections apply to Safari too.")).not.toBeInTheDocument();
});

test("a v4 source that failed while v6 succeeded still counts", async () => {
  mockProtect({ ...view, resolvers: { v4Entries: 0, v6Entries: 250, lastFetch: new Date().toISOString(), error: "" } });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Protection");
  expect(within(card).getByText(/^250 resolver addresses, fetched /)).toBeInTheDocument();
});

test("with no resolver list fetched the switch says what still happens", async () => {
  mockProtect({ ...view, resolvers: { v4Entries: 0, v6Entries: 0, lastFetch: "0001-01-01T00:00:00Z", error: "" } });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Protection");
  expect(within(card).getByText("The resolver list has not been fetched yet; DNS over TLS is still blocked.")).toBeInTheDocument();
});

test("the two name lists are named, and the allowed list's sentence is beside it", async () => {
  mockProtect(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Blocked and allowed names");
  // Two lists of names with nothing to tell them apart is two identical
  // stacks to a sighted reader and two unnamed lists to a screen reader.
  const blocked = within(card).getByRole("list", { name: "Blocked names" });
  expect(within(blocked).getByText("ads.example.com")).toBeInTheDocument();
  const allowed = within(card).getByRole("list", { name: "Allowed names" });
  expect(within(allowed).getByText("needed.example.net")).toBeInTheDocument();
  // "here" has to mean the list beside it, so the sentence follows the
  // allowed list rather than the whole card.
  const sentence = within(card).getByText("A name here resolves even if a blocklist has it.");
  expect(allowed.compareDocumentPosition(sentence) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
});

test("the two name lists add and remove one name at a time", async () => {
  const posted: string[] = [];
  mockProtect(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Blocked and allowed names");
  expect(within(card).getByText("A name here resolves even if a blocklist has it.")).toBeInTheDocument();
  await userEvent.type(within(card).getByLabelText("Block a name"), "tracker.example");
  await userEvent.click(within(card).getByRole("button", { name: "Block" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({ blockedDomain: { domain: "tracker.example", includeSubdomains: true } });
  await userEvent.type(within(card).getByLabelText("Allow a name"), "needed.example.org");
  await userEvent.click(within(card).getByRole("button", { name: "Allow" }));
  await waitFor(() => expect(posted).toHaveLength(2));
  expect(sent(posted[1])).toEqual({ allowedDomain: { domain: "needed.example.org" } });
  await userEvent.click(within(card).getByRole("button", { name: "Remove ads.example.com" }));
  await waitFor(() => expect(posted).toHaveLength(3));
  expect(sent(posted[2])).toEqual({ blockedDomain: { domain: "ads.example.com", remove: true } });
  // Wave B2 re-expressed this pin: the button that was clicked unmounts with
  // its row, and the outcome sentence IN THE CARD is where the household's
  // place goes — not the add field, whose focus would raise the phone
  // keyboard for an action that typed nothing.
  const said = await within(card).findByText("Amberwall will stop blocking ads.example.com — the change is waiting for your review.");
  await waitFor(() => expect(document.activeElement).toBe(said));
  expect(within(card).getByLabelText("Block a name")).not.toHaveFocus();
});

// The name rows are this screen's one Row composition, and they are the
// plain (div) form: a control inside an anchor is invalid HTML that renders
// fine and breaks keyboard navigation. Pinned so a future "make the name a
// link" change cannot silently put each row's Remove inside the link.
test("no list row nests a control inside a link", async () => {
  mockProtect(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Blocked and allowed names");
  const remove = await within(card).findByRole("button", { name: "Remove ads.example.com" });
  const row = remove.closest("li");
  expect(row).not.toBeNull();
  expect(remove.closest("a")).toBeNull();
  expect(row?.querySelector("a")).toBeNull();
  // And nowhere else on the screen: every anchor carries nothing interactive
  // inside it (the docked tray's review link included, when a draft is up).
  for (const a of document.querySelectorAll("main a")) {
    expect(a.querySelector("button, input, select, textarea, a")).toBeNull();
  }
});

// Task 4's ruling: the shell's app-bar title IS the page's h1 (spec §4.1),
// and no sweep catches a second one — axe's page-has-heading-one only checks
// that at least one exists. So the pin lives here.
test("the screen renders no heading of its own", async () => {
  mockProtect(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  await cardFor("Ads and trackers");
  expect(document.querySelectorAll("h1")).toHaveLength(0);
});

test("a protect event re-reads the view, and the stream is closed on unmount", async () => {
  // What the second read answers is what a finished fetch cycle left behind:
  // the list that had never been fetched now has a real count of its own.
  const fetched = {
    ...view,
    adlists: [
      { ...view.adlists[1], enabled: true, hostEntries: 60585, routerNames: 60585, routerMatches: 7,
        lastFetch: new Date().toISOString(), lastOk: new Date().toISOString() },
    ],
  };
  mockProtect(view, [], { then: fetched });
  const { unmount } = render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Ads and trackers");
  expect(within(card).getByText("about 60,585 names")).toBeInTheDocument();
  await waitFor(() => expect(protectReads()).toBe(1));
  act(() => {
    FakeEventSource.broadcast("protect", summary);
  });
  await waitFor(() => expect(protectReads()).toBe(2));
  expect(await within(card).findByText("60,585 names")).toBeInTheDocument();
  expect(within(card).queryByText("about 60,585 names")).not.toBeInTheDocument();
  unmount();
  // Both subscribers close with the tree: the screen's stream AND the
  // shell's pending-count stream (Wave C §2) — every connection the render
  // opened is closed by the unmount, none left running.
  expect(FakeEventSource.closed).toBe(FakeEventSource.all.length);
  expect(FakeEventSource.closed).toBe(2);
});

test("the fetch button asks once, says so, and waits for the cycle to report back", async () => {
  const posted: string[] = [];
  mockProtect(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Ads and trackers");
  const button = within(card).getByRole("button", { name: "Fetch all lists now" });
  await userEvent.click(button);
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0].split(" ")[0]).toBe("/api/v1/feeds/refresh");
  expect(await within(card).findByText("Fetching the lists now.")).toBeInTheDocument();
  // Not an alert: nothing has gone wrong.
  expect(within(card).queryByRole("alert")).not.toBeInTheDocument();
  expect(button).toHaveAttribute("aria-disabled", "true");
  // The next cycle's event is what ends the sentence and frees the button.
  act(() => {
    FakeEventSource.broadcast("protect", summary);
  });
  await waitFor(() => expect(within(card).queryByText("Fetching the lists now.")).not.toBeInTheDocument());
  expect(button).not.toHaveAttribute("aria-disabled");
});

test("a refusal to fetch lands on the card as its own alert", async () => {
  mockProtect(view, [], { refreshStatus: 409, refreshError: "the lists are already being fetched" });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Ads and trackers");
  await userEvent.click(within(card).getByRole("button", { name: "Fetch all lists now" }));
  const alert = await within(card).findByRole("alert");
  expect(alert).toHaveTextContent("the lists are already being fetched");
  expect(within(card).queryByText("Fetching the lists now.")).not.toBeInTheDocument();
  expect(within(card).getByRole("button", { name: "Fetch all lists now" })).not.toHaveAttribute("aria-disabled");
});

test("a refusal lands on the card that caused it, and keeps what was typed", async () => {
  mockProtect(view, [], { patchStatus: 400, patchError: "a list you add needs an address" });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Ads and trackers");
  await userEvent.type(within(card).getByLabelText("Name"), "Nameless");
  await userEvent.click(within(card).getByRole("button", { name: "Add a list" }));
  const alert = await within(card).findByRole("alert");
  expect(alert).toHaveTextContent("a list you add needs an address");
  // The advice is only actionable if the form still holds what it is about.
  expect(within(card).getByLabelText("Name")).toHaveValue("Nameless");
  // And nowhere else.
  const other = await cardFor("Protection");
  expect(within(other).queryByRole("alert")).not.toBeInTheDocument();
});

test("an accepted save clears the form it came from", async () => {
  const posted: string[] = [];
  mockProtect(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Ads and trackers");
  await userEvent.type(within(card).getByLabelText("Name"), "Ajay's own list");
  await userEvent.type(within(card).getByLabelText("Address"), "https://mine.example/other.txt");
  await userEvent.click(within(card).getByRole("button", { name: "Add a list" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  await waitFor(() => expect(within(card).getByLabelText("Name")).toHaveValue(""));
  expect(within(card).getByLabelText("Address")).toHaveValue("");
});

// One row for each of the six verdict words spec §11 began with (the five
// finding 33 added, for a rule and Private Relay, are format.test.ts's), in
// the shape the server stores them (internal/engine's Verdict and
// internal/api's listNameFor): a curated list's hit carries that list's
// display name, the household's own two lists carry their synthetic keys and
// no name at all, safe search is "rewritten", and an address nobody owns has
// no device behind it.
const rows = [
  { id: 9, at: new Date().toISOString(), deviceId: 1, deviceName: "Ajay's phone", clientIp: "192.168.88.20",
    name: "ads.example", qtype: "A", verdict: "blocked", listKey: "hagezi-light", listName: "HaGeZi Light", outcome: "resolved" },
  { id: 8, at: new Date().toISOString(), deviceId: 1, deviceName: "Ajay's phone", clientIp: "192.168.88.20",
    name: "mine.example", qtype: "A", verdict: "blocked", listKey: "blocked-domain", listName: "", outcome: "resolved" },
  { id: 7, at: new Date().toISOString(), deviceId: null, deviceName: "", clientIp: "192.168.88.99",
    name: "news.example", qtype: "A", verdict: "allowed", listKey: "", listName: "", outcome: "resolved" },
  { id: 6, at: new Date().toISOString(), deviceId: 1, deviceName: "Ajay's phone", clientIp: "192.168.88.20",
    name: "needed.example.net", qtype: "A", verdict: "allowed", listKey: "allowed-domain", listName: "", outcome: "resolved" },
  { id: 5, at: new Date().toISOString(), deviceId: 1, deviceName: "Ajay's phone", clientIp: "192.168.88.20",
    name: "www.bing.com", qtype: "A", verdict: "rewritten", listKey: "safe-search", listName: "", outcome: "resolved" },
  { id: 4, at: new Date().toISOString(), deviceId: 1, deviceName: "Ajay's phone", clientIp: "192.168.88.20",
    name: "nas.home", qtype: "A", verdict: "local", listKey: "", listName: "", outcome: "resolved" },
];

// older is the row the second page brings back, beside one the list already
// has: a page can overlap the one before it when a row arrives while the
// household is reading, and the same lookup must not appear twice.
const older = { ...rows[0], id: 3, name: "older.example" };

// The summary the device filter's options are built from: one real device,
// and the aggregate of the addresses nobody owns (deviceId 0, no name — the
// sentinel decision P15 reserves, never a real id).
const logSummary = {
  window: "24h", total: 6, blocked: 2,
  devices: [{ deviceId: 1, name: "Ajay's phone", total: 4, blocked: 2 },
    { deviceId: 0, name: "", total: 2, blocked: 0 }],
  topBlocked: [],
};

// mockLog is mockProtect with a populated log behind it.
function mockLog(
  v: unknown,
  posted: string[] = [],
  page = { items: rows, next: 0 },
  // postStatus/postError refuse a row action; moreStatus refuses the read
  // "Show more" makes.
  opts: { postStatus?: number; postError?: string; moreStatus?: number } = {},
) {
  // The screen opens the stream on mount here too, so this helper stands on
  // its own feet rather than on a stub an earlier test left behind.
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  let parked = false;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    // The tray's preview read is a POST but a read: never counted as a write.
    // R-C-1: it answers parked only after a row action has actually parked
    // one — a refused action parks nothing.
    if (u.includes("/draft/preview")) {
      return new Response(JSON.stringify(parked ? passwordOnlyPreview : { ...passwordOnlyPreview, opCount: 0 }), { status: 200 });
    }
    if (init?.method && init.method !== "GET") {
      posted.push(u + " " + String(init.body ?? ""));
      if (opts.postStatus && opts.postStatus >= 400) {
        return new Response(JSON.stringify({ error: opts.postError }), { status: opts.postStatus });
      }
      parked = true;
      return new Response(JSON.stringify({ at: "", user: "ajay", source: "protect", baseVersion: 1, intent: "" }), { status: 200 });
    }
    if (u.includes("/dns/queries")) {
      const before = new URL(u, "http://x").searchParams.get("before");
      if (before) {
        if (opts.moreStatus) {
          return new Response(JSON.stringify({ error: "the lookup log could not be read" }), { status: opts.moreStatus });
        }
        return new Response(JSON.stringify({ items: [rows[0], older], next: 0 }), { status: 200 });
      }
      return new Response(JSON.stringify(page), { status: 200 });
    }
    if (u.includes("/dns/summary")) return new Response(JSON.stringify(logSummary), { status: 200 });
    if (u.includes("/protect")) return new Response(JSON.stringify(v), { status: 200 });
    return new Response(JSON.stringify({}), { status: 404 });
  }));
}

test("the lookups card says each verdict in words", async () => {
  mockLog(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  expect(within(card).getByText("Keep a log of lookups per device")).toBeInTheDocument();
  // "for N days" reads the same, with the number as the control (R27).
  const days = within(card).getByLabelText("Days to keep the log");
  expect(days).toHaveValue(7);
  expect(days.closest("span")).toHaveTextContent(/^for\s*days$/);
  // The rows are their own read, one round trip behind the card itself, and
  // the words are read off the log rather than the card: the filter beside
  // it says "Blocked" and "Allowed" too, and those are the filter's words.
  const log = await within(card).findByRole("list");
  for (const word of ["Blocked by HaGeZi Light", "Blocked by your list", "Allowed",
    "Allowed by your list", "Safe search", "Local"]) {
    expect(within(log).getByText(word)).toBeInTheDocument();
  }
  // A device nobody owns shows the bare address instead of a name.
  expect(within(log).getByText("192.168.88.99")).toBeInTheDocument();
  // The time reads as elapsed words, never as a stamp.
  expect(within(log).getAllByText("just now").length).toBe(rows.length);
});

test("the three filters read the words spec §11 gives them", async () => {
  mockLog(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  const show = within(card).getByLabelText("Show");
  for (const label of ["All", "Blocked", "Allowed"]) {
    expect(within(show).getByRole("option", { name: label })).toBeInTheDocument();
  }
  // One option per device the summary knows about, and the addresses nobody
  // owns are a device you can choose rather than a row you cannot reach.
  const device = within(card).getByLabelText("Device");
  expect(await within(device).findByRole("option", { name: "Ajay's phone" })).toBeInTheDocument();
  expect(within(device).getByRole("option", { name: "All devices" })).toBeInTheDocument();
  expect(within(device).getByRole("option", { name: "Addresses nobody owns" })).toBeInTheDocument();
  expect(within(card).getByLabelText("Search")).toBeInTheDocument();
});

test("choosing a device reads that device's lookups, and nobody's reads device=0", async () => {
  mockLog(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  const device = within(card).getByLabelText("Device");
  await within(device).findByRole("option", { name: "Ajay's phone" });
  await userEvent.selectOptions(device, "1");
  await waitFor(() => expect(logReads().some((u) => u.includes("device=1"))).toBe(true));
  // 0 is a filter, not a label: ruling R14 made the server answer ?device=0
  // with exactly the rows no device owns.
  await userEvent.selectOptions(device, "0");
  await waitFor(() => expect(logReads().some((u) => u.includes("device=0"))).toBe(true));
  // And "All devices" asks for everything, by asking for no device at all.
  await userEvent.selectOptions(device, "");
  await waitFor(() => expect(logReads()).toHaveLength(4));
  expect(logReads().at(-1)).not.toContain("device=");
});

test("the lookups card filters, pages and acts on a row", async () => {
  const posted: string[] = [];
  mockLog(view, posted, { items: rows, next: 4 });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  await userEvent.selectOptions(within(card).getByLabelText("Show"), "blocked");
  await waitFor(() => expect(fetchedURLs().some((u) => u.includes("verdict=blocked"))).toBe(true));
  await userEvent.type(within(card).getByLabelText("Search"), "ads");
  await waitFor(() => expect(fetchedURLs().some((u) => u.includes("q=ads"))).toBe(true));
  await userEvent.click(within(card).getByRole("button", { name: "Show more" }));
  await waitFor(() => expect(fetchedURLs().some((u) => u.includes("before=4"))).toBe(true));
  // The second page brings one new row and one the list already had: seven
  // rows, and the repeated lookup appears once.
  const log = within(card).getByRole("list");
  await waitFor(() => expect(within(log).getAllByRole("listitem")).toHaveLength(rows.length + 1));
  expect(within(log).getByText("older.example")).toBeInTheDocument();
  expect(within(log).getAllByText("ads.example")).toHaveLength(1);

  // Every row's two buttons say which name they are for: a page of 50 rows is
  // otherwise 100 buttons with two accessible names between them.
  expect(within(card).getByRole("button", { name: "Allow this name, older.example" })).toBeInTheDocument();
  await userEvent.click(within(card).getAllByRole("button", { name: /^Allow this name, / })[0]);
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0]).toContain("/dns/queries/allow");
  expect(sent(posted[0])).toEqual({ domain: "ads.example" });
  await userEvent.click(within(card).getAllByRole("button", { name: /^Block this name, / })[0]);
  await waitFor(() => expect(posted).toHaveLength(2));
  expect(posted[1]).toContain("/dns/queries/block");
});

test("switching the log off says so and stops showing rows", async () => {
  const posted: string[] = [];
  mockLog({ ...view, log: { enabled: false, retentionDays: 7, storedRows: 0 } }, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  expect(within(card).getByText("Amberwall is not keeping a log of lookups.")).toBeInTheDocument();
  expect(within(card).queryByRole("button", { name: "Show more" })).not.toBeInTheDocument();
  await userEvent.click(within(card).getByRole("checkbox", { name: "Keep a log of lookups per device" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0]).toContain("/protect/log");
  expect(sent(posted[0])).toEqual({ enabled: true });
});

// --- Task 9 fix round: the off-confirm (owner ruling, 2026-09-21) ---------
//
// Switching the log off deletes what is stored (D3: DNSRepo.DeleteAll
// empties dns_queries and the dns_1h rollup) — instant and cannot be
// undone, the corrected F5 rule's confirm case. The dialog says what it
// deletes, from storedRows already on the view; the count is real, never a
// fetch. Turning the log ON deletes nothing and prompts nothing.

test("switching the log off deletes nothing until the dialog confirms", async () => {
  const posted: string[] = [];
  mockLog(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  await userEvent.click(within(card).getByRole("checkbox", { name: "Keep a log of lookups per device" }));
  const dialog = await within(card).findByRole("alertdialog", { name: "Turn off the lookup log?" });
  // The count comes off the view: 1,200 stored rows, stated, not fetched —
  // and the same click also empties the dns_1h rollup, which no count on
  // the view covers, so the sentence names it rather than under-reporting
  // what the one confirmation destroys (fix round 2).
  expect(within(dialog).getByText(
    "Turning this off also deletes the 1,200 lookups Amberwall has kept so far, and the hour-by-hour summary built from them. They can't be brought back.",
  )).toBeInTheDocument();
  // Nothing has gone to the server: not the delete, not anything. The
  // switch itself has not moved either — it follows the server's answer,
  // and the server has been asked for nothing.
  expect(posted).toEqual([]);
  expect(within(card).getByRole("checkbox", { name: "Keep a log of lookups per device" })).toBeChecked();
  await userEvent.click(within(dialog).getByRole("button", { name: "Turn off and delete" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0]).toContain("/protect/log");
  expect(sent(posted[0])).toEqual({ enabled: false });
  expect(within(card).queryByRole("alertdialog")).not.toBeInTheDocument();
});

// "Keep it on" is a pure close: the dialog was a question, and declining it
// sends nothing anywhere. Focus goes home to the switch, the same contract
// the drawer owes its hamburger.
test("keep it on leaves the log on and deletes nothing", async () => {
  const posted: string[] = [];
  mockLog(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  const theSwitch = within(card).getByRole("checkbox", { name: "Keep a log of lookups per device" });
  await userEvent.click(theSwitch);
  const dialog = await within(card).findByRole("alertdialog");
  await userEvent.click(within(dialog).getByRole("button", { name: "Keep it on" }));
  expect(within(card).queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(posted).toEqual([]);
  expect(theSwitch).toBeChecked();
  expect(theSwitch).toHaveFocus();
});

test("switching the log on opens no dialog", async () => {
  const posted: string[] = [];
  mockLog({ ...view, log: { enabled: false, retentionDays: 7, storedRows: 0 } }, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  await userEvent.click(within(card).getByRole("checkbox", { name: "Keep a log of lookups per device" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0]).toContain("/protect/log");
  expect(sent(posted[0])).toEqual({ enabled: true });
  expect(within(card).queryByRole("alertdialog")).not.toBeInTheDocument();
});

// The component pins the safe-default itself; this is the surface saying it:
// the dialog opens asking its question with focus on "Keep it on", so a
// stray Enter or Space declines rather than deletes.
test("the destructive control is not the one focus lands on", async () => {
  mockLog(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  await userEvent.click(within(card).getByRole("checkbox", { name: "Keep a log of lookups per device" }));
  const dialog = await within(card).findByRole("alertdialog");
  expect(within(dialog).getByRole("button", { name: "Keep it on" })).toHaveFocus();
  expect(within(dialog).getByRole("button", { name: "Turn off and delete" })).not.toHaveFocus();
});

// --- Task 9 fix round 2: the retention confirm (owner ruling) --------------
//
// A LOWERED retention is a delete on a timer: the PATCH only writes the
// setting (SetQueryLog's DeleteAll sits behind `enabled != nil`), and the
// sweep at the next hour boundary prunes to the new number (engine/dns.go's
// Prune reads the setting live). The days a lower number excludes were not
// about to expire — they become excluded BY the edit — so the edit is the
// last checkpoint, which is the corrected F5 rule's confirm case. Raising
// deletes nothing and saves at once. Same tone as the log switch: inform,
// never discourage, and both numbers named where a fat-fingered 9-for-90 is
// visible at a glance.

test("lowering the retention deletes nothing until the dialog confirms", async () => {
  const posted: string[] = [];
  mockLog({ ...view, log: { ...view.log, retentionDays: 90 } }, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  // Settle before typing — the same measured race the retention test above
  // documents (an in-flight re-read writes the old value over a mid-flight
  // clear).
  await within(card).findByText("ads.example");
  await waitFor(() => expect(screen.getByRole("radio", { name: "Encrypted, to Quad9" })).toBeChecked());
  const days = within(card).getByLabelText("Days to keep the log");
  expect(days).toHaveValue(90);
  await userEvent.clear(days);
  await userEvent.type(days, "7");
  await userEvent.tab();
  const dialog = await within(card).findByRole("alertdialog", { name: "Keep fewer days of lookups?" });
  expect(within(dialog).getByText(
    "This shortens the log from 90 days to 7 days. Lookups older than 7 days are deleted within the hour and can't be brought back.",
  )).toBeInTheDocument();
  // Both answers carry their number, so the pair reads as 7 versus 90.
  expect(within(dialog).getByRole("button", { name: "Shorten to 7 days" })).toBeInTheDocument();
  expect(within(dialog).getByRole("button", { name: "Keep 90 days" })).toBeInTheDocument();
  // The setting has not moved: nothing is on the wire until the household
  // answers, and the field still shows the typed number.
  expect(posted).toEqual([]);
  await userEvent.click(within(dialog).getByRole("button", { name: "Shorten to 7 days" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0]).toContain("/protect/log");
  expect(sent(posted[0])).toEqual({ retentionDays: 7 });
  expect(within(card).queryByRole("alertdialog")).not.toBeInTheDocument();
});

// Declining is the field's own no-save path: the stored value goes back
// into the number, nothing is sent, and focus returns to the field — the
// anchor the household was editing in.
test("keeping the current days sends nothing and hands the field back", async () => {
  const posted: string[] = [];
  mockLog({ ...view, log: { ...view.log, retentionDays: 90 } }, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  await within(card).findByText("ads.example");
  await waitFor(() => expect(screen.getByRole("radio", { name: "Encrypted, to Quad9" })).toBeChecked());
  const days = within(card).getByLabelText("Days to keep the log");
  await userEvent.clear(days);
  await userEvent.type(days, "7");
  await userEvent.tab();
  const dialog = await within(card).findByRole("alertdialog");
  await userEvent.click(within(dialog).getByRole("button", { name: "Keep 90 days" }));
  expect(within(card).queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(posted).toEqual([]);
  expect(days).toHaveValue(90);
  expect(days).toHaveFocus();
});

test("raising the retention saves at once and opens no dialog", async () => {
  const posted: string[] = [];
  mockLog(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  await within(card).findByText("ads.example");
  await waitFor(() => expect(screen.getByRole("radio", { name: "Encrypted, to Quad9" })).toBeChecked());
  const days = within(card).getByLabelText("Days to keep the log");
  await userEvent.clear(days);
  await userEvent.type(days, "30");
  await userEvent.tab();
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0]).toContain("/protect/log");
  expect(sent(posted[0])).toEqual({ retentionDays: 30 });
  expect(within(card).queryByRole("alertdialog")).not.toBeInTheDocument();
});

test("a refusal to act on a row lands on the lookups card", async () => {
  mockLog(view, [], { items: rows, next: 0 }, { postStatus: 409, postError: "a change is already being applied" });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  await userEvent.click((await within(card).findAllByRole("button", { name: /^Allow this name, / }))[0]);
  const alert = await within(card).findByRole("alert");
  expect(alert).toHaveTextContent("a change is already being applied");
  // And nowhere else, and nothing is offered for review: nothing changed.
  const other = await cardFor("Blocked and allowed names");
  expect(within(other).queryByRole("alert")).not.toBeInTheDocument();
  expect(screen.queryByRole("link", { name: "Review & apply" })).not.toBeInTheDocument();
});

test("a log that will not load says so on the card and keeps the rows it has", async () => {
  mockLog(view, [], { items: rows, next: 4 }, { moreStatus: 500 });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  await userEvent.click(await within(card).findByRole("button", { name: "Show more" }));
  const alert = await within(card).findByRole("alert");
  expect(alert).toHaveTextContent("the lookup log could not be read");
  expect(within(within(card).getByRole("list")).getAllByRole("listitem")).toHaveLength(rows.length);
});

function fetchedURLs(): string[] {
  return (globalThis.fetch as unknown as { mock: { calls: [RequestInfo | URL][] } }).mock.calls.map((c) => String(c[0]));
}

// logReads is every read of the log itself, in the order they were made.
function logReads(): string[] {
  return fetchedURLs().filter((u) => u.includes("/dns/queries"));
}

// The everyday sequence this is about: pick a choice, type the servers, then
// tick a blocklist before pressing Save. The tick re-reads the view, and a
// re-read that re-seeded this form would throw both away with no message.
test("an unrelated save keeps what was typed in the upstream form", async () => {
  const posted: string[] = [];
  mockProtect(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const upstream = await cardFor("Where lookups go");
  await userEvent.click(within(upstream).getByRole("radio", { name: "Plain, to servers I give" }));
  await userEvent.type(within(upstream).getByLabelText("Servers"), "192.0.2.53, 192.0.2.54");

  const lists = await cardFor("Ads and trackers");
  await userEvent.click(within(lists).getByRole("checkbox", { name: /OISD Small/ }));
  await waitFor(() => expect(posted).toHaveLength(1));

  expect(within(upstream).getByRole("radio", { name: "Plain, to servers I give" })).toBeChecked();
  expect(within(upstream).getByLabelText("Servers")).toHaveValue("192.0.2.53, 192.0.2.54");
});

// The same again for the fetch cycle's own event, which arrives at a moment
// the household cannot predict.
test("a protect event keeps what was typed in the upstream form", async () => {
  mockProtect(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const upstream = await cardFor("Where lookups go");
  await userEvent.click(within(upstream).getByRole("radio", { name: "Encrypted, to an address I give" }));
  await userEvent.type(within(upstream).getByLabelText("Address"), "https://doh.example/dns-query");
  await waitFor(() => expect(protectReads()).toBe(1));
  act(() => {
    FakeEventSource.broadcast("protect", summary);
  });
  await waitFor(() => expect(protectReads()).toBe(2));
  expect(within(upstream).getByLabelText("Address")).toHaveValue("https://doh.example/dns-query");
  expect(within(upstream).getByRole("radio", { name: "Encrypted, to an address I give" })).toBeChecked();
});

// An upstream the six choices do not cover — an imported or adopted document
// — must not show a radio for a configuration the router does not have, or
// the next Save writes quad9 on the household's behalf.
test("an upstream the table does not know falls back to the custom choice", async () => {
  mockProtect({ ...view, upstream: { mode: "doh", provider: "nextdns", url: "https://dns.nextdns.io/abc", bootstrap: [], servers: [] } });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Where lookups go");
  await waitFor(() => expect(within(card).getByRole("radio", { name: "Encrypted, to an address I give" })).toBeChecked());
  expect(within(card).getByRole("radio", { name: "Encrypted, to Quad9" })).not.toBeChecked();
  expect(within(card).getByLabelText("Address")).toHaveValue("https://dns.nextdns.io/abc");
});

test("a failed read keeps the last good screen and says what went wrong", async () => {
  // The first read answers; the second — the one the save triggers — does not.
  let reads = 0;
  FakeEventSource.last = null;
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method && init.method !== "GET") {
      return new Response(JSON.stringify({ at: "", user: "ajay", source: "protect", baseVersion: 1, intent: "" }), { status: 200 });
    }
    if (u.includes("/dns/queries")) return new Response(JSON.stringify({ items: [], next: 0 }), { status: 200 });
    if (u.includes("/dns/summary")) return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    if (u.includes("/protect")) {
      reads++;
      if (reads > 1) return new Response(JSON.stringify({ error: "the router is not managed" }), { status: 409 });
      return new Response(JSON.stringify(view), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 404 });
  }));
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Ads and trackers");
  await userEvent.click(within(card).getByRole("checkbox", { name: /OISD Small/ }));
  // The screen says so, and keeps everything it had: a household must be able
  // to tell "it failed" from "it is still loading".
  expect(await screen.findByText("the router is not managed")).toBeInTheDocument();
  expect(screen.queryByText("Loading…")).not.toBeInTheDocument();
  expect(within(card).getByText("HaGeZi Light")).toBeInTheDocument();
});

test("a first read that fails says so instead of loading for ever", async () => {
  FakeEventSource.last = null;
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/protect")) {
      return new Response(JSON.stringify({ error: "the router is not managed" }), { status: 409 });
    }
    return new Response(JSON.stringify({ items: [], next: 0, devices: [], topBlocked: [] }), { status: 200 });
  }));
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  expect(await screen.findByRole("alert")).toHaveTextContent("the router is not managed");
  expect(screen.queryByText("Loading…")).not.toBeInTheDocument();
});

// Every toggle is controlled from the server's answer, so nothing moves until
// the round trip lands — which on a slow API invites a second click, and the
// second click re-sends the same value and is refused: "There's nothing new
// to save."
test("two clicks on one switch send one request", async () => {
  const posted: string[] = [];
  let release: () => void = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  FakeEventSource.last = null;
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    // The tray's preview read is a POST but a read: answered before the
    // recorder, never counted as a write.
    if (u.includes("/draft/preview")) return new Response(JSON.stringify({ opCount: 0 }), { status: 200 });
    if (init?.method && init.method !== "GET") {
      posted.push(u + " " + String(init.body ?? ""));
      await held;
      return new Response(JSON.stringify({ at: "", user: "ajay", source: "protect", baseVersion: 1, intent: "" }), { status: 200 });
    }
    if (u.includes("/dns/queries")) return new Response(JSON.stringify({ items: [], next: 0 }), { status: 200 });
    if (u.includes("/dns/summary")) return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    if (u.includes("/protect")) return new Response(JSON.stringify(view), { status: 200 });
    return new Response(JSON.stringify({}), { status: 404 });
  }));
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Ads and trackers");
  const box = within(card).getByRole("checkbox", { name: /OISD Small/ });
  await userEvent.click(box);
  await waitFor(() => expect(posted).toHaveLength(1));
  // While the first save is in flight the card's controls are out of action.
  expect(box).toHaveAttribute("aria-disabled", "true");
  await userEvent.click(box);
  expect(posted).toHaveLength(1);
  release();
  await waitFor(() => expect(box).not.toHaveAttribute("aria-disabled"));
});

// The Lookups card's "for N days" is the only place a household could ever
// set the retention spec §10 exposes (ruling R27).
test("the retention is an editable number saved with the switch", async () => {
  const posted: string[] = [];
  mockLog(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  const days = within(card).getByLabelText("Days to keep the log");
  // The card is on screen before the screen has finished reading itself: the
  // first page of lookups is still being fetched and the form above is still
  // being seeded from the view. Clearing the field with either of those still
  // in flight loses the clear under this harness, and that is measured rather
  // than assumed: the other update's commit lands between the field being
  // emptied and the clear reaching the state, and that commit writes the
  // state's old value back into the field, where the typed digits then append
  // to it (7 → 714). A household cannot run that race — a browser flushes an
  // input event's own update before any other render can commit — so wait for
  // the screen to settle and do not run it here either.
  await within(card).findByText("ads.example");
  await waitFor(() => expect(screen.getByRole("radio", { name: "Encrypted, to Quad9" })).toBeChecked());
  expect(days).toHaveValue(7);
  await userEvent.clear(days);
  await userEvent.type(days, "14");
  await userEvent.tab();
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0]).toContain("/protect/log");
  expect(sent(posted[0])).toEqual({ retentionDays: 14 });
  // Unchanged, so nothing is sent: leaving the field must not be a save.
  await userEvent.click(days);
  await userEvent.tab();
  expect(posted).toHaveLength(1);
});

// A slower answer must never win over a newer one: the rows on screen are
// the answer to the filter the screen is showing.
test("a slow page never overwrites a newer one", async () => {
  let releaseSlow: () => void = () => {};
  const slow = new Promise<void>((resolve) => { releaseSlow = resolve; });
  FakeEventSource.last = null;
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/dns/queries")) {
      const device = new URL(u, "http://x").searchParams.get("device");
      if (device === "1") {
        await slow; // the older request, answered last
        return new Response(JSON.stringify({ items: [{ ...rows[0], id: 99, name: "stale.example" }], next: 0 }), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [{ ...rows[0], id: 98, name: "fresh.example" }], next: 0 }), { status: 200 });
    }
    if (u.includes("/dns/summary")) return new Response(JSON.stringify(logSummary), { status: 200 });
    if (u.includes("/protect")) return new Response(JSON.stringify(view), { status: 200 });
    return new Response(JSON.stringify({}), { status: 404 });
  }));
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  const device = within(card).getByLabelText("Device");
  await within(device).findByRole("option", { name: "Ajay's phone" });
  await userEvent.selectOptions(device, "1"); // slow, in flight
  await userEvent.selectOptions(device, "0"); // fast, lands first
  expect(await within(card).findByText("fresh.example")).toBeInTheDocument();
  releaseSlow();
  // The older answer arrives now and must be dropped on the floor.
  await new Promise((r) => setTimeout(r, 50));
  expect(within(card).queryByText("stale.example")).not.toBeInTheDocument();
  expect(within(card).getByText("fresh.example")).toBeInTheDocument();
});

// Typing is not eight searches: every keystroke was a LIKE '%…%' scan on
// router-class hardware.
test("the search box is debounced", async () => {
  mockLog(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  const before = logReads().length;
  await userEvent.type(within(card).getByLabelText("Search"), "facebook");
  await waitFor(() => expect(logReads().some((u) => u.includes("q=facebook"))).toBe(true));
  // One read for the settled text, not one per keystroke.
  expect(logReads().length - before).toBeLessThan(8);
});

// Fetch now's own flag is set before the request is awaited, so a cycle that
// reports back first cannot leave the button disabled with nothing to clear it.
test("a cycle that reports back before the request does leaves the button free", async () => {
  let release: () => void = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  FakeEventSource.last = null;
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method && init.method !== "GET") {
      await held;
      return new Response(JSON.stringify({ started: true }), { status: 202 });
    }
    if (u.includes("/dns/queries")) return new Response(JSON.stringify({ items: [], next: 0 }), { status: 200 });
    if (u.includes("/dns/summary")) return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    if (u.includes("/protect")) return new Response(JSON.stringify(view), { status: 200 });
    return new Response(JSON.stringify({}), { status: 404 });
  }));
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Ads and trackers");
  const button = within(card).getByRole("button", { name: "Fetch all lists now" });
  await userEvent.click(button);
  expect(await within(card).findByText("Fetching the lists now.")).toBeInTheDocument();
  act(() => {
    FakeEventSource.broadcast("protect", summary);
  });
  release();
  await waitFor(() => expect(within(card).queryByText("Fetching the lists now.")).not.toBeInTheDocument());
  expect(button).not.toHaveAttribute("aria-disabled");
});

// The banner is an offer to review a change that exists. Applying it in
// another tab makes it stop existing: the terminal apply event reaches the
// shell's provider, whose re-read says the draft is gone — the banner goes
// without this screen saving anything (R-C-1: the tray renders from the one
// count, so the apply event is what can end it here, not a view re-read).
test("the review banner goes away when the change has been applied", async () => {
  let applied = false;
  FakeEventSource.last = null;
  FakeEventSource.all = [];
  FakeEventSource.closed = 0;
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/draft/preview")) {
      return new Response(JSON.stringify(applied ? { ...passwordOnlyPreview, opCount: 0 } : passwordOnlyPreview), { status: 200 });
    }
    if (u.includes("/dns/queries")) return new Response(JSON.stringify({ items: [], next: 0 }), { status: 200 });
    if (u.includes("/dns/summary")) return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    if (u.includes("/protect")) return new Response(JSON.stringify(view), { status: 200 });
    return new Response(JSON.stringify({}), { status: 404 });
  }));
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  expect(await screen.findByRole("link", { name: "Review & apply" })).toBeInTheDocument();
  applied = true;
  await act(async () => { FakeEventSource.broadcast("apply", { phase: "done", index: 1, total: 1 }); });
  await waitFor(() => expect(screen.queryByRole("link", { name: "Review & apply" })).not.toBeInTheDocument());
});

// The Threats card's five feeds are five independent states, and the card has
// to say each one in its own words: no raw key, no menu path, no method name
// reaches a household.
test("the Threats card shows every feed's own state", async () => {
  mockProtect(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Threats");
  // One row per catalogue feed, in catalogue order.
  expect(within(card).getAllByRole("checkbox").map((el) => el.getAttribute("name")))
    .toEqual(["feodo", "spamhaus-drop", "dshield", "cins-army", "firehol-level1", null, null]);
  // A fetched feed: the router's own number (D9), its state sentence, and the
  // dropped count beside it.
  expect(within(card).getByText("5 addresses on the router")).toBeInTheDocument();
  expect(within(card).getByText(/^Fetched /)).toBeInTheDocument();
  expect(within(card).getByText("the router has dropped 12 connections on this list since it loaded it")).toBeInTheDocument();
  // A feed the router holds nothing of — the budget left it out — falls back
  // to Amberwall's own parsed count, and one that has never fetched shows the
  // catalogue's size with the word "about"; P35 puts its error in front of
  // everything else.
  expect(within(card).getByText("4,661 addresses")).toBeInTheDocument();
  expect(within(card).getByText("about 1,707 addresses")).toBeInTheDocument();
  expect(within(card).getByText("the address did not answer in time")).toBeInTheDocument();
  expect(within(card).getByText("Not fetched yet.")).toBeInTheDocument();
  expect(within(card).getByText("Cut short at 200 of 15,000 to stay inside the budget")).toBeInTheDocument();
  expect(within(card).getByText("Over budget, nothing loaded")).toBeInTheDocument();
  expect(within(card).getByText("60,000 of 60,000 addresses")).toBeInTheDocument();
  expect(within(card).getByText("10 connections blocked in the last day, 3 of them from the internet, across 2 devices")).toBeInTheDocument();
  expect(within(card).getByText(/^Lists updated /)).toBeInTheDocument();
  // No raw enum anywhere: not a feed key, not a menu path, not a method.
  expect(within(card).queryByText(/aw-threat-/)).not.toBeInTheDocument();
  expect(within(card).queryByText("firehol-level1")).not.toBeInTheDocument();
  expect(within(card).queryByText(/\/ip\/firewall/)).not.toBeInTheDocument();
});

// D9 (finding 21): each row used to show the count Amberwall fetched while
// the card's total was the router's count after overlap removal, so the rows
// did not add up to it. Each row now reads the router's own number — what was
// actually sent after dedupe and the budget — and the evening's five lists
// sum to the total line.
test("each threat row reads the router's own number, and the rows add up to the total", async () => {
  const held = [12122, 3057, 1613, 16, 5];
  const names = ["CINS Army", "FireHOL level 1", "Spamhaus DROP", "DShield", "Feodo Tracker"];
  mockProtect({
    ...view,
    threats: {
      ...view.threats,
      feeds: held.map((rows, i) => ({
        key: `feed-${i}`, name: names[i], description: `${names[i]}'s own description.`,
        enabled: true, entries: 15000 + i, rows, roughEntries: 15000 + i,
        lastFetch: new Date().toISOString(), error: "", cutShort: false, overBudget: false,
        onRouter: rows, routerDrops: null,
      })),
      budget: { used: 16813, max: 60000 },
    },
  });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Threats");
  const rows = within(card).getAllByText(/addresses on the router$/).map((el) => el.textContent ?? "");
  expect(rows).toEqual([
    "12,122 addresses on the router",
    "3,057 addresses on the router",
    "1,613 addresses on the router",
    "16 addresses on the router",
    "5 addresses on the router",
  ]);
  expect(within(card).getByText("16,813 of 60,000 addresses")).toBeInTheDocument();
  // The point of the row copy: what the rows say adds up to the total line.
  expect(rows.reduce((n, t) => n + Number(t.split(" ")[0].replace(/,/g, "")), 0)).toBe(16813);
});

test("one device reads as a device", async () => {
  mockProtect({ ...view, threats: { ...view.threats, lastDay: { outbound: 1, inbound: 0, bypass: 0, devices: 1 } } });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Threats");
  expect(within(card).getByText("1 connection blocked in the last day, 0 of them from the internet, across 1 device")).toBeInTheDocument();
});

// Decision 6 (2026-09-11): a hit arriving from the internet is blocked and
// counted, and never raises an alert. A household with a scanned connection
// otherwise reads a large "of them from the internet" figure with nothing to
// say why it heard nothing about it, so the card says so itself — next to the
// number, in the voice of the two lines above it.
test("the Threats card says the ones from the internet never raise an alert", async () => {
  mockProtect(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Threats");
  expect(within(card).getByText(
    "Connections from the internet are blocked and counted here, but they never raise an alert. A home internet line is knocked on all day, and there is nothing to do about it.",
  )).toBeInTheDocument();
  // It explains the number it sits under, so it has to sit under it.
  const lines = within(card).getAllByText(/blocked and counted here|blocked in the last day/);
  expect(lines[0].textContent).toContain("blocked in the last day");
});

// D5 (finding 16): the psd rule lives in the IPv4 forward chain, and a frame
// from one LAN device to another is bridged past it — the sentence promises
// only what the rule can see.
test("the port-scan sentence promises only what the rule can see", async () => {
  mockProtect(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Threats");
  expect(within(card).getByText("A device that probes addresses beyond your network raises an alert."))
    .toBeInTheDocument();
});

test("before the first sync the card says so", async () => {
  mockProtect({ ...view, threats: { ...view.threats, lists: [] } });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Threats");
  expect(within(card).getByText("Amberwall is still putting these lists on the router.")).toBeInTheDocument();
});

test("a failing list puts the router's own words on the sync line", async () => {
  mockProtect({ ...view, threats: { ...view.threats, lists: [
    { menu: "/ip/firewall/address-list", list: "aw-threat-feodo", wanted: 5, present: 3,
      lastSync: new Date().toISOString(), lastOk: "0001-01-01T00:00:00Z", method: "import",
      error: "the router refused the import" }] } });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Threats");
  expect(within(card).getByText("the router refused the import")).toBeInTheDocument();
});

test("a reboot says the lists are coming back, until the next sync lands", async () => {
  mockProtect(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Threats");
  // P44: the reboot state cannot be read off the stored rows — `present` is
  // only written at sync time — so it comes from the alarm and is cleared by
  // the "protect" event the sync itself publishes.
  await act(async () => { FakeEventSource.broadcast("alarms", { id: 1, type: "router_reboot", payload: {} }); });
  expect(within(card).getByText("The router restarted; lists reloading")).toBeInTheDocument();
  await act(async () => { FakeEventSource.broadcast("protect", summary); });
  await waitFor(() => expect(within(card).queryByText("The router restarted; lists reloading")).not.toBeInTheDocument());
});

test("a running sync says so", async () => {
  mockProtect(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Threats");
  await act(async () => { FakeEventSource.broadcast("apply", { phase: "lists", index: 1, total: 7, message: "updating the router's lists" }); });
  expect(within(card).getByText("Updating the router's lists…")).toBeInTheDocument();
  // The sync's release emits the progress it displaced — the empty one when
  // nothing has ever been applied — marked restored, which is what ends the
  // span.
  await act(async () => { FakeEventSource.broadcast("apply", { phase: "", index: 0, total: 0, restored: true }); });
  await waitFor(() => expect(within(card).queryByText("Updating the router's lists…")).not.toBeInTheDocument());
  // And the "protect" event the sync publishes clears it too, so a dropped
  // apply event cannot leave the sentence on the card for ever.
  await act(async () => { FakeEventSource.broadcast("apply", { phase: "lists", index: 1, total: 7, message: "updating the router's lists" }); });
  expect(within(card).getByText("Updating the router's lists…")).toBeInTheDocument();
  await act(async () => { FakeEventSource.broadcast("protect", summary); });
  await waitFor(() => expect(within(card).queryByText("Updating the router's lists…")).not.toBeInTheDocument());
});

test("a feed toggle posts exactly one section", async () => {
  const posted: string[] = [];
  mockProtect(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Threats");
  await userEvent.click(within(card).getAllByRole("checkbox")[2]); // dshield, off in the fixture
  await waitFor(() => expect(posted.length).toBe(1));
  expect(sent(posted[0])).toEqual({ threats: { feeds: [{ key: "dshield", enabled: true }] } });
});

test("the two switches post their own field", async () => {
  const posted: string[] = [];
  mockProtect(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Threats");
  await userEvent.click(within(card).getByRole("checkbox", { name: "Tell me about hits" }));
  await waitFor(() => expect(posted.length).toBe(1));
  expect(sent(posted[0])).toEqual({ threats: { logHits: false } });
  await userEvent.click(within(card).getByRole("checkbox", { name: "Watch for port scans" }));
  await waitFor(() => expect(posted.length).toBe(2));
  expect(sent(posted[1])).toEqual({ threats: { portScanDetection: false } });
});

test("a refusal lands on the Threats card and nowhere else", async () => {
  mockProtect(view, [], { patchStatus: 400, patchError: "that list is not one Amberwall ships" });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Threats");
  await userEvent.click(within(card).getAllByRole("checkbox")[2]);
  const alert = await within(card).findByRole("alert");
  expect(alert).toHaveTextContent("that list is not one Amberwall ships");
  expect(within(await cardFor("Ads and trackers")).queryByRole("alert")).not.toBeInTheDocument();
});

test("the fetch button now speaks for every list", async () => {
  mockProtect(view);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Ads and trackers");
  expect(within(card).getByRole("button", { name: "Fetch all lists now" })).toBeInTheDocument();
  expect(within(card).queryByRole("button", { name: "Fetch now" })).not.toBeInTheDocument();
});

// --- D11 (P6): the router's own numbers move while the screen is open ---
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

// moved is the same view with the router's counters further along: the two
// numbers an adlist carries, the packets a threat feed dropped, and the
// closing sentence's own day. Nothing else in it may reach the screen.
const moved = {
  ...view,
  adlists: view.adlists.map((a) => (a.key === "hagezi-light" ? { ...a, routerMatches: 500 } : a)),
  threats: {
    ...view.threats,
    feeds: view.threats.feeds.map((f) =>
      f.key === "feodo" ? { ...f, routerDrops: { packets: 99, since: f.routerDrops!.since } } : f),
    lastDay: { outbound: 30, inbound: 5, bypass: 0, devices: 3 },
  },
};

test("the router's own numbers are re-read every minute", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    mockProtect(view, [], { then: moved });
    render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
    const lists = await cardFor("Ads and trackers");
    const threats = await cardFor("Threats");
    expect(within(lists).getByText("the router has matched 412 lookups since it loaded the list")).toBeInTheDocument();
    expect(within(threats).getByText("the router has dropped 12 connections on this list since it loaded it")).toBeInTheDocument();
    expect(within(threats).getByText(
      "10 connections blocked in the last day, 3 of them from the internet, across 2 devices")).toBeInTheDocument();

    await act(async () => { vi.advanceTimersByTime(COUNTS_EVERY); });
    expect(protectReads()).toBe(2);
    expect(within(lists).getByText("the router has matched 500 lookups since it loaded the list")).toBeInTheDocument();
    expect(within(threats).getByText("the router has dropped 99 connections on this list since it loaded it")).toBeInTheDocument();
    expect(within(threats).getByText(
      "35 connections blocked in the last day, 5 of them from the internet, across 3 devices")).toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});

// The other of a list's two numbers: routerNames is 0 until the router has
// actually loaded the list, and the card says so. It has to follow the
// minute's read for the same reason routerMatches does — "not loaded yet" on
// screen while the router took the list an hour ago is a sentence about a
// state the household is not in. Only this field moves between the two reads
// below, so the sentence going away is the whole of the evidence.
test("the minute's read follows a list the router has now loaded", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    const loaded = {
      ...view,
      adlists: view.adlists.map((a) => (a.key === "my-own-list" ? { ...a, routerNames: 79491 } : a)),
    };
    mockProtect(view, [], { then: loaded });
    render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
    const lists = await cardFor("Ads and trackers");
    expect(within(lists).getByText("The router has not loaded this list yet.")).toBeInTheDocument();

    await act(async () => { vi.advanceTimersByTime(COUNTS_EVERY); });
    expect(protectReads()).toBe(2);
    expect(within(lists).queryByText("The router has not loaded this list yet.")).not.toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});

// The counters are the whole of what a refresh may touch. An upstream that
// moved somewhere else is not this read's to re-seed the form with: the
// address in the box was typed here, and replacing it would drop a change
// nobody had finished making.
test("the minute's read moves the counters and never re-seeds a form", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    const elsewhere = {
      ...moved,
      upstream: { ...view.upstream, mode: "doh", provider: "custom", url: "https://other.example/dns-query" },
    };
    mockProtect(view, [], { then: elsewhere });
    render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
    const card = await cardFor("Where lookups go");
    fireEvent.click(within(card).getByRole("radio", { name: "Encrypted, to an address I give" }));
    fireEvent.change(within(card).getByLabelText("Address"), { target: { value: "https://mine.example/dns-query" } });

    await act(async () => { vi.advanceTimersByTime(COUNTS_EVERY); });
    expect(within(card).getByLabelText("Address")).toHaveValue("https://mine.example/dns-query");
    expect(within(card).getByRole("radio", { name: "Encrypted, to an address I give" })).toBeChecked();
  } finally {
    vi.useRealTimers();
  }
});

// D28's sentence is the one thing on this card a minute's read has to follow:
// encryption can stop in the middle of a page, and until a full reload the
// card went on saying "Encrypted" while the router was already answering in
// the clear — the exact silence D28 exists to break. failing and lookups are
// the server's to decide (it counts the router's log and asks the router for
// a name), and they make a sentence rather than a form, so a read nobody
// asked for clobbers nothing by carrying them. What it may NOT carry is pinned
// by the test above: the form's own fields stay exactly as the household left
// them.
test("the minute's read follows an upstream that has started falling back", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    const fallenBack = {
      ...moved,
      upstream: { ...view.upstream, failing: true, lastFailure: "2026-09-18T23:30:32Z", lookups: "answered" },
    };
    mockProtect(view, [], { then: fallenBack });
    render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
    const card = await cardFor("Where lookups go");
    expect(within(card).queryByText("Falling back")).not.toBeInTheDocument();

    await act(async () => { vi.advanceTimersByTime(COUNTS_EVERY); });
    expect(protectReads()).toBe(2);
    expect(within(card).getByText("Falling back")).toBeInTheDocument();
    expect(within(card).getByText(
      "Encrypted lookups are failing, so the router is using plain DNS. Lookups still work.")).toBeInTheDocument();

    // The next read finds that lookups no longer answer: the card follows.
    fallenBack.upstream = { ...fallenBack.upstream, lookups: "failed" };
    await act(async () => { vi.advanceTimersByTime(COUNTS_EVERY); });
    expect(protectReads()).toBe(3);
    expect(within(card).getByText("Not working")).toBeInTheDocument();
    expect(within(card).queryByText("Falling back")).not.toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});

test("the minute's read leaves a half-typed name alone", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    mockProtect(view, [], { then: moved });
    render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
    const card = await cardFor("Blocked and allowed names");
    fireEvent.change(within(card).getByLabelText("Block a name"), { target: { value: "tracker.example" } });

    await act(async () => { vi.advanceTimersByTime(COUNTS_EVERY); });
    expect(within(card).getByLabelText("Block a name")).toHaveValue("tracker.example");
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
    mockProtect(view, [], { then: moved });
    render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
    await cardFor("Ads and trackers");
    await act(async () => { vi.advanceTimersByTime(COUNTS_EVERY); });
    expect(protectReads()).toBe(1);

    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
    await act(async () => { vi.advanceTimersByTime(COUNTS_EVERY); });
    expect(protectReads()).toBe(2);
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
    mockProtect(view, [], { then: moved });
    const { unmount } = render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
    await cardFor("Ads and trackers");
    expect(protectReads()).toBe(1);

    unmount();
    await act(async () => { vi.advanceTimersByTime(COUNTS_EVERY * 3); });
    expect(protectReads()).toBe(1);
  } finally {
    vi.useRealTimers();
  }
});

// ── Wave B2: every outcome lands where the household is looking ────────────

// §1 + §2: the removed row is gone, so the outcome sentence belongs in the
// card whose row vanished, keyed per event — never the add field, whose
// programmatic focus would raise the phone keyboard for an action that
// typed nothing.
test("removing a list says so in the lists card and keeps the keyboard off the add field", async () => {
  const posted: string[] = [];
  mockProtect(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Ads and trackers");
  await userEvent.click(within(card).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  const said = await within(card).findByText("Amberwall will stop using the my-own-list list — the change is waiting for your review.");
  await waitFor(() => expect(document.activeElement).toBe(said));
  expect(within(card).getByLabelText("Name")).not.toHaveFocus();
});

test("removing a blocked name says so in the names card and keeps the keyboard off the add field", async () => {
  const posted: string[] = [];
  mockProtect(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Blocked and allowed names");
  await userEvent.click(within(card).getByRole("button", { name: "Remove ads.example.com" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  const said = await within(card).findByText("Amberwall will stop blocking ads.example.com — the change is waiting for your review.");
  await waitFor(() => expect(document.activeElement).toBe(said));
  expect(within(card).getByLabelText("Block a name")).not.toHaveFocus();
});

test("removing an allowed name says so in the names card too", async () => {
  const posted: string[] = [];
  mockProtect(view, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Blocked and allowed names");
  await userEvent.click(within(card).getByRole("button", { name: "Remove needed.example.net" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  const said = await within(card).findByText("Amberwall will stop allowing needed.example.net — the change is waiting for your review.");
  await waitFor(() => expect(document.activeElement).toBe(said));
});

// §1(a): the OFF direction completes with the focus on the switch (B1), and
// the card's OWN live region — which exists before the outcome, empty until
// it has something to say — announces the deletion.
test("switching the log off announces the deletion in the card's own live region", async () => {
  const posted: string[] = [];
  mockLog({ ...view, log: { enabled: true, retentionDays: 7, storedRows: 0 } }, posted);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  const region = within(card).getByRole("status");
  expect(region).toBeEmptyDOMElement();
  const theSwitch = within(card).getByRole("checkbox", { name: "Keep a log of lookups per device" });
  await userEvent.click(theSwitch);
  await userEvent.click(await within(card).getByRole("button", { name: "Turn off and delete" }));
  await waitFor(() =>
    expect(region).toHaveTextContent("The lookup log is off, and the lookups it had kept are deleted."));
  expect(theSwitch).toHaveFocus();
});

// Wave B2 fix round 1, finding 1: the deletion sentence is earned — the
// region fills only once the PATCH has actually resolved. An optimistic
// fill before the await claimed data was deleted when the save had failed:
// a false claim that cannot be taken back.
test("a failed log-off never announces the deletion", async () => {
  const posted: string[] = [];
  mockLog(view, posted, { items: rows, next: 0 }, { postStatus: 503, postError: "the address did not answer" });
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  const region = within(card).getByRole("status");
  expect(region).toBeEmptyDOMElement();
  const theSwitch = within(card).getByRole("checkbox", { name: "Keep a log of lookups per device" });
  await userEvent.click(theSwitch);
  await userEvent.click(await within(card).getByRole("button", { name: "Turn off and delete" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(await within(card).findByText("the address did not answer")).toBeInTheDocument();
  expect(region).toBeEmptyDOMElement();
  // And the switch itself never moved: the server has no off to confirm.
  expect(theSwitch).toBeChecked();
});

// ── M5c Task 21: every problem of a refusal, in place (spec §2.4, §2.8) ─────

// A refusal names every setting at fault, and each card says every sentence
// in its own alert. The two problems are Validate's, about settings no card
// here has touched, so any save that parks a change can meet them; the screen
// used to say only the first. The log switch is not here: it is a host
// setting, and its refusals are sentences with no problems (PW-24).
test.each([
  ["Ads and trackers", async (card: HTMLElement) => {
    await userEvent.click(within(card).getByRole("checkbox", { name: /OISD Small/ }));
  }],
  ["Where lookups go", async (card: HTMLElement) => {
    await userEvent.click(within(card).getByRole("radio", { name: "Plain, to servers I give" }));
    await userEvent.type(within(card).getByLabelText("Servers"), "192.0.2.53");
    await userEvent.click(within(card).getByRole("button", { name: "Save" }));
  }],
  ["Protection", async (card: HTMLElement) => {
    await userEvent.click(within(card).getByRole("checkbox", { name: "Safe search" }));
  }],
  ["Threats", async (card: HTMLElement) => {
    await userEvent.click(within(card).getByRole("checkbox", { name: "Tell me about hits" }));
  }],
  ["Blocked and allowed names", async (card: HTMLElement) => {
    await userEvent.type(within(card).getByLabelText("Block a name"), "tracker.example");
    await userEvent.click(within(card).getByRole("button", { name: "Block" }));
  }],
])("the %s card says every problem of a refusal in its own alert", async (heading, edit) => {
  mockProtect(view);
  const refused = refuseWrites(400, REFUSED);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor(heading);
  await edit(card);
  expect((await within(card).findByRole("alert")).textContent).toBe(SAYS_REFUSED);
  expect(refused).toHaveLength(1);
  expect(screen.getAllByRole("alert")).toHaveLength(1);
});

test("a refusal to act on a row says every problem on the lookups card", async () => {
  mockLog(view);
  const refused = refuseWrites(400, REFUSED);
  render(<MemoryRouter><PendingCountProvider><Protect /></PendingCountProvider></MemoryRouter>);
  const card = await cardFor("Lookups");
  await userEvent.click((await within(card).findAllByRole("button", { name: /^Allow this name, / }))[0]);
  expect((await within(card).findByRole("alert")).textContent).toBe(SAYS_REFUSED);
  expect(refused.map((r) => r.url)).toEqual(["/api/v1/dns/queries/allow"]);
  expect(screen.getAllByRole("alert")).toHaveLength(1);
});
