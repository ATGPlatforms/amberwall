import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useNavigate } from "react-router-dom";
import { PendingCountProvider } from "../components/PendingBanner";
import { vi } from "vitest";
import { passwordOnlyPreview } from "../testdata/preview";
import { REFUSED, refusal, refuseWrites, SAYS_REFUSED } from "../test/refusal";
import { DeviceDetail } from "./DeviceDetail";

// The page mounts the Pause card, which opens the apply stream on mount, and
// jsdom has no EventSource. Stubbed for every test in this file rather than
// per test: no test here asserts on the stream itself.
class FakeEventSource {
  handlers: Record<string, (ev: MessageEvent) => void> = {};
  addEventListener(name: string, fn: (ev: MessageEvent) => void) { this.handlers[name] = fn; }
  close() {}
}
beforeEach(() => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
});

const detail = {
  device: { id: 1, mac: "AA:BB:CC:DD:EE:01", name: "", icon: "", vendor: "Apple, Inc.", hostname: "laptop",
    groupId: null, firstSeen: "2026-09-01T10:00:00Z", lastSeen: "2026-09-01T10:05:00Z", online: true,
    randomized: false, mergedInto: null, notes: "", notifyPresence: false, presenceOnlineS: null, presenceOfflineS: null,
    // M4a (spec §9): what GET /devices/{id} now carries. `managed` and
    // `paused` and nothing else, because the other three are omitempty on the
    // Go side and this device has none of them — no fixed address, no
    // bedtime, not paused (internal/api/devices.go:46-50).
    managed: true, paused: false },
  ips: [{ ip: "192.168.88.50", validFrom: "2026-09-01T10:00:00Z", validTo: null }],
  // The rates as the router's registration table gives them: bits per
  // second, as a plain number (finding 43).
  wifi: { ssid: "MyHome", iface: "wifi1", signal: -52, txRate: "573500000", rxRate: "344100000", seenAt: "2026-09-01T10:05:00Z" },
  presence: [{ deviceId: 1, state: "online", at: "2026-09-01T10:00:00Z" }],
  threats: { blockedLastDay: 4, bypassLastDay: 2, lastAt: "2026-09-01T10:04:00Z" },
  usage: {
    today: { up: 640_000_000, down: 3_100_000_000 },
    week: { up: 4_100_000_000, down: 22_000_000_000 },
    month: { up: 15_000_000_000, down: 88_000_000_000 },
    lookupLogOff: false,
  },
  destinations: [
    { name: "video.example", address: "", port: 443, proto: "tcp", up: 12_000_000, down: 2_100_000_000, conns: 14 },
    { name: "", address: "203.0.113.9", port: 8443, proto: "tcp", up: 3_000_000, down: 22_000_000, conns: 2 },
    { name: "", address: "192.0.2.1", port: 0, proto: "icmp", up: 84, down: 84, conns: 1 },
  ],
};

function renderDetail(path = "/devices/1") {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes><Route path="/devices/:id" element={<PendingCountProvider><DeviceDetail /></PendingCountProvider>} /></Routes>
    </MemoryRouter>,
  );
}

// The page reads this device's own lookups on mount (Task 20), so every stub
// below answers those two reads with an empty log rather than letting them
// fall through to the device detail — a stub that did would hand the Lookups
// section a page with no items in it at all.
function dnsRoute(url: RequestInfo | URL): Response | null {
  const u = String(url);
  if (u.includes("/dns/summary")) {
    return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
  }
  if (u.includes("/dns/queries")) return new Response(JSON.stringify({ items: [], next: 0 }), { status: 200 });
  // Task 17: same reason as the two above — the page also reads this device's
  // own blocked connections on mount, and a stub that let it fall through
  // would hand the Threats section the whole device object.
  if (u.includes("/threats/hits")) return new Response(JSON.stringify({ items: [], next: 0 }), { status: 200 });
  return null;
}

// The page carries two forms that write the device — the identity card's and
// the Bedtime card's below it — so both Saves are scoped to the card that
// owns them rather than found by a name two buttons now share. The identity
// card's has no label above the field: the device's own name is the card's
// h2 (the page renders no h1 of its own, §4.1).
function identitySave() {
  const form = screen.getByLabelText("Name").closest("form") as HTMLElement;
  return within(form).getByRole("button", { name: "Save" });
}

function cardFor(heading: string) {
  return screen.getByRole("heading", { name: heading }).closest(".aw-card") as HTMLElement;
}

test("detail shows identity and saves a rename", async () => {
  const patches: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (init?.method === "PATCH") {
      patches.push(String(init.body));
      return new Response(JSON.stringify({ ...detail.device, name: "TV" }), { status: 200 });
    }
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
  renderDetail();
  expect(await screen.findByText("Apple, Inc.")).toBeInTheDocument();
  expect(screen.getByText("192.168.88.50")).toBeInTheDocument();
  expect(screen.getByText(/-52 dBm/)).toBeInTheDocument();
  await userEvent.type(screen.getByLabelText("Name"), "TV");
  await userEvent.click(identitySave());
  await waitFor(() => expect(patches.length).toBe(1));
  // Rename-only save must not also rewrite notes: exact body, no "notes" key.
  expect(JSON.parse(patches[0])).toEqual({ name: "TV" });
});

// Finding 43: the registration table is the router's view, so its tx-rate
// is what the router sends the device, the device's download, and its
// rx-rate is what it hears back, the upload. Each reads in the household's
// units, and a rate the router did not give is left out with its arrow.
test.each([
  ["573500000", "344100000", "Wi-Fi: MyHome · -52 dBm · ↓ 574 Mb/s · ↑ 344 Mb/s"],
  ["573500000", "", "Wi-Fi: MyHome · -52 dBm · ↓ 574 Mb/s"],
  ["", "344100000", "Wi-Fi: MyHome · -52 dBm · ↑ 344 Mb/s"],
  ["", "", "Wi-Fi: MyHome · -52 dBm"],
])("the Wi-Fi line reads the link rates in the household's units: tx %j, rx %j", async (txRate, rxRate, line) => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify({ ...detail, wifi: { ...detail.wifi, txRate, rxRate } }), { status: 200 });
  }));
  renderDetail();
  expect(await screen.findByText(line)).toBeInTheDocument();
});

test("header status row keeps the online/offline label separated from the seen text", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
  const { container } = renderDetail();
  await screen.findByText("Apple, Inc.");
  // Whole-row assertion (not a per-node getByText): the header's status dot
  // label and the "seen …" text sit next to each other with no JSX
  // whitespace between them, so only a real separator survives this check.
  const headerRow = container.querySelector(".row");
  expect(headerRow?.textContent).toContain("online seen");
});

test("Save does not PATCH when nothing changed", async () => {
  const patches: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (init?.method === "PATCH") {
      patches.push(String(init.body));
      return new Response(JSON.stringify(detail.device), { status: 200 });
    }
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
  renderDetail();
  await screen.findByText("Apple, Inc.");
  await userEvent.click(identitySave());
  expect(patches.length).toBe(0);
});

test("a whitespace-only name is trimmed to empty, clearing the custom name", async () => {
  const named = { ...detail, device: { ...detail.device, name: "Ajay's laptop" } };
  const patches: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (init?.method === "PATCH") {
      patches.push(String(init.body));
      return new Response(JSON.stringify({ ...named.device, name: "" }), { status: 200 });
    }
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(named), { status: 200 });
  }));
  renderDetail();
  const nameInput = await screen.findByLabelText("Name");
  expect(nameInput).toHaveValue("Ajay's laptop");
  await userEvent.clear(nameInput);
  await userEvent.type(nameInput, "   ");
  await userEvent.click(identitySave());
  await waitFor(() => expect(patches.length).toBe(1));
  expect(JSON.parse(patches[0])).toEqual({ name: "" });
});

test("choosing a group PATCHes groupId with the numeric id", async () => {
  const patches: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (init?.method === "PATCH") {
      patches.push(String(init.body));
      return new Response(JSON.stringify({ ...detail.device, groupId: 5 }), { status: 200 });
    }
    if (String(url).includes("/groups")) return new Response(JSON.stringify([{ id: 5, name: "Family", icon: "" }]), { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
  renderDetail();
  await screen.findByText("Apple, Inc.");
  await screen.findByRole("option", { name: "Family" });
  await userEvent.selectOptions(screen.getByLabelText("Group"), "5");
  await waitFor(() => expect(patches.length).toBe(1));
  expect(JSON.parse(patches[0])).toEqual({ groupId: 5 });
});

test('choosing "No group" PATCHes groupId to null, not 0 or omitted', async () => {
  const grouped = { ...detail, device: { ...detail.device, groupId: 5 } };
  const patches: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (init?.method === "PATCH") {
      patches.push(String(init.body));
      return new Response(JSON.stringify({ ...grouped.device, groupId: null }), { status: 200 });
    }
    if (String(url).includes("/groups")) return new Response(JSON.stringify([{ id: 5, name: "Family", icon: "" }]), { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(grouped), { status: 200 });
  }));
  renderDetail();
  await screen.findByText("Apple, Inc.");
  const groupSelect = await screen.findByLabelText("Group");
  expect(groupSelect).toHaveValue("5");
  await userEvent.selectOptions(groupSelect, "");
  await waitFor(() => expect(patches.length).toBe(1));
  const body = JSON.parse(patches[0]) as Record<string, unknown>;
  expect(body).toHaveProperty("groupId", null);
});

test("toggling the notify checkbox PATCHes notifyPresence", async () => {
  const patches: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (init?.method === "PATCH") {
      patches.push(String(init.body));
      return new Response(JSON.stringify({ ...detail.device, notifyPresence: true }), { status: 200 });
    }
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
  renderDetail();
  await screen.findByText("Apple, Inc.");
  await userEvent.click(screen.getByLabelText("Tell me when this device comes and goes"));
  await waitFor(() => expect(patches.length).toBe(1));
  expect(JSON.parse(patches[0])).toEqual({ notifyPresence: true });
});

test("merging into another device posts the target id and refreshes the candidate list", async () => {
  const calls: { url: string; method?: string; body?: string }[] = [];
  const candidate = { ...detail.device, id: 2, mac: "AA:BB:CC:DD:EE:02", name: "Ajay's phone" };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    const u = String(url);
    calls.push({ url: u, method: init?.method, body: init?.body === undefined ? undefined : String(init.body) });
    if (u.includes("/groups")) return new Response("[]", { status: 200 });
    if (u.includes("/merge")) return new Response(JSON.stringify({ ...detail.device, id: 2 }), { status: 200 });
    if (u.includes("/devices?")) return new Response(JSON.stringify([candidate]), { status: 200 });
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
  renderDetail();
  await screen.findByText("Apple, Inc.");
  await screen.findByRole("option", { name: "Ajay's phone" });
  await userEvent.selectOptions(screen.getByLabelText("Merge into"), "2");
  await userEvent.click(screen.getByRole("button", { name: "Merge" }));
  await waitFor(() => {
    const mergeCalls = calls.filter((c) => c.method === "POST" && c.url.includes("/devices/1/merge"));
    expect(mergeCalls.length).toBe(1);
    // Field name cross-checked against internal/api/devices.go's handleDeviceMerge: {"into": <id>}.
    expect(JSON.parse(mergeCalls[0].body ?? "")).toEqual({ into: 2 });
  });
  await waitFor(() => {
    const candidateFetches = calls.filter((c) => c.method === "GET" && c.url.includes("/devices?merged=0"));
    // Once on mount, once more after the merge succeeds — the list must not go stale.
    expect(candidateFetches.length).toBeGreaterThanOrEqual(2);
  });
});

// Task 15 fix round 1: every focus-destination fix gets its own pin. The
// merge's success replaces the select + Merge button with the Split button —
// the control's own success swapped it out — so the outcome sentence is
// where the household's place must be. Identity, never containment.
test("a successful merge leaves the household's place on the outcome sentence", async () => {
  const candidate = { ...detail.device, id: 2, mac: "AA:BB:CC:DD:EE:02", name: "Ajay's phone" };
  // The post-merge reload must answer the MERGED device, or the branch
  // swaps straight back and the outcome sentence unmounts before it can
  // take the focus — the reload is the whole reason the sentence exists.
  let merged = false;
  const mergedDetail = { ...detail, device: { ...detail.device, mergedInto: 2 } };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    const u = String(url);
    if (u.includes("/groups")) return new Response("[]", { status: 200 });
    if (u.includes("/merge")) {
      merged = true;
      return new Response(JSON.stringify({ ...detail.device, id: 2, mergedInto: 2 }), { status: 200 });
    }
    if (u.includes("/devices?")) return new Response(JSON.stringify([candidate]), { status: 200 });
    return new Response(JSON.stringify(merged ? mergedDetail : detail), { status: 200 });
  }));
  renderDetail();
  await screen.findByRole("option", { name: "Ajay's phone" });
  await userEvent.selectOptions(screen.getByLabelText("Merge into"), "2");
  await userEvent.click(screen.getByRole("button", { name: "Merge" }));
  const outcome = await screen.findByText(/Folded in\. This address now shares the device/);
  await waitFor(() => expect(outcome).toHaveFocus());
});

// And the split's: the same swap in reverse — the Split button that asked is
// gone with the merged branch, and the sentence back on the select row is
// the destination.
test("splitting a merged device leaves the household's place on the outcome sentence", async () => {
  let merged = true;
  const mergedDetail = { ...detail, device: { ...detail.device, mergedInto: 2 } };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    const u = String(url);
    if (init?.method === "DELETE" && u.includes("/devices/1/merge")) {
      merged = false;
      return new Response(JSON.stringify(detail.device), { status: 200 });
    }
    if (u.includes("/groups")) return new Response("[]", { status: 200 });
    if (u.includes("/devices?")) return new Response("[]", { status: 200 });
    if (u.includes("/devices/1")) return new Response(JSON.stringify(merged ? mergedDetail : detail), { status: 200 });
    return new Response(JSON.stringify(merged ? mergedDetail : detail), { status: 200 });
  }));
  renderDetail();
  await userEvent.click(await screen.findByRole("button", { name: "Split it out again" }));
  const outcome = await screen.findByText(/Split out\. You can name and group this address/);
  await waitFor(() => expect(outcome).toHaveFocus());
});

// mockLookups is the stub the three Lookups tests share: this device's own
// log with one blocked row, and a record of what its row actions posted.
function mockLookups(posted: { url: string; body: string }[] = []) {
  // R-C-1: nothing is parked until this page parks one. A lookup's
  // allow/block and a bedtime save are the page's parking writes (both answer
  // the draft envelope); a rename, a group, a notify toggle, a merge and a
  // split are instant device-record edits and park nothing.
  let parked = false;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    // The tray's preview read is a POST but a read: answered before the
    // recorder, never counted as a write.
    if (u.includes("/draft/preview")) {
      return new Response(JSON.stringify(parked ? passwordOnlyPreview : { ...passwordOnlyPreview, opCount: 0 }), { status: 200 });
    }
    if (init?.method && init.method !== "GET") {
      posted.push({ url: u, body: String(init.body ?? "") });
      if (u.includes("/dns/queries/allow") || u.includes("/dns/queries/block") || u.includes("/schedule")) {
        parked = true;
      }
      return new Response(JSON.stringify({ at: "", user: "ajay", source: "protect", baseVersion: 1, intent: "" }), { status: 200 });
    }
    if (u.includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 9, blocked: 4,
        devices: [], topBlocked: [{ name: "ads.example", count: 3, listKey: "hagezi-light" }] }), { status: 200 });
    }
    if (u.includes("/dns/queries")) {
      return new Response(JSON.stringify({ items: [{ id: 1, at: new Date().toISOString(), deviceId: 1,
        deviceName: "Ajay's phone", clientIp: "192.168.88.20", name: "ads.example", qtype: "A",
        verdict: "blocked", listKey: "hagezi-light", listName: "HaGeZi Light", outcome: "resolved" }], next: 0 }), { status: 200 });
    }
    if (u.includes("/groups")) return new Response("[]", { status: 200 });
    if (u.includes("/devices?")) return new Response("[]", { status: 200 });
    // Task 17: the page also reads this device's own blocked connections on
    // mount, and a stub that let that fall through would hand the Threats
    // section the whole device object.
    if (u.includes("/threats/hits")) return new Response(JSON.stringify({ items: [], next: 0 }), { status: 200 });
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
}

// logReads counts the reads of this device's log: a row action has to leave
// the list fresh, not the one the household acted on.
function logReads(): number {
  return (globalThis.fetch as unknown as { mock: { calls: [RequestInfo | URL][] } }).mock.calls
    .filter((c) => String(c[0]).includes("/dns/queries")).length;
}

test("the device page shows this device's lookups", async () => {
  mockLookups();
  renderDetail();
  expect(await screen.findByRole("heading", { name: "Lookups" })).toBeInTheDocument();
  expect(screen.getByText("4 blocked and 5 allowed in the last day")).toBeInTheDocument();
  // A top blocked name says its count on the same line, so the name below it
  // — the row of the log itself — is the only "ads.example" on the page.
  expect(screen.getByText("ads.example · 3 times")).toBeInTheDocument();
  expect(screen.getByText("ads.example")).toBeInTheDocument();
  expect(screen.getByText("Blocked by HaGeZi Light")).toBeInTheDocument();
  // A row's buttons say which name they are for: the device page shares
  // LookupRows with the Protect screen, and a list of them is otherwise a
  // list of identical accessible names.
  expect(screen.getByRole("button", { name: "Allow this name, ads.example" })).toBeInTheDocument();
  // The device's own lookups, not everybody's.
  const urls = (globalThis.fetch as unknown as { mock: { calls: [RequestInfo | URL][] } }).mock.calls.map((c) => String(c[0]));
  expect(urls.some((u) => u.includes("/dns/queries?device=1"))).toBe(true);
  expect(urls.some((u) => u.includes("/dns/summary?device=1"))).toBe(true);
  // Nothing has been changed yet, so nothing is waiting to be reviewed.
  expect(screen.queryByRole("link", { name: "Review & apply" })).not.toBeInTheDocument();
});

test("blocking a name from a row sends it, re-reads the log and offers the review", async () => {
  const posted: { url: string; body: string }[] = [];
  mockLookups(posted);
  renderDetail();
  await screen.findByRole("heading", { name: "Lookups" });
  const reads = logReads();
  await userEvent.click(screen.getByRole("button", { name: "Block this name, ads.example" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0].url).toContain("/api/v1/dns/queries/block");
  expect(JSON.parse(posted[0].body)).toEqual({ domain: "ads.example" });
  await waitFor(() => expect(logReads()).toBeGreaterThan(reads));
  // A row action is an intent edit (D4), so this page makes the same offer
  // the Protect screen makes, in the same words — now the docked tray's.
  expect(await screen.findByRole("link", { name: "Review & apply" })).toHaveAttribute("href", "/maintain");
  expect(screen.getByText("They are saved here. Your router is still running what it had before.")).toBeInTheDocument();
});

test("allowing a name from a row sends it and offers the review too", async () => {
  const posted: { url: string; body: string }[] = [];
  mockLookups(posted);
  renderDetail();
  await screen.findByRole("heading", { name: "Lookups" });
  const reads = logReads();
  await userEvent.click(screen.getByRole("button", { name: "Allow this name, ads.example" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0].url).toContain("/api/v1/dns/queries/allow");
  expect(JSON.parse(posted[0].body)).toEqual({ domain: "ads.example" });
  await waitFor(() => expect(logReads()).toBeGreaterThan(reads));
  expect(await screen.findByRole("link", { name: "Review & apply" })).toBeInTheDocument();
});

// A summary that will not read must not take the sentence with it: an absent
// "N blocked and M allowed in the last day" reads as "this device has looked
// nothing up", which is a different thing.
test("a failed summary read keeps the sentence and says what went wrong", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/dns/summary")) {
      return new Response(JSON.stringify({ error: "the lookup log could not be read" }), { status: 500 });
    }
    // The summary is this test's own failure; every other read the page
    // makes on mount — the log, and now the device's blocked connections —
    // is the empty page dnsRoute answers with.
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (u.includes("/groups")) return new Response("[]", { status: 200 });
    if (u.includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
  renderDetail();
  expect(await screen.findByRole("heading", { name: "Lookups" })).toBeInTheDocument();
  expect(await screen.findByRole("alert")).toHaveTextContent("the lookup log could not be read");
});

// Fix wave, finding 3: only the fetch that gates the screen may write the
// gating error. The summary's rejection used to land in the shared err the
// !detail gate reads, so a summary that failed while the device read was
// still in flight could show ITS sentence at the gate — "the lookup log
// could not be read" with a Try again button — and, once the device landed,
// left that same sentence parked at the page's foot as if the page's own
// read had failed. The summary gets its own state and its own slot: the
// assertion is on WHERE the sentence renders — inside the Lookups card, and
// nowhere else. A naive quiet `.catch(() => {})` fails this too: there the
// sentence is nowhere at all, and the card reads as "nothing looked up".
// The device answer is delayed one macrotask so the summary's failure really
// does land first — the ordering the reviewer verified.
test("a summary that fails during the first load does not take the device page's gate", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/dns/summary")) {
      return new Response(JSON.stringify({ error: "the lookup log could not be read" }), { status: 500 });
    }
    if (u.includes("/dns/queries")) return new Response(JSON.stringify({ items: [], next: 0 }), { status: 200 });
    if (u.includes("/threats/hits")) return new Response(JSON.stringify({ items: [], next: 0 }), { status: 200 });
    if (u.includes("/groups")) return new Response("[]", { status: 200 });
    if (u.includes("/devices?")) return new Response("[]", { status: 200 });
    if (u.includes("/devices/1")) {
      return new Promise<Response>((resolve) => {
        setTimeout(() => resolve(new Response(JSON.stringify(detail), { status: 200 })), 0);
      });
    }
    return new Response(JSON.stringify({}), { status: 404 });
  }));
  renderDetail();
  expect(await screen.findByText("Apple, Inc.")).toBeInTheDocument();
  // The sentence is said exactly once, in the summary's own slot inside the
  // Lookups card — not at the shared foot slot, and not behind a Try again.
  const lookups = cardFor("Lookups");
  expect(within(lookups).getByRole("alert")).toHaveTextContent("the lookup log could not be read");
  expect(screen.getAllByRole("alert")).toHaveLength(1);
  expect(screen.queryByRole("button", { name: "Try again" })).not.toBeInTheDocument();
});

// And the counts read the way every other count in the app does.
test("the device page's counts are grouped in thousands", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 21000, blocked: 4321,
        devices: [], topBlocked: [{ name: "ads.example", count: 1234, listKey: "hagezi-light" }] }), { status: 200 });
    }
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (u.includes("/groups")) return new Response("[]", { status: 200 });
    if (u.includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
  renderDetail();
  expect(await screen.findByText("4,321 blocked and 16,679 allowed in the last day")).toBeInTheDocument();
  expect(screen.getByText("ads.example · 1,234 times")).toBeInTheDocument();
});

// ── Task 17 (M3b, spec §11): this device's own blocked connections ──────

test("the device page shows what has been blocked for it", async () => {
  const at = new Date(Date.now() - 60000).toISOString();
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/threats/hits")) {
      return new Response(JSON.stringify({ items: [
        { id: 3, at, deviceId: 1, deviceName: "laptop", kind: "threat", direction: "out",
          src: "192.168.88.50", dst: "203.0.113.9", dstPort: 443, proto: "TCP",
          feed: "feodo", feedName: "Feodo Tracker" },
        { id: 2, at, deviceId: 1, deviceName: "laptop", kind: "bypass", direction: "out",
          src: "192.168.88.50", dst: "1.1.1.1", dstPort: 853, proto: "TCP", feed: "dot", feedName: "" },
        { id: 1, at, deviceId: 1, deviceName: "laptop", kind: "portscan", direction: "out",
          src: "192.168.88.50", dst: "192.168.88.40", dstPort: 0, proto: "TCP", feed: "", feedName: "" },
      ], next: 0 }), { status: 200 });
    }
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (u.includes("/groups")) return new Response("[]", { status: 200 });
    if (u.includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
  renderDetail();
  expect(await screen.findByRole("heading", { name: "Threats" })).toBeInTheDocument();
  expect(screen.getByText("4 threats blocked and 2 encrypted-DNS attempts stopped in the last day")).toBeInTheDocument();
  expect(screen.getByText("203.0.113.9:443")).toBeInTheDocument();
  expect(screen.getByText(/Feodo Tracker/)).toBeInTheDocument();
  // P47: no raw enum reaches the DOM. A bypass row's feed is the synthetic
  // "dot" and a scan's is empty, so both get a word instead.
  expect(screen.getByText(/encrypted DNS/)).toBeInTheDocument();
  expect(screen.getByText(/port scan/)).toBeInTheDocument();
  expect(screen.queryByText(/\bdot\b/)).not.toBeInTheDocument();
  expect(screen.queryByText(/portscan/)).not.toBeInTheDocument();
  // A row with no port shows no port rather than ":0".
  expect(screen.getByText("192.168.88.40")).toBeInTheDocument();
});

test("a device with nothing blocked says so", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    const u = String(url);
    if (u.includes("/groups")) return new Response("[]", { status: 200 });
    if (u.includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify({ ...detail,
      threats: { blockedLastDay: 0, bypassLastDay: 0, lastAt: "0001-01-01T00:00:00Z" },
      usage: { today: { up: 0, down: 0 }, week: { up: 0, down: 0 }, month: { up: 0, down: 0 }, lookupLogOff: false },
      destinations: [] }), { status: 200 });
  }));
  renderDetail();
  expect(await screen.findByText("Nothing has been blocked for this device.")).toBeInTheDocument();
});

// ── Task 14 (M3c, spec §13): this device's usage and its destinations ───

// M3c (spec §13): three sentences of totals as the router counted them, and
// the top destinations of the last day by name or address.
test("the device page says its usage and destinations", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify({ ...detail, usage: { ...detail.usage, now: { upBps: 1200, downBps: 8_400_000, at: new Date().toISOString() } } }), { status: 200 });
  }));
  renderDetail();
  expect(await screen.findByText("Right now ↓ 67.2 Mb/s · ↑ 10 kb/s")).toBeInTheDocument();
  expect(screen.getByText("Today ↓ 3.1 GB · ↑ 640 MB. This week ↓ 22 GB · ↑ 4.1 GB. This month ↓ 88 GB · ↑ 15 GB.")).toBeInTheDocument();
  expect(screen.getByText("As counted by the router.")).toBeInTheDocument();
  expect(screen.getByText("In the last day")).toBeInTheDocument();
  const video = screen.getByText("video.example").closest("li");
  expect(video?.textContent).toContain("443/tcp");
  expect(video?.textContent).toContain("↓ 2.1 GB · ↑ 12 MB");
  expect(screen.getByText("203.0.113.9").closest("li")?.textContent).toContain("8443/tcp");
  // A protocol with no port shows the protocol alone, never ":0".
  expect(screen.getByText("192.0.2.1").closest("li")?.textContent).toContain("icmp");
  expect(screen.queryByText(/0\/icmp/)).not.toBeInTheDocument();
  expect(screen.queryByText(/Names are not shown/)).not.toBeInTheDocument();
});

test("the device page has empty states for usage and destinations, and says why names are missing", async () => {
  const quiet = { ...detail, usage: { today: { up: 0, down: 0 }, week: { up: 0, down: 0 }, month: { up: 0, down: 0 }, lookupLogOff: false }, destinations: [] };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(quiet), { status: 200 });
  }));
  renderDetail();
  expect(await screen.findByText("No internet traffic yet.")).toBeInTheDocument();
  expect(screen.getByText("No internet traffic in the last day.")).toBeInTheDocument();
  expect(screen.queryByText(/Right now/)).not.toBeInTheDocument();
});

test("with the lookup log off, an unnamed destination says why", async () => {
  const off = { ...detail, usage: { ...detail.usage, lookupLogOff: true } };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(off), { status: 200 });
  }));
  renderDetail();
  expect(await screen.findByText("Names are not shown because the lookup log is off.")).toBeInTheDocument();
});

// m1.md gap: load() used to swallow its own error, so a failed reload
// inside act() never threw and onSuccess fired anyway.
test("a failing reload does not call the success callback", async () => {
  const candidateFetches: number[] = [];
  let reloadShouldFail = false;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    const u = String(url);
    if (u.includes("/groups")) return new Response("[]", { status: 200 });
    if (u.includes("/merge")) {
      // The merge itself lands; it is the reload straight after it — the
      // same load() act() awaits — that fails.
      reloadShouldFail = true;
      return new Response(JSON.stringify({ ...detail.device, id: 2 }), { status: 200 });
    }
    if (u.includes("/devices?")) {
      candidateFetches.push(1);
      return new Response(JSON.stringify([{ ...detail.device, id: 2, mac: "AA:BB:CC:DD:EE:02", name: "Ajay's phone" }]), { status: 200 });
    }
    if (reloadShouldFail) return new Response(JSON.stringify({ error: "internal error" }), { status: 500 });
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
  renderDetail();
  await screen.findByText("Apple, Inc.");
  await screen.findByRole("option", { name: "Ajay's phone" });
  const before = candidateFetches.length;
  await userEvent.selectOptions(screen.getByLabelText("Merge into"), "2");
  await userEvent.click(screen.getByRole("button", { name: "Merge" }));
  // The failed reload's own error reaches the page.
  await screen.findByRole("alert");
  // loadCandidates is Merge's onSuccess: it must not run again off the back
  // of a reload that failed.
  expect(candidateFetches.length).toBe(before);
});

// P3 (Ajay, 2026-09-11): the line is hidden while both rates are zero, and
// shown once either one moves.
test("the Right now line is hidden while both rates are zero", async () => {
  const idle = { ...detail, usage: { ...detail.usage, now: { upBps: 0, downBps: 0, at: new Date().toISOString() } } };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(idle), { status: 200 });
  }));
  renderDetail();
  await screen.findByText("Apple, Inc.");
  expect(screen.queryByText(/Right now/)).not.toBeInTheDocument();
});

test("the Right now line shows once one rate is non-zero", async () => {
  const trickle = { ...detail, usage: { ...detail.usage, now: { upBps: 0, downBps: 1200, at: new Date().toISOString() } } };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(trickle), { status: 200 });
  }));
  renderDetail();
  expect(await screen.findByText("Right now ↓ 10 kb/s · ↑ 0 b/s")).toBeInTheDocument();
});

// ── Task 18 (M4a, spec §10): the device page's Pause card ────────────────


// D3 puts both write idioms on one page, and a bedtime save lands in the same
// single pending draft as everything else here: the offer to review comes from
// the page's own flag, raised through onSaved, so exactly one appears.
test("a bedtime save offers the review once, and only reloads the device", async () => {
  const reads = { n: 0 };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    if (String(url).includes("/draft/preview")) return new Response(JSON.stringify(passwordOnlyPreview), { status: 200 });
    if (init?.method === "PATCH") {
      return new Response(JSON.stringify({
        draft: { at: "", user: "ajay", source: "rules", baseVersion: 1, intent: "" }, addressed: 0,
      }), { status: 200 });
    }
    reads.n++;
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
  renderDetail();
  await screen.findByText("Apple, Inc.");
  const card = cardFor("Bedtime");
  // The device above carries no schedule key at all — the wire's omitempty —
  // so both rows start off and switching one on is a real change.
  await userEvent.click(within(card).getByLabelText("Bedtime on weekdays (Mon–Fri)"));
  await userEvent.click(within(card).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(reads.n).toBe(2));
  expect(screen.getAllByRole("link", { name: "Review & apply" })).toHaveLength(1);
});

// The other half of that single offer: a row action and a bedtime save are
// two different edits made from two different cards, and both land in the
// SAME one pending draft (D4). Two flags — the page's and a card-local one —
// would put two offers on screen to review one change.
test("a Lookups row action and a bedtime save raise one review offer between them", async () => {
  const posted: { url: string; body: string }[] = [];
  mockLookups(posted);
  renderDetail();
  await screen.findByRole("heading", { name: "Lookups" });
  // The row action first: the page's own flag is already up when the card's
  // save lands, which is the state a second flag cannot see.
  await userEvent.click(screen.getByRole("button", { name: "Allow this name, ads.example" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(await screen.findByRole("link", { name: "Review & apply" })).toBeInTheDocument();
  const card = cardFor("Bedtime");
  await userEvent.click(within(card).getByLabelText("Bedtime on weekdays (Mon–Fri)"));
  await userEvent.click(within(card).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted.some((p) => p.url.includes("/devices/1/schedule"))).toBe(true));
  // One draft, whatever took to make it: exactly one offer to review it.
  await waitFor(() => expect(screen.getAllByRole("link", { name: "Review & apply" })).toHaveLength(1));
});

// The card reads its state from the device the page already carries: a page
// that mounted it with a hardcoded "not paused" would still pass the test
// above, and would show the four buttons to a household looking at a device
// they can see is paused.
test("a paused device's own state is what the card shows", async () => {
  const paused = { ...detail, device: { ...detail.device, paused: true, pausedUntil: "2026-09-16T15:30:00Z" } };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(paused), { status: 200 });
  }));
  renderDetail();
  const until = new Date("2026-09-16T15:30:00Z").toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  expect(await screen.findByText(`Paused until ${until}`)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Resume" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Until I say" })).not.toBeInTheDocument();
});

// ── Fix wave: a row merged into another is one of several ways the same
// device connects, and both cards below the identity block are about the
// DEVICE ───────────────────────────────────────────────────────────────────

// The server writes a pause and a bedtime against the row a merged row folds
// into, so this page's own `paused` and `schedule` are the alias row's — a
// device paused on its other network would render "not paused" and offer to
// pause it again, which is the shape of the defect M4a had to fix late. A page
// that cannot describe the state does not offer the control: it says what it
// is looking at and links to the device. "Split it out again" is this page's
// own action and stays exactly where it was.
test("a merged row's page offers neither card and links to the device instead", async () => {
  const alias = { ...detail, device: { ...detail.device, id: 7, mergedInto: 3, paused: true } };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(alias), { status: 200 });
  }));
  renderDetail("/devices/7");
  await screen.findByText("Apple, Inc.");
  // Wave C §4 splits the old combined card in two; the page still offers
  // NEITHER CONTROL: no durations, no resume, no bedtime fields — each card
  // says what it is looking at and links to the device instead.
  expect(screen.queryByRole("button", { name: "Until tomorrow" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Resume" })).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Bedtime on weekdays (Mon–Fri)")).not.toBeInTheDocument();
  expect(screen.getByText(/Pausing it belongs to the device itself/)).toBeInTheDocument();
  expect(screen.getByText(/Setting a bedtime belongs to the device itself/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Split it out again" })).toBeInTheDocument();
  // Three links now point at the device's own page — the identity card's
  // group note, and one in each of the two split cards — so the Pause
  // card's is the one asserted here rather than whichever the page
  // happened to render first.
  expect(within(cardFor("Pause")).getByRole("link", { name: /own page/ })).toHaveAttribute("href", "/devices/3");
  expect(within(cardFor("Bedtime")).getByRole("link", { name: /own page/ })).toHaveAttribute("href", "/devices/3");
});

// The same reasoning as the pause and bedtime cards one card below, and it
// took a whole-branch review to notice this control shares it. Once a device
// is merged, devicePromoter files every one of its rows under the SUBJECT's
// group, so an alias row's own group is never read by anything that renders.
// The select posted a value, the request succeeded, and nothing happened.
test("a merged row's page does not offer a group it will not honour", async () => {
  const alias = { ...detail, device: { ...detail.device, id: 7, mergedInto: 3 } };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (String(url).includes("/groups")) return new Response(JSON.stringify([{ id: 5, name: "Kids" }]), { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(alias), { status: 200 });
  }));
  renderDetail("/devices/7");
  await screen.findByText("Apple, Inc.");
  expect(screen.queryByLabelText("Group")).not.toBeInTheDocument();
  expect(screen.getByText(/group belongs to the device itself/)).toBeInTheDocument();
  // The rest of the identity card is this row's own and stays: a name, a note
  // and the presence toggle are per-network facts about THIS address.
  expect(screen.getByLabelText("Name")).toBeInTheDocument();
  expect(screen.getByLabelText("Notes")).toBeInTheDocument();
  expect(identitySave()).toBeInTheDocument();
});

// ── B5: the stored error was structurally unreachable ──────────────────────

// §4.1: the shell's app-bar title is the page's h1 — for /devices/:id it
// reads "Devices" (longest prefix) — so this page renders none of its own.
// The device's own name stays a heading, as the identity card's h2. No sweep
// catches a duplicate (page-has-heading-one only checks that at least one h1
// exists), so the absence is pinned here.
test("the device page renders no h1 of its own; the device's name is the identity card's h2", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (String(url).includes("/groups") || String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
  renderDetail();
  expect(await screen.findByText("Apple, Inc.")).toBeInTheDocument();
  expect(screen.queryAllByRole("heading", { level: 1 })).toEqual([]);
  expect(screen.getByRole("heading", { level: 2, name: "laptop" })).toBeInTheDocument();
});

// load() has always set err before rethrowing, but the element that rendered
// it sat below the !detail early return — on a failed FIRST load detail is
// null, so the gate returned "Loading…" and the message could never appear.
// The assertion is on the document, deliberately: a check on the err state
// alone would have passed against the broken code, because the state was
// always set — it just had no path to the screen.
test("a failed first load says so instead of loading for ever", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (String(url).includes("/devices/1")) {
      return new Response(JSON.stringify({ error: "the device could not be read" }), { status: 500 });
    }
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  renderDetail();
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("the device could not be read");
  expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
  expect(screen.queryByText("Loading…")).not.toBeInTheDocument();
});

// Carried from m5a/defects (#5): setDetail was never reset when deviceID
// changed, so navigating from a loaded device to one whose load FAILS left
// the first device's details — its notes, its pause state — on screen under
// the second device's URL, with nothing saying the load had failed.
// Confidently wrong is worse than blank: the page resets to its loading gate
// when the device changes, and a failed load is said for the device that
// failed, never answered with another device's data.
function NavButton({ to }: { to: string }) {
  const navigate = useNavigate();
  return <button onClick={() => navigate(to)}>{`go to ${to.split("/").pop()}`}</button>;
}

test("a failed navigation leaves no trace of the device before it", async () => {
  const loaded = {
    ...detail,
    device: {
      ...detail.device,
      name: "First device", notes: "first device's notes",
      paused: true, pausedUntil: "2026-09-01T12:00:00Z",
    },
  };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    const u = String(url);
    if (u.includes("/devices/2")) {
      return new Response(JSON.stringify({ error: "the device could not be read" }), { status: 500 });
    }
    if (u.includes("/devices/1")) return new Response(JSON.stringify(loaded), { status: 200 });
    if (u.includes("/groups") || u.includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  render(
    <MemoryRouter initialEntries={["/devices/1"]}>
      <Routes><Route path="/devices/:id" element={<PendingCountProvider><DeviceDetail /></PendingCountProvider>} /></Routes>
      <NavButton to="/devices/2" />
    </MemoryRouter>,
  );
  // Device one is fully on screen: its name, its notes and its paused state.
  expect(await screen.findByText("First device")).toBeInTheDocument();
  expect(screen.getByLabelText("Notes")).toHaveValue("first device's notes");
  expect(screen.getByText(/Paused until/)).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "go to 2" }));
  // The failure is said, and the previous device is GONE — its name, its
  // notes and its pause state with it.
  expect(await screen.findByRole("alert")).toHaveTextContent("the device could not be read");
  expect(screen.queryByText("First device")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Notes")).not.toBeInTheDocument();
  expect(screen.queryByText(/Paused until/)).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
});

// The reset above closes the failed-load case. This closes the TIMING case:
// the component stays mounted across /devices/1 → /devices/2, so a response
// for A that is still in flight when B is opened lands AFTER B's — and it
// used to overwrite the page with A's name, notes and pause state under B's
// URL. Worse than display: every action reads detail.device.id, so the
// overwrite made Pause target device A while the household believed they
// were on B. Asserted on the ACTION TARGET (the pause POST's URL), not just
// the heading, because the heading is the symptom and the id is the harm.
test("a response for the previous device landing late changes nothing on the page or its actions", async () => {
  let releaseA!: () => void;
  const aGate = new Promise<void>((resolve) => { releaseA = resolve; });
  const loadedA = {
    ...detail,
    device: {
      ...detail.device, id: 1,
      name: "First device", notes: "first device's notes",
      paused: true, pausedUntil: "2026-09-01T12:00:00Z",
    },
  };
  const loadedB = {
    ...detail,
    device: { ...detail.device, id: 2, name: "Second device", notes: "second device's notes" },
  };
  const pauses: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    const u = String(url);
    // A's answer is held back until the test releases it; B's answers at once.
    if (u.includes("/devices/1")) return aGate.then(() => new Response(JSON.stringify(loadedA), { status: 200 }));
    if (init?.method === "POST" && u.includes("/devices/2/pause")) {
      pauses.push(u);
      return new Response("{}", { status: 202 });
    }
    if (u.includes("/devices/2")) return new Response(JSON.stringify(loadedB), { status: 200 });
    if (u.includes("/groups") || u.includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  render(
    <MemoryRouter initialEntries={["/devices/1"]}>
      <Routes><Route path="/devices/:id" element={<PendingCountProvider><DeviceDetail /></PendingCountProvider>} /></Routes>
      <NavButton to="/devices/2" />
    </MemoryRouter>,
  );
  // A is still loading (its response is held); navigate to B, which loads
  // and renders in full.
  await userEvent.click(screen.getByRole("button", { name: "go to 2" }));
  expect(await screen.findByText("Second device")).toBeInTheDocument();
  expect(screen.getByLabelText("Notes")).toHaveValue("second device's notes");
  // Now A's late response arrives. It must change nothing: B stays on the
  // page, in the form, and as the target of its actions. act flushes the
  // resolved promise's state updates deterministically before asserting.
  releaseA();
  await act(async () => {});
  expect(screen.queryByText("First device")).toBeNull();
  expect(screen.getByLabelText("Notes")).toHaveValue("second device's notes");
  // The action target is the assertion that matters: pausing from this page
  // pauses the device the household is looking at.
  await userEvent.click(screen.getByRole("button", { name: "30 minutes" }));
  await waitFor(() => expect(pauses).toEqual(["/api/v1/devices/2/pause"]));
});

// The other half of the same guard: a FAILURE for the superseded device
// must not paint the new device's correct page with an error either — the
// page foot renders err whenever it is set.
test("a failure for the previous device landing late paints no error on the new one", async () => {
  let releaseA!: () => void;
  const aGate = new Promise<void>((resolve) => { releaseA = resolve; });
  const loadedB = {
    ...detail,
    device: { ...detail.device, id: 2, name: "Second device" },
  };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    const u = String(url);
    if (u.includes("/devices/1")) return aGate.then(() => new Response(JSON.stringify({ error: "the device could not be read" }), { status: 500 }));
    if (u.includes("/devices/2")) return new Response(JSON.stringify(loadedB), { status: 200 });
    if (u.includes("/groups") || u.includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  render(
    <MemoryRouter initialEntries={["/devices/1"]}>
      <Routes><Route path="/devices/:id" element={<PendingCountProvider><DeviceDetail /></PendingCountProvider>} /></Routes>
      <NavButton to="/devices/2" />
    </MemoryRouter>,
  );
  await userEvent.click(screen.getByRole("button", { name: "go to 2" }));
  expect(await screen.findByText("Second device")).toBeInTheDocument();
  releaseA();
  await act(async () => {});
  expect(screen.queryByRole("alert")).toBeNull();
});

// ── Wave B2 §2: an action's error belongs to the card that acted ───────────

test("a failed Save says so in the identity card, not 2,700 px below it", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (init?.method === "PATCH") return new Response(JSON.stringify({ error: "the router did not answer" }), { status: 503 });
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
  renderDetail();
  expect(await screen.findByText("Apple, Inc.")).toBeInTheDocument();
  await userEvent.type(screen.getByLabelText("Name"), "TV");
  await userEvent.click(identitySave());
  // The identity card carries no heading of its own — the device's name is
  // the DISPLAY card's h2 above it — so the form is the card's marker.
  const card = screen.getByLabelText("Name").closest(".aw-card") as HTMLElement;
  const err = await within(card).findByText("the router did not answer");
  expect(err).toHaveAttribute("role", "alert");
});

test("a failed lookup row action says so in the Lookups card", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(passwordOnlyPreview), { status: 200 });
    if (init?.method && init.method !== "GET" && u.includes("/dns/")) {
      return new Response(JSON.stringify({ error: "the router did not answer" }), { status: 503 });
    }
    // A populated log, so the row actions render at all.
    if (u.includes("/dns/queries")) {
      return new Response(JSON.stringify({ items: [{ id: 1, at: new Date().toISOString(), deviceId: 1,
        deviceName: "Ajay's phone", clientIp: "192.168.88.20", name: "ads.example", qtype: "A",
        verdict: "blocked", listKey: "hagezi-light", listName: "HaGeZi Light", outcome: "resolved" }], next: 0 }), { status: 200 });
    }
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (u.includes("/groups")) return new Response("[]", { status: 200 });
    if (u.includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
  renderDetail();
  const allow = await screen.findByRole("button", { name: /Allow this name/ });
  await userEvent.click(allow);
  const card = cardFor("Lookups");
  const err = await within(card).findByText("the router did not answer");
  expect(err).toHaveAttribute("role", "alert");
});

// --- Wave C (F11): a failed read must never read as emptiness --------------
//
// The lookups read used to park [] on failure, so "Nothing looked up yet."
// sat directly under "4 blocked and 5 allowed in the last day" — the summary
// (a different read) saying one thing and the list (the failed one) saying
// the opposite. The card now owns its read's failure: the sentence and a Try
// again, and the empty sentence never renders on top of it.

test("a failed lookups read says so in the Lookups card and never reads as 'Nothing looked up yet.'", async () => {
  let failQueries = true;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(passwordOnlyPreview), { status: 200 });
    if (u.includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 9, blocked: 4,
        devices: [], topBlocked: [{ name: "ads.example", count: 3, listKey: "hagezi-light" }] }), { status: 200 });
    }
    if (u.includes("/dns/queries") && failQueries) return new Response(JSON.stringify({ error: "the router could not be reached" }), { status: 500 });
    if (u.includes("/dns/queries")) {
      return new Response(JSON.stringify({ items: [{ id: 1, at: new Date().toISOString(), deviceId: 1,
        deviceName: "Ajay's phone", clientIp: "192.168.88.20", name: "ads.example", qtype: "A",
        verdict: "blocked", listKey: "hagezi-light", listName: "HaGeZi Light", outcome: "resolved" }], next: 0 }), { status: 200 });
    }
    if (u.includes("/groups")) return new Response("[]", { status: 200 });
    if (u.includes("/devices?")) return new Response("[]", { status: 200 });
    if (u.includes("/threats/hits")) return new Response(JSON.stringify({ items: [], next: 0 }), { status: 200 });
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
  renderDetail();
  const card = (await screen.findByRole("heading", { name: "Lookups" })).closest("section") as HTMLElement;
  // The summary's own good read stays, the failed read says itself, and the
  // empty sentence never renders.
  expect(await within(card).findByText(/4 blocked and 5 allowed/)).toBeInTheDocument();
  expect(await within(card).findByRole("alert")).toHaveTextContent("the router could not be reached");
  expect(within(card).queryByText("Nothing looked up yet.")).toBeNull();
  failQueries = false;
  await userEvent.click(within(card).getByRole("button", { name: "Try again" }));
  expect(await within(card).findByText("ads.example")).toBeInTheDocument();
  expect(within(card).queryByRole("alert")).toBeNull();
});

// ── Wave C §4: act() has a late-response guard ─────────────────────────────
//
// The loaders were guarded in Task 12 (current(forID)); act() was not. An
// action started on one device — a Save, a Merge — whose answer lands after
// the household has moved to another device must neither paint its error on
// the new page nor run its success side effects (the merge note, the
// candidate refetch) there.

test("an action's error for the previous device paints no error on the new one", async () => {
  const { promise: patchGate, resolve: releasePatch } = Promise.withResolvers<void>();
  const loadedB = {
    ...detail,
    device: { ...detail.device, id: 2, name: "Second device" },
  };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    const u = String(url);
    if (init?.method === "PATCH" && u.includes("/devices/1")) {
      return patchGate.then(() => new Response(JSON.stringify({ error: "the device could not be saved" }), { status: 500 }));
    }
    if (u.includes("/devices/2")) return new Response(JSON.stringify(loadedB), { status: 200 });
    if (u.includes("/groups") || u.includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
  render(
    <MemoryRouter initialEntries={["/devices/1"]}>
      <Routes><Route path="/devices/:id" element={<PendingCountProvider><DeviceDetail /></PendingCountProvider>} /></Routes>
      <NavButton to="/devices/2" />
    </MemoryRouter>,
  );
  await screen.findByText("Apple, Inc.");
  await userEvent.type(screen.getByLabelText("Notes"), " changed");
  await userEvent.click(identitySave());
  // Move to device 2 while the save is in flight, then let the save fail.
  await userEvent.click(screen.getByRole("button", { name: "go to 2" }));
  expect(await screen.findByText("Second device")).toBeInTheDocument();
  releasePatch();
  await act(async () => {});
  // The failed save belongs to device 1's page: no alert anywhere on 2's.
  expect(screen.queryByRole("alert")).toBeNull();
  // And device 2 is fully live: typing works, nothing is stale.
  expect(screen.getByLabelText("Notes")).toHaveValue("");
});

test("an action's success for the previous device carries nothing onto the new one", async () => {
  const { promise: mergeGate, resolve: releaseMerge } = Promise.withResolvers<void>();
  const candidate = { ...detail.device, id: 2, mac: "AA:BB:CC:DD:EE:02", name: "Ajay's phone" };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    const u = String(url);
    if (init?.method === "POST" && u.includes("/devices/1/merge")) {
      return mergeGate.then(() => new Response(JSON.stringify({ ...detail.device, id: 2 }), { status: 200 }));
    }
    if (u.includes("/devices/2")) {
      return new Response(JSON.stringify({ ...detail, device: { ...detail.device, id: 2, name: "Second device" } }), { status: 200 });
    }
    if (u.includes("/groups")) return new Response("[]", { status: 200 });
    if (u.includes("/devices?")) return new Response(JSON.stringify([candidate]), { status: 200 });
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
  render(
    <MemoryRouter initialEntries={["/devices/1"]}>
      <Routes><Route path="/devices/:id" element={<PendingCountProvider><DeviceDetail /></PendingCountProvider>} /></Routes>
      <NavButton to="/devices/2" />
    </MemoryRouter>,
  );
  await screen.findByText("Apple, Inc.");
  await screen.findByRole("option", { name: "Ajay's phone" });
  await userEvent.selectOptions(screen.getByLabelText("Merge into"), "2");
  await userEvent.click(screen.getByRole("button", { name: "Merge" }));
  // Move to device 2 before the merge lands, then let it succeed.
  await userEvent.click(screen.getByRole("button", { name: "go to 2" }));
  expect(await screen.findByText("Second device")).toBeInTheDocument();
  releaseMerge();
  // A macrotask, not just a microtask flush: the merge's continuation runs
  // fn → load → onSuccess across several ticks, and the pin is only real
  // once the whole chain has landed before the assertion.
  const { promise: tick, resolve: tickNow } = Promise.withResolvers<void>();
  setTimeout(tickNow, 0);
  await act(async () => { await tick; });
  // The merge's success note is device 1's outcome; device 2's merge card
  // must not light up with it.
  expect(screen.queryByText(/Folded in\./)).toBeNull();
  expect(screen.queryByRole("alert")).toBeNull();
});

// ── Wave C §4: F1's order, and no h2 containing another ────────────────────

// F1: pause is the most-used action in the product, and the page reads in
// the household's order — identity, Pause, Bedtime, the data cards, the
// presence log, and the merge tool (maintenance) last. Pinned as the h2
// sequence, which is also the heading-order pin: no card's heading may
// swallow another's.
test("the cards read in F1's order, pinned as the h2 sequence", async () => {
  mockLookups();
  renderDetail();
  await screen.findByText("Apple, Inc.");
  const names = screen.getAllByRole("heading", { level: 2 }).map((h) => h.textContent);
  expect(names).toEqual([
    "laptop",
    "Pause",
    "Bedtime",
    "Usage",
    "Destinations",
    "Lookups",
    "Threats",
    "Presence history",
    "Same device, different address?",
  ]);
  // The h2 sequence cannot see the name/group form card, which has no
  // heading: pin its position by DOM order (F1's list puts it FOURTH,
  // after Pause and Bedtime, before Usage). pauseHeading precedes the
  // form's Name field, and the form precedes the Usage heading.
  const pauseHeading = screen.getByRole("heading", { name: "Pause" });
  const nameField = screen.getByLabelText("Name");
  const usageHeading = screen.getByRole("heading", { name: "Usage" });
  expect(!!(pauseHeading.compareDocumentPosition(nameField) & Node.DOCUMENT_POSITION_FOLLOWING)).toBe(true);
  expect(!!(nameField.compareDocumentPosition(usageHeading) & Node.DOCUMENT_POSITION_FOLLOWING)).toBe(true);
});

test("a merged device reads the same order, with Pause and Bedtime as their own cards", async () => {
  const mergedDetail = { ...detail, device: { ...detail.device, mergedInto: 2 } };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    const u = String(url);
    if (u.includes("/groups")) return new Response("[]", { status: 200 });
    if (u.includes("/devices?")) return new Response("[]", { status: 200 });
    if (u.includes("/threats/hits")) return new Response(JSON.stringify({ items: [], next: 0 }), { status: 200 });
    return new Response(JSON.stringify(mergedDetail), { status: 200 });
  }));
  renderDetail();
  await screen.findByText("Apple, Inc.");
  const names = screen.getAllByRole("heading", { level: 2 }).map((h) => h.textContent);
  expect(names).toEqual([
    "laptop",
    "Pause",
    "Bedtime",
    "Usage",
    "Destinations",
    "Lookups",
    "Threats",
    "Presence history",
    "Same device, different address?",
  ]);
  // The split: each card says its own half of the old combined sentence.
  expect(screen.getByText(/Pausing it belongs to the device itself/)).toBeInTheDocument();
  expect(screen.getByText(/Setting a bedtime belongs to the device itself/)).toBeInTheDocument();
  expect(screen.queryByText("Pause and bedtime")).toBeNull();
});

// ── M5c Task 21: every problem of a refusal, in place (spec §2.4, §2.8) ─────

// The identity card's Save checks the name and the note where they are typed
// (parseDevicePatch, spec §2.3), and a refusal names each one it found at
// fault. Both are said in the card, in the server's order; the card used to
// say only the first.
test("a refused identity save says every problem in the identity card", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const dns = dnsRoute(url);
    if (dns) return dns;
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (String(url).includes("/devices?")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(detail), { status: 200 });
  }));
  const name = { path: "name", message: "The name of the device 'laptop' has a hidden character in it, such as a tab or a line break: type it again without one." };
  const notes = { path: "notes", message: "The note on 'laptop' has a hidden character in it, such as a tab or a line break: type it again without one." };
  const refused = refuseWrites(400, refusal(name, notes));
  renderDetail();
  expect(await screen.findByText("Apple, Inc.")).toBeInTheDocument();
  // Pasted, the way a tab reaches a field: typing one moves the focus instead.
  await userEvent.click(screen.getByLabelText("Name"));
  await userEvent.paste("T\tV");
  await userEvent.click(screen.getByLabelText("Notes"));
  await userEvent.paste("By the\ttelly");
  await userEvent.click(identitySave());
  const card = screen.getByLabelText("Name").closest(".aw-card") as HTMLElement;
  expect((await within(card).findByRole("alert")).textContent).toBe(`${name.message} ${notes.message}`);
  expect(refused.map((r) => r.body)).toEqual([{ name: "T\tV", notes: "By the\ttelly" }]);
});

test("a refused lookup row action says every problem in the Lookups card", async () => {
  mockLookups();
  const refused = refuseWrites(400, REFUSED);
  renderDetail();
  await userEvent.click(await screen.findByRole("button", { name: /Allow this name/ }));
  expect((await within(cardFor("Lookups")).findByRole("alert")).textContent).toBe(SAYS_REFUSED);
  expect(refused.map((r) => r.url)).toEqual(["/api/v1/dns/queries/allow"]);
});
