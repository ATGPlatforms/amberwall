import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { MemoryRouter } from "react-router-dom";
import { vi } from "vitest";
import { refuseWrites, SAYS_UNRENDERABLE, UNRENDERABLE } from "../test/refusal";
import { Devices } from "./Devices";

// jsdom has no EventSource, and the screen opens the stream on mount: a row
// pause answers 202 and the apply behind it reports on that stream. The
// screen re-reads the list on a terminal phase, so a row never shows a
// state the server has not confirmed — PauseCard's contract at list scale.
class FakeEventSource {
  static last: FakeEventSource | null = null;
  static closed = 0;
  handlers: Record<string, (ev: MessageEvent) => void> = {};
  constructor(public url: string) { FakeEventSource.last = this; }
  addEventListener(name: string, fn: (ev: MessageEvent) => void) { this.handlers[name] = fn; }
  close() { FakeEventSource.closed++; }
  emit(name: string, data: unknown) {
    this.handlers[name]?.(new MessageEvent(name, { data: JSON.stringify(data) }));
  }
}

beforeEach(() => {
  FakeEventSource.last = null;
  FakeEventSource.closed = 0;
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
});

const devices = [
  { id: 1, mac: "AA:BB:CC:DD:EE:01", name: "Ajay's laptop", icon: "", vendor: "Apple, Inc.", hostname: "laptop",
    groupId: null, firstSeen: "2026-09-01T10:00:00Z", lastSeen: "2026-09-01T10:05:00Z", online: true,
    randomized: false, mergedInto: null, notes: "", notifyPresence: false, presenceOnlineS: null, presenceOfflineS: null },
  { id: 2, mac: "D2:11:22:33:44:55", name: "", icon: "", vendor: "", hostname: "new-phone",
    groupId: null, firstSeen: "2026-09-01T10:04:00Z", lastSeen: "2026-09-01T10:05:00Z", online: false,
    randomized: true, mergedInto: null, notes: "", notifyPresence: false, presenceOnlineS: null, presenceOfflineS: null },
];

test("device list renders and filters call the API", async () => {
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    calls.push(String(url));
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(devices), { status: 200 });
  }));
  render(<MemoryRouter><Devices /></MemoryRouter>);
  expect(await screen.findByText("Ajay's laptop")).toBeInTheDocument();
  expect(screen.getByText("new-phone")).toBeInTheDocument();
  expect(screen.getByText(/private address/)).toBeInTheDocument(); // randomized badge, plain words
  await userEvent.click(screen.getByRole("button", { name: "Online" }));
  expect(calls.some((c) => c.includes("online=true"))).toBe(true);
});

// F1's sectioning: presence in words, with counts, and each row under its
// own bucket — a row's state is never carried by colour alone (§7). This
// replaces the old per-row StatusDot words: the section label is where the
// household reads online/offline now.
test("the list is sectioned Online / Not seen today, with counts", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(devices), { status: 200 });
  }));
  render(<MemoryRouter><Devices /></MemoryRouter>);
  expect(await screen.findByText("Online · 1")).toBeInTheDocument();
  expect(screen.getByText("Not seen today · 1")).toBeInTheDocument();
  const onlineRow = screen.getByText("Ajay's laptop").closest("li");
  expect(onlineRow?.closest(".aw-section")?.textContent).toContain("Online · 1");
  const offlineRow = screen.getByText("new-phone").closest("li");
  expect(offlineRow?.closest(".aw-section")?.textContent).toContain("Not seen today · 1");
});

function deviceFetches(): string[] {
  return (globalThis.fetch as unknown as { mock: { calls: [RequestInfo | URL][] } }).mock.calls
    .map((c) => String(c[0]))
    .filter((u) => u.includes("/devices") && !u.includes("/devices/"));
}

// @testing-library/react's async wrapper drains the microtask queue with a
// real setTimeout(0) of its own, and only advances fake timers itself when a
// Jest global exists — under Vitest there is none, so with fake timers
// installed that drain never fires and every userEvent call waits forever.
// This stand-in is the one method RTL's check reads.
function stubJestTimers() {
  vi.stubGlobal("jest", { advanceTimersByTime: (ms: number) => vi.advanceTimersByTime(ms) });
}

// P7: the search box waits for typing to stop before it re-fetches.
test("the search box waits 250 ms after typing stops before it fetches", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
  vi.stubGlobal("fetch", vi.fn(async () => new Response("[]", { status: 200 })));
  try {
    render(<MemoryRouter><Devices /></MemoryRouter>);
    // The list read gates the screen now (F11): flush the mount fetch's
    // promise so the search box is on the page before the debounce is timed.
    await act(async () => {});
    const before = deviceFetches().length; // the one unfiltered fetch on mount
    await user.type(screen.getByLabelText("Search devices"), "phone");
    // Not yet: still inside the debounce window.
    expect(deviceFetches().length).toBe(before);
    // act(): the debounced fetch resolves its promise right here, and its
    // setDevices is a React update like any other.
    await act(async () => { vi.advanceTimersByTime(250); });
    expect(deviceFetches().length).toBe(before + 1);
    expect(deviceFetches().at(-1)).toContain("q=phone");
  } finally {
    vi.useRealTimers();
  }
});

// P7: clearing the field is not "typing" — it fetches at once, the way
// every other filter on this screen already does.
test("clearing the field fetches at once, without waiting for the debounce", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
  vi.stubGlobal("fetch", vi.fn(async () => new Response("[]", { status: 200 })));
  try {
    render(<MemoryRouter><Devices /></MemoryRouter>);
    await act(async () => {}); // the mount read gates the screen (F11)
    const input = screen.getByLabelText("Search devices");
    await user.type(input, "phone");
    await act(async () => { vi.advanceTimersByTime(250); });
    const before = deviceFetches().length;
    await user.clear(input);
    expect(deviceFetches().length).toBe(before + 1);
    expect(deviceFetches().at(-1)).not.toContain("q=");
    // The clear fetch is still in flight: the three updates it causes
    // (devices, readErr, loaded) resolve on a hop `user.clear`'s own drain
    // does not cover, and on CI's slower runtime they land after this
    // test's act scope has closed — three act() warnings the console guard
    // charges here (CI run 35821000851). Settle before ending, so the
    // updates are drained while the test can still own them (Wave D's
    // shape, Alerts.test.tsx).
    await act(async () => {});
  } finally {
    vi.useRealTimers();
  }
});

// P7: only the search box's own typing waits. A filter click made while the
// box still holds text is not typing, and must fetch at once — with the
// typed text and the filter both on the request.
test("a filter click while the search box holds text fetches at once", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
  vi.stubGlobal("fetch", vi.fn(async () => new Response("[]", { status: 200 })));
  try {
    render(<MemoryRouter><Devices /></MemoryRouter>);
    await act(async () => {}); // the mount read gates the screen (F11)
    await user.type(screen.getByLabelText("Search devices"), "phone");
    const before = deviceFetches().length;
    // No advanceTimersByTime: the click's own fetch is immediate.
    await user.click(screen.getByRole("button", { name: "Online" }));
    expect(deviceFetches().length).toBe(before + 1);
    expect(deviceFetches().at(-1)).toContain("q=phone");
    expect(deviceFetches().at(-1)).toContain("online=true");
    // Same shape as the clear test above: the click's fetch is still in
    // flight at these assertions, and its three updates must land inside
    // this test's act scope, not after it on a slow runtime. (The 250 ms
    // debounce timer from the typing is not a concern: the click re-runs
    // the fetch effect, whose cleanup clears it before fetching.)
    await act(async () => {});
  } finally {
    vi.useRealTimers();
  }
});

// --- Task 8 (m5a Hearth, spec §8's Devices bullet) -------------------------

// F1: pausing is what a household does most, and it lives on the row now.
// An icon-only control's label is its aria-label, and fourteen bare "Pause"
// buttons are unusable with a screen reader while looking perfectly correct
// to a sighted reviewer — every control names its device, resume included.
test("every row's pause control names its device, never a bare Pause", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(devices), { status: 200 });
  }));
  render(<MemoryRouter><Devices /></MemoryRouter>);
  // Two different devices, so a hardcoded label cannot pass.
  expect(await screen.findByRole("button", { name: "Pause Ajay's laptop" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Pause new-phone" })).toBeInTheDocument();
  // The bare word is exactly what a hardcoded label would leave behind.
  expect(screen.queryByRole("button", { name: "Pause" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Resume" })).toBeNull();
});

// A paused row says so in words — the glyph and its colour are never the
// only carrier of state (StatusDot's contract applied to a button) — and
// the control reads as resume, named for the device.
test("a paused row says Paused in words, and its control reads as resume", async () => {
  const pausedDevices = devices.map((d) => (d.id === 2 ? { ...d, paused: true } : d));
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(pausedDevices), { status: 200 });
  }));
  render(<MemoryRouter><Devices /></MemoryRouter>);
  expect(await screen.findByRole("button", { name: "Resume new-phone" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Pause Ajay's laptop" })).toBeInTheDocument();
  const row = screen.getByText("new-phone").closest("li");
  expect(row?.textContent).toMatch(/Paused ·/);
});

// Rows are whole-row links to the device (F14b), and the pause control is
// the row's action sitting OUTSIDE the anchor — a control inside a link is
// invalid HTML that renders fine and breaks keyboard navigation. Row's
// split link form owns that; this pins it from the screen that needs it.
test("rows link to the device, and the pause control sits outside the link", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(devices), { status: 200 });
  }));
  render(<MemoryRouter><Devices /></MemoryRouter>);
  // The row's accessible name is its content — title then subtitle — so
  // the queries match its start and the assertion below pins the subtitle
  // (the relative "seen" tail is the clock's, so only its lead is pinned).
  const link = await screen.findByRole("link", { name: /^Ajay's laptop/ });
  expect(link).toHaveAccessibleName(/^Ajay's laptop Apple, Inc\. · seen /);
  expect(link).toHaveAttribute("href", "/devices/1");
  expect(screen.getByRole("link", { name: /^new-phone/ })).toHaveAttribute("href", "/devices/2");
  const btn = screen.getByRole("button", { name: "Pause Ajay's laptop" });
  expect(link.contains(btn)).toBe(false);
});

// The row pause is one tap, so it asks for the SHORTEST of the four D13
// choices (the full set stays on the device page — Task 12). The 202's
// apply runs behind the answer: the tapped control goes inert until a
// terminal phase, then the list is re-read and the new state comes from
// that read — the row never shows a state the server has not confirmed.
test("a row pause sends the shortest choice and settles when the apply does", async () => {
  const calls: string[] = [];
  let paused = false;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    calls.push(`${init?.method ?? "GET"} ${String(url)} ${init?.body ?? ""}`);
    if (init?.method === "POST") paused = true;
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (String(url).endsWith("/pause")) return new Response("{}", { status: 202 });
    return new Response(
      JSON.stringify(devices.map((d) => (d.id === 1 ? { ...d, paused } : d))),
      { status: 200 },
    );
  }));
  render(<MemoryRouter><Devices /></MemoryRouter>);
  const btn = await screen.findByRole("button", { name: "Pause Ajay's laptop" });
  await userEvent.click(btn);
  expect(calls.some((c) => c.startsWith("POST /api/v1/devices/1/pause ") && c.endsWith('{"minutes":30}'))).toBe(true);
  // Working: inert from the request until the apply settles, however long.
  expect(screen.getByRole("button", { name: "Pause Ajay's laptop" })).toHaveAttribute("aria-disabled", "true");
  act(() => FakeEventSource.last!.emit("apply", { phase: "apply", index: 0, total: 1 }));
  expect(screen.getByRole("button", { name: "Pause Ajay's laptop" })).toHaveAttribute("aria-disabled", "true");
  act(() => FakeEventSource.last!.emit("apply", { phase: "done" }));
  // The re-read, not the tap, flips the row: Paused in words, control reads
  // as resume, and the untouched device is unchanged.
  expect(await screen.findByRole("button", { name: "Resume Ajay's laptop" })).toBeInTheDocument();
  expect(screen.getByText("Ajay's laptop").closest("li")?.textContent).toMatch(/Paused ·/);
  expect(screen.getByRole("button", { name: "Pause new-phone" })).toBeInTheDocument();
});

// A refusal (409 while an apply is running, say) never starts an apply, so
// nothing on the stream will settle the row: the control comes back and the
// screen says what happened, at the screen level, in words.
test("a refused pause says so and leaves the control usable", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") {
      return new Response(JSON.stringify({ error: "an apply is already running" }), { status: 409 });
    }
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(devices), { status: 200 });
  }));
  render(<MemoryRouter><Devices /></MemoryRouter>);
  const btn = await screen.findByRole("button", { name: "Pause Ajay's laptop" });
  await userEvent.click(btn);
  expect(await screen.findByRole("alert")).toHaveTextContent("an apply is already running");
  expect(screen.getByRole("button", { name: "Pause Ajay's laptop" })).not.toHaveAttribute("aria-disabled");
});

// A list sync's end puts back the last apply's progress on the same kind,
// marked restored. No row's pause ended with it, so an old failure is not
// said again.
test("a list sync's end sets no error, even after a change that failed", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(devices), { status: 200 });
  }));
  render(<MemoryRouter><Devices /></MemoryRouter>);
  await screen.findByRole("button", { name: "Pause Ajay's laptop" });
  act(() => FakeEventSource.last!.emit("apply", { phase: "lists", index: 1, total: 1, message: "updating the router's lists" }));
  act(() => FakeEventSource.last!.emit("apply",
    { phase: "aborted", index: 1, total: 1, message: "the router refused an operation", restored: true }));
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(screen.queryByText(/the router refused an operation/)).not.toBeInTheDocument();
});

// The stream is the screen's to close: going away must not leave it open.
test("the stream is closed when the screen goes away", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response("[]", { status: 200 })));
  const { unmount } = render(<MemoryRouter><Devices /></MemoryRouter>);
  await screen.findByRole("searchbox", { name: "Search devices" });
  expect(FakeEventSource.closed).toBe(0);
  unmount();
  expect(FakeEventSource.closed).toBe(1);
});

// F14a: the search box is a search field at the column's full width — the
// UA's ~200 px default in a 328 px column left 128 px of dead space. The
// width itself is the sheet's job (jsdom lays nothing out) and is pinned on
// .aw-input in hearth.css; here, the type and the class.
test("the search box is a search field at the column's full width", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response("[]", { status: 200 })));
  render(<MemoryRouter><Devices /></MemoryRouter>);
  const box = await screen.findByRole("searchbox", { name: "Search devices" });
  expect(box).toHaveAttribute("type", "search");
  expect(box).toHaveClass("aw-input");
});

// Task 4's ruling: the shell's app-bar title IS the page's h1. Ten screens
// still carry a second one and no axe sweep will catch it —
// page-has-heading-one only checks that at least one exists.
test("the screen renders no heading of its own", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(devices), { status: 200 });
  }));
  render(<MemoryRouter><Devices /></MemoryRouter>);
  await screen.findByText("Ajay's laptop");
  expect(document.querySelectorAll("h1")).toHaveLength(0);
});

// F14b's last marker: the only inline style in the source tree lived on
// this screen's row link, stripping exactly the underline styles.css keeps
// as the link marker. The library owns the row's presentation now.
test("no inline style object in the screen's source", () => {
  const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "Devices.tsx"), "utf8");
  expect(src).not.toMatch(/style=\{/);
});

// --- Wave C (F11): a failed read must never read as emptiness --------------

test("a failed devices read says so with Try again, and never reads as 'No devices match.'", async () => {
  let failDevices = true;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (failDevices) return new Response(JSON.stringify({ error: "the router could not be reached" }), { status: 500 });
    return new Response(JSON.stringify(devices), { status: 200 });
  }));
  render(<MemoryRouter><Devices /></MemoryRouter>);
  // The gating read failed: LoadFailed says so with the server's own words,
  // and the empty state is not on the screen claiming there are no devices.
  expect(await screen.findByRole("alert")).toHaveTextContent("the router could not be reached");
  expect(screen.queryByText("No devices match.")).toBeNull();
  expect(screen.queryByRole("searchbox")).toBeNull(); // the screen never half-drew
  failDevices = false;
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByText("Ajay's laptop")).toBeInTheDocument();
});

// --- Wave D (F11 clause b): the empty states are real sentences -------------
//
// "No devices match." named a filter as the cause even when none was set —
// and a fresh install with nothing discovered yet read it too. The empty
// state now distinguishes fresh from filtered, in Rules' shape (a card with
// a title and its explanation, not a bare muted line).

test("a fresh screen with no devices says so as a title with its explanation", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Devices /></MemoryRouter>);
  const p = await screen.findByText(
    "No devices yet. Amberwall lists every device that joins your network, and they appear here as they do.",
  );
  // Rules' shape: the sentence rides in a card, not a bare <p> on the stack.
  expect(p.closest("section")).toHaveClass("aw-card");
});

test("a filter with zero results says so without blaming the network", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Devices /></MemoryRouter>);
  await screen.findByText(/No devices yet\./);
  await userEvent.click(screen.getByRole("button", { name: "Online" }));
  expect(await screen.findByText("No devices match that.")).toBeInTheDocument();
  // The fresh sentence is for the fresh screen only — it must not ride along.
  expect(screen.queryByText(/No devices yet\./)).toBeNull();
});

test("neither empty sentence renders before the first load resolves", async () => {
  vi.stubGlobal("fetch", vi.fn(() => new Promise<Response>(() => {})));
  render(<MemoryRouter><Devices /></MemoryRouter>);
  expect(screen.getByText("Loading…")).toBeInTheDocument();
  expect(screen.queryByText(/No devices yet\./)).toBeNull();
  expect(screen.queryByText("No devices match that.")).toBeNull();
});

// Ruling (Wave D fix round): the four toggles keep their labelled group —
// taking the group away with the select threw the grouping out with it.
// The group holds exactly the chips; the select stands beside it in the
// same visual row, outside the group.
test("the filter toggles keep a labelled group; the select is beside it, not in it", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Devices /></MemoryRouter>);
  await screen.findByText(/No devices yet\./);
  const group = screen.getByRole("group", { name: "Filters" });
  // The group is the four toggles and nothing else.
  expect(within(group).getAllByRole("button").map((b) => b.textContent)).toEqual(["All", "New", "Online", "Offline"]);
  expect(within(group).queryByRole("combobox")).toBeNull();
  // Same visual row: the select and the group are children of the one
  // .chips row, and both live on it.
  const select = screen.getByRole("combobox", { name: "Group filter" });
  const row = select.closest(".chips");
  expect(row).not.toBeNull();
  expect(group.closest(".chips")).toBe(row);
  expect(row).toHaveClass("chips");
});

test("a failed re-filter keeps the drawn list and says so, without wiping the screen", async () => {
  let failDevices = false;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    if (failDevices) return new Response(JSON.stringify({ error: "the router could not be reached" }), { status: 500 });
    return new Response(JSON.stringify(devices), { status: 200 });
  }));
  render(<MemoryRouter><Devices /></MemoryRouter>);
  await screen.findByText("Ajay's laptop");
  failDevices = true;
  await userEvent.click(screen.getByRole("button", { name: "Offline" }));
  // The failure is said in its slot; the rows that were drawn stay drawn
  // (a reload failure must not wipe what it already drew).
  expect(await screen.findByRole("alert")).toHaveTextContent("the router could not be reached");
  expect(screen.getByText("Ajay's laptop")).toBeInTheDocument();
  expect(screen.queryByText("No devices match.")).toBeNull();
});

// ── M5c Task 21: every problem of a refusal, in place (spec §2.4, §2.8) ─────

// A row pause applies at once, so it can meet a refusal of the whole
// settings: the screen's one alert line says the renderer's sentence once and
// then every problem, where it used to stop at the first.
test("a refused pause says every problem on the screen's alert line", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/groups")) return new Response("[]", { status: 200 });
    return new Response(JSON.stringify(devices), { status: 200 });
  }));
  const refused = refuseWrites(409, UNRENDERABLE);
  render(<MemoryRouter><Devices /></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Pause Ajay's laptop" }));
  expect((await screen.findByRole("alert")).textContent).toBe(SAYS_UNRENDERABLE);
  expect(refused.map((r) => r.url)).toEqual(["/api/v1/devices/1/pause"]);
});
