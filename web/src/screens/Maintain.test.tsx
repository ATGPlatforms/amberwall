import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { PendingCountProvider, PendingReviewButton } from "../components/PendingBanner";
import { refusal, refuseWrites, SAYS_UNRENDERABLE, UNRENDERABLE, WIFI_PASSWORD } from "../test/refusal";
import { saysNoDetails, saysOnlyInDetails } from "../test/technicalDetails";
import { vi } from "vitest";
import { api, ApiError, type Finding, type RouterInfo } from "../api";
import { Maintain, sourceLabel } from "./Maintain";

const version = {
  id: 1, at: "2026-09-03T12:00:00Z", user: "ajay", source: "adopt", state: "applied",
  guard: "", liveHash: "abc", current: true, summary: ["Adopted the router as it is"], probe: {},
};

// jsdom has no EventSource implementation. Maintain opens the SSE stream on
// mount (like Dashboard/Alerts) so it can catch live apply progress and
// version changes, so without some stub the effect throws a ReferenceError
// before any fetch-driven assertion runs (Dashboard.test.tsx/Alerts.test.tsx
// stub the same way). Only the streaming test below cares what events it
// delivers, so it installs its own richer fake instead of this one.
class FakeEventSource {
  addEventListener() {}
  close() {}
}

function mockFetch(routes: Record<string, unknown>, opts: { onPost?: (url: string, body: string) => unknown } = {}) {
  return vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method && init.method !== "GET") {
      const body = opts.onPost?.(u, String(init.body ?? ""));
      return new Response(JSON.stringify(body ?? {}), { status: 200 });
    }
    for (const [path, value] of Object.entries(routes)) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    // M5c §2.5: nothing needs attention unless a test names the route. The
    // 404 below would fail that read, and put its failure card on every
    // managed screen these tests render.
    if (u.includes("/intent/attention")) return new Response(JSON.stringify({ problems: [] }), { status: 200 });
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  });
}

// Launch-safety spec O1: Maintain takes managed from GET /router, not from the
// history. Every test here starts on the router Amberwall manages, which is
// what a history meant before O1; a test of any other router answers its own.
const managedRouter: RouterInfo = {
  configured: true, managed: true, differentRouter: false, host: "192.168.88.1", user: "amberwall",
  restFingerprint: "", sshFingerprint: "", reachable: true, lastPollAt: "", collectors: [], trust: { state: "ok" },
};
const unmanagedRouter: RouterInfo = { ...managedRouter, managed: false };
beforeEach(() => {
  vi.spyOn(api, "router").mockResolvedValue(managedRouter);
});

test("an unmanaged router shows the adopt form and nothing else", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.spyOn(api, "router").mockResolvedValue(unmanagedRouter);
  vi.stubGlobal("fetch", mockFetch({ "/versions": [] }));
  render(<Maintain />);
  // §4.1: the page heading is the shell's app bar, not this screen's — an
  // unmanaged screen renders no h1 of its own, so the form itself is the
  // marker that the load has landed.
  expect(await screen.findByLabelText("Your configuration document")).toBeInTheDocument();
  expect(screen.getByText("Amberwall is not managing this router's configuration yet.")).toBeInTheDocument();
  expect(screen.getByLabelText("Your configuration document")).toBeInTheDocument();
  expect(screen.getByLabelText("Amberwall's address on your network")).toBeInTheDocument();
  // Dotted address, number pad with a dot (fix wave, finding 5).
  expect(screen.getByLabelText("Amberwall's address on your network")).toHaveAttribute("inputmode", "decimal");
  expect(screen.queryByRole("heading", { name: "Change history" })).not.toBeInTheDocument();
});

// Launch-safety spec O1, the test chosen first for this task: managed is the
// router's answer, not the history's length. A Disconnect keeps the versions,
// so a router connected since, or a different one, has a history and is not
// managed: the screen offers Adopt, and not the history or drift of a router
// Amberwall looks after.
test("a router with a history that Amberwall doesn't manage shows the adopt form", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.spyOn(api, "router").mockResolvedValue(unmanagedRouter);
  vi.stubGlobal("fetch", mockFetch({ "/versions": [version], "/drift": driftReport() }));
  render(<Maintain />);
  expect(await screen.findByText("Amberwall is not managing this router's configuration yet.")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Adopt this router" })).toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: "Change history" })).not.toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: "Changes made outside Amberwall" })).not.toBeInTheDocument();
});

test("adopting a matching router shows version 1 in the history", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  let adopted = false;
  vi.spyOn(api, "router").mockImplementation(async () => (adopted ? managedRouter : unmanagedRouter));
  const fetchMock = mockFetch(
    { "/versions": () => (adopted ? [version] : []) },
    { onPost: () => { adopted = true; return { managed: true, version: 1 }; } },
  );
  // /versions is a function above so the second GET returns the new history
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST") { adopted = true; return new Response(JSON.stringify({ managed: true, version: 1 }), { status: 200 }); }
    if (u.includes("/versions")) return new Response(JSON.stringify(adopted ? [version] : []), { status: 200 });
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  void fetchMock;
  render(<Maintain />);
  await userEvent.type(await screen.findByLabelText("Your configuration document"), "schemaVersion: 1");
  await userEvent.type(screen.getByLabelText("Amberwall's address on your network"), "192.168.88.10");
  await userEvent.click(screen.getByRole("button", { name: "Adopt this router" }));
  const row = await screen.findByRole("listitem");
  expect(within(row).getByText("Adopted the router as it is")).toBeInTheDocument();
  expect(within(row).getByText("Current")).toBeInTheDocument();
  // the plain-language sourceLabel, never the raw source enum (M3,
  // whole-branch review: the muted metadata line used to also show the raw
  // "adopt" value, duplicating jargon the primary label already translates).
  // The absence check scans the ROW's own text, and neither narrower form
  // works: queryByText matches an element whose OWN text-node children are the
  // whole string, so the muted metadata line — "14 d ago · ajay · adopt" —
  // has nothing called "adopt" to find; and a /\badopt\b/ scan of the row
  // misses the value entirely when it lands beside its own label, where the
  // siblings glue into "Adopted as it wasadopt" with no boundary between them.
  // A plain substring over the row sees the raw value in either place.
  expect(within(row).getByText("Adopted as it was")).toBeInTheDocument();
  expect(row.textContent).not.toContain("adopt");
});

// Task 17 (M2b, decision P6): a take-over's own history row reads the same
// plain sentence its done step promises, never the raw "takeover" source —
// the same rule the "adopt" assertion above already proves.
test("a take-over version's history row reads 'Set up from scratch', never the raw source", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const takeoverVersion = { ...version, source: "takeover", summary: ["Set up from scratch"] };
  vi.stubGlobal("fetch", mockFetch({ "/versions": [takeoverVersion] }));
  render(<Maintain />);
  const row = await screen.findByRole("listitem");
  // The real summary a take-over records (RecordTakeover) is the same
  // sentence sourceLabel gives the raw "takeover" source, so both the
  // primary label and the muted summary line show it — getAllByText, not
  // getByText, is the honest way to assert it appears at all.
  // The absence check scans the ROW's own text, never one element's: a raw
  // "takeover" on the muted metadata line is a bare text node beside the
  // timestamp and the user, so queryByText has no element of its own to
  // match, and a boundary-anchored scan of the row would miss it the moment
  // it lands beside its own label as "Set up from scratchtakeover".
  expect(within(row).getAllByText("Set up from scratch").length).toBeGreaterThan(0);
  expect(row.textContent).not.toContain("takeover");
});

// Task 17's second M2b source label (decision P6): an audit fix's own
// maintenance-kind version reads as a sentence too, never the raw
// hyphenated source. The check scans the ROW's own text, never one element's
// — the same reason as the two assertions above: an element query sees only
// its own text nodes, and the raw value lands on the muted metadata line
// beside the timestamp, not in an element of its own.
test("an audit-fix version's history row reads 'Security fix applied', never the raw source", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const auditFixVersion = { ...version, source: "audit-fix", summary: ["Turned off the FTP server"] };
  vi.stubGlobal("fetch", mockFetch({ "/versions": [auditFixVersion] }));
  render(<Maintain />);
  const row = await screen.findByRole("listitem");
  expect(within(row).getByText("Security fix applied")).toBeInTheDocument();
  expect(row.textContent).not.toContain("audit-fix");
});

// Ruling R57: GET /versions/{id}/intent now masks by default, and this link
// is the one caller that genuinely needs the whole document — it is the
// household's own backup copy and has to re-import. So it asks for the
// secrets by name and goes through the same confirm-then-download door the
// before-Amberwall downloads use, rather than handing every passphrase and
// the WireGuard key out on a stray click.
// Task 13: the door is ConfirmLink — window.confirm only worked here
// because it is synchronous, and the house dialog is async, so the link
// must always cancel its default and start the download itself on a yes.
test("Save a copy asks for the whole document, and a decline starts no download", async () => {
  const started: string[] = [];
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    started.push(this.getAttribute("href") ?? "");
  });
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", mockFetch({ "/versions": [version] }));
  render(<Maintain />);
  const link = await screen.findByRole("link", { name: "Save a copy" });
  expect(link).toHaveAttribute("href", "/api/v1/versions/1/intent?reveal=1");
  // The click is always cancelled — the ask replaces the navigation.
  expect(fireEvent.click(link)).toBe(false);
  expect(await screen.findByRole("alertdialog")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Not now" }));
  // A decline starts no download, and nothing has navigated.
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(started).toHaveLength(0);
  // Confirming starts the download itself, carrying the whole-document href.
  fireEvent.click(link);
  await userEvent.click(await screen.findByRole("button", { name: "Save a copy" }));
  expect(started).toEqual(["/api/v1/versions/1/intent?reveal=1"]);
});

test("a router that does not match yet shows the plan and stays unmanaged", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const preview = {
    opCount: 2, ops: ["/ip/dhcp-server set aw:net:main:dhcp lease-time=12h"],
    lines: [{ text: "Change address handout 'Home': addresses now last 12h", detail: "/ip/dhcp-server set …", kind: "set" }],
    findings: [], guard: "", guardText: "", liveHash: "abc", drift: [],
  };
  vi.spyOn(api, "router").mockResolvedValue(unmanagedRouter);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") return new Response(JSON.stringify({ managed: false, version: 0, preview }), { status: 200 });
    if (String(url).includes("/versions")) return new Response(JSON.stringify([]), { status: 200 });
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  render(<Maintain />);
  await userEvent.type(await screen.findByLabelText("Your configuration document"), "schemaVersion: 1");
  await userEvent.type(screen.getByLabelText("Amberwall's address on your network"), "192.168.88.10");
  await userEvent.click(screen.getByRole("button", { name: "Adopt this router" }));
  expect(await screen.findByText("Your router does not match this configuration yet — 2 changes are needed.")).toBeInTheDocument();
  expect(screen.getByText("Change address handout 'Home': addresses now last 12h")).toBeInTheDocument();
});

// M2a bench run: after "Changes needed" the screen said "Review and apply it
// below", but nothing appeared below until the page was reloaded — the adopt
// handler never re-read the draft the server had just parked. The pending
// change card (with its Apply button) must follow the adoption directly.
test("adopting a router that does not match shows the pending change without a reload", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const converge = { at: "2026-09-04T20:34:57Z", user: "ajayr", source: "adopt-converge", baseVersion: 0, intent: "schemaVersion: 1\n" };
  const plan = { ...preview, opCount: 1, findings: [],
    lines: [{ text: "Change router account 'admin': turn off", detail: "/user set name:admin disabled=yes", kind: "set" }] };
  let adopted = false;
  vi.spyOn(api, "router").mockResolvedValue(unmanagedRouter);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/router/adopt")) {
      adopted = true;
      return new Response(JSON.stringify({ managed: false, version: 0, preview: plan }), { status: 200 });
    }
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(plan), { status: 200 });
    if (u.includes("/versions")) return new Response(JSON.stringify([]), { status: 200 });
    if (u.includes("/draft")) {
      return adopted
        ? new Response(JSON.stringify(converge), { status: 200 })
        : new Response(JSON.stringify({ error: "there is no pending change" }), { status: 404 });
    }
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  render(<Maintain />);
  await userEvent.type(await screen.findByLabelText("Your configuration document"), "schemaVersion: 1");
  await userEvent.type(screen.getByLabelText("Amberwall's address on your network"), "10.73.31.204");
  await userEvent.click(screen.getByRole("button", { name: "Adopt this router" }));
  expect(await screen.findByText("Your router does not match this configuration yet — 1 change is needed.")).toBeInTheDocument();
  expect(await screen.findByRole("heading", { name: "Pending change" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Apply this change" })).not.toHaveAttribute("aria-disabled");
});

// M2a bench run: a Save on an unchanged Wi-Fi card parked a draft with
// nothing in it, and the server answered its preview with "lines": null —
// the card mapped over it and every Maintain screen went blank. The server
// now refuses such a patch and never sends null, but the card must survive
// either shape and say plainly that nothing would change. A review with
// nothing to do is a change the router already has, after a restart that kept
// the whole change or a change without protection that went through, so its
// button records it: it sends the review's live hash as Apply does, and the
// line says the router already had the change.
test("a pending change with nothing to change says so and can be recorded", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) { listeners[name] = fn; }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  const empty = { opCount: 0, lines: null, ops: [], findings: [], guard: "", guardText: "", liveHash: "x", drift: [] };
  const posted: unknown[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(empty), { status: 200 });
    if (init?.method === "POST" && u.includes("/draft/apply")) {
      posted.push(JSON.parse(String(init.body)));
      return new Response(JSON.stringify({ started: true }), { status: 202 });
    }
    if (init?.method && init.method !== "GET") return new Response("{}", { status: 200 });
    // A change that was recorded is no longer waiting.
    if (u.endsWith("/draft") && posted.length > 0) {
      return new Response(JSON.stringify({ error: "there is no pending change" }), { status: 404 });
    }
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Pending change" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByText("This change would not alter anything on your router.")).toBeInTheDocument();
  expect(within(card).queryByRole("button", { name: "Apply this change" })).not.toBeInTheDocument();
  const record = within(card).getByRole("button", { name: "Record this change" });
  expect(record).not.toHaveAttribute("aria-disabled");
  expect(within(card).getByRole("button", { name: "Discard this change" })).not.toHaveAttribute("aria-disabled");
  await userEvent.click(record);
  expect(posted).toEqual([{ liveHash: "x", force: false }]);
  emitApply(listeners, { phase: "done", index: 0, total: 0, draft: true });
  const line = (await screen.findByRole("heading", { name: "Applying a change" })).closest(".aw-card") as HTMLElement;
  expect(within(line).getByRole("status").textContent).toBe("Your router already had this change, and it is healthy.");
  expect(screen.queryByRole("heading", { name: "Pending change" })).not.toBeInTheDocument();
});

// B7: Discard was the one promise chain in the app with no .catch — a failed
// delete became an unhandled rejection and looked like a click that did
// nothing, with the change still parked and not a word on screen. The card's
// own err slot (the one an apply failure already lands in) is where it goes.
test("a discard that fails says so in the pending-change card", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "DELETE") return new Response(JSON.stringify({ error: "the router did not answer" }), { status: 500 });
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(preview), { status: 200 });
    // The audit and drift cards answer their own reads: this test's failure
    // is the discard, and F11 makes every read's failure speak.
    if (u.includes("/audit")) return new Response(JSON.stringify({ checkedAt: "2026-09-04T10:00:00Z", pass: 14, warn: 2, fail: 1, items: [] }), { status: 200 });
    if (u.includes("/drift")) return new Response(JSON.stringify(driftReport()), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  render(<Maintain />);
  await screen.findByText(preview.lines[0].text);
  await userEvent.click(screen.getByRole("button", { name: "Discard this change" }));
  await userEvent.click(await screen.findByRole("button", { name: "Discard it" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("the router did not answer");
});

// §3 (Wave B3): Discard is instant and irreversible — deleteDraft is
// req<void>, it never parks a draft — so it asks in the house dialog, with
// the danger confirm (it destroys). The dialog opens on the safe answer:
// the first button, "Keep it", holds the focus, so a reflex Enter declines.
test("Discard asks in the house dialog, opens on the safe answer, and Keep it keeps the draft", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    calls.push(`${init?.method ?? "GET"} ${String(url)}`);
    const u = String(url);
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(preview), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await screen.findByText(preview.lines[0].text);
  await userEvent.click(screen.getByRole("button", { name: "Discard this change" }));
  expect(await screen.findByRole("alertdialog")).toHaveAccessibleName("Discard this change?");
  expect(screen.getByText(
    "Nothing has been sent to your router. Discarding deletes this waiting change, and it can't be brought back — you would have to make it again.",
  )).toBeInTheDocument();
  const keep = screen.getByRole("button", { name: "Keep it" });
  expect(keep).toHaveFocus();
  expect(keep).not.toHaveAttribute("aria-disabled");
  expect(screen.getByRole("button", { name: "Discard it" })).toHaveClass("aw-btn-danger");
  await userEvent.click(keep);
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  // The draft is untouched: the pending-change card is still up, and no
  // DELETE ever left the browser.
  expect(screen.getByRole("button", { name: "Apply this change" })).toBeInTheDocument();
  expect(calls.filter((c) => c.startsWith("DELETE"))).toEqual([]);
});

test("Show RouterOS reveals only after an explicit confirmation, and shows masked text first", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    calls.push(u);
    if (u.includes("/router/rendered")) {
      return new Response(JSON.stringify({ script: "/interface/wifi/security add passphrase=••••••••" }), { status: 200 });
    }
    if (u.includes("/router/export")) {
      const revealed = u.includes("reveal=1");
      return new Response(JSON.stringify({ export: revealed ? `passphrase="hunter2"` : "passphrase=••••••••", revealed }), { status: 200 });
    }
    if (u.includes("/versions")) return new Response(JSON.stringify([version]), { status: 200 });
    if (u.includes("/draft")) return new Response(JSON.stringify({ error: "there is no pending change" }), { status: 404 });
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Show what Amberwall tells your router" }));
  expect(await screen.findByText(/passphrase=••••••••/)).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Show the router's own configuration" }));
  await waitFor(() => expect(calls.some((c) => c.includes("/router/export"))).toBe(true));
  // Task 13: the ask is the house dialog, which opens on the safe answer —
  // declining it must not send reveal=1.
  await userEvent.click(screen.getByRole("button", { name: "Reveal passwords" }));
  const dialog = await screen.findByRole("alertdialog");
  expect(dialog).toHaveTextContent("This shows the router's real passwords and Wi-Fi keys on screen, and records that you did.");
  await userEvent.click(screen.getByRole("button", { name: "Keep them hidden" }));
  expect(calls.some((c) => c.includes("reveal=1"))).toBe(false);
  await userEvent.click(screen.getByRole("button", { name: "Reveal passwords" }));
  await userEvent.click(await screen.findByRole("button", { name: "Show them" }));
  await waitFor(() => expect(calls.some((c) => c.includes("reveal=1"))).toBe(true));
  expect(await screen.findByText(/hunter2/)).toBeInTheDocument();
});

// T6 (launch-safety spec): the password the take-over set on the router's
// built-in admin account opens nothing while that account stays switched
// off, so Maintain no longer offers to show it. The card that held the
// button keeps its other two, word for word, and the button is nowhere else
// on the screen either.
test("Maintain offers no admin password", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/versions")) return new Response(JSON.stringify([version]), { status: 200 });
    if (u.includes("/draft")) return new Response(JSON.stringify({ error: "there is no pending change" }), { status: 404 });
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  const heading = await screen.findByRole("heading", { name: "What Amberwall tells your router" });
  const card = heading.closest("section") as HTMLElement;
  expect(within(card).getAllByRole("button").map((b) => b.textContent)).toEqual([
    "Show what Amberwall tells your router",
    "Show the router's own configuration",
  ]);
  expect(screen.queryByRole("button", { name: "Show the router's admin password" })).not.toBeInTheDocument();
});

// Fix wave, finding 6: reload() used to start with setErr(""), but err is
// the screen's shared error with nine other writers — adopt, drift, re-assert,
// show/export/reveal. The clear was right for a stale versions failure and
// wrong for every other writer: reload also runs from the overrides toggle,
// the adopt handler and the stream's apply and versions events, so a
// background apply finishing wiped a failure the household was reading. The
// clear now belongs to reload's own state alone.
test("a background apply does not wipe a failure the household is reading", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) { listeners[name] = fn; }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/router/rendered")) {
      return new Response(JSON.stringify({ script: "/interface/wifi/security add passphrase=••••••••" }), { status: 200 });
    }
    if (u.includes("/router/export")) {
      if (u.includes("reveal=1")) return new Response(JSON.stringify({ error: "the export could not be read" }), { status: 500 });
      return new Response(JSON.stringify({ export: "passphrase=••••••••" }), { status: 200 });
    }
    if (u.includes("/versions")) return new Response(JSON.stringify([version]), { status: 200 });
    if (u.includes("/draft")) return new Response(JSON.stringify({ error: "there is no pending change" }), { status: 404 });
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Show what Amberwall tells your router" }));
  expect(await screen.findByText(/passphrase=••••••••/)).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Show the router's own configuration" }));
  await waitFor(() => expect(screen.getByRole("button", { name: "Reveal passwords" })).toBeInTheDocument());
  await userEvent.click(screen.getByRole("button", { name: "Reveal passwords" }));
  await userEvent.click(await screen.findByRole("button", { name: "Show them" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("the export could not be read");
  // A background apply finishes: the stream's terminal event fires reload().
  await act(async () => {
    listeners["apply"]?.(new MessageEvent("apply", { data: JSON.stringify({ phase: "done" }) }));
  });
  // The failure the household was reading is still on screen.
  expect(screen.getByRole("alert")).toHaveTextContent("the export could not be read");
});

// M5c: a refusal carries each problem with its path (spec §2.4), and a
// problem in the document is said beside the document (Task 17's places).

test("an adopt failure is announced, and the document is not lost", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.spyOn(api, "router").mockResolvedValue(unmanagedRouter);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") return new Response(JSON.stringify(refusal(WIFI_PASSWORD)), { status: 400 });
    if (String(url).includes("/versions")) return new Response(JSON.stringify([]), { status: 200 });
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  const doc = await screen.findByLabelText("Your configuration document");
  await userEvent.type(doc, "schemaVersion: 1");
  await userEvent.type(screen.getByLabelText("Amberwall's address on your network"), "192.168.88.10");
  await userEvent.click(screen.getByRole("button", { name: "Adopt this router" }));
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent(WIFI_PASSWORD.message);
  expect(doc).toHaveAccessibleDescription(WIFI_PASSWORD.message);
  expect(doc).toBeInvalid();
  expect((doc as HTMLTextAreaElement).value).toBe("schemaVersion: 1");
});

test("a failed fetch of the rendered script is announced even when the router is managed", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/router/rendered")) {
      return new Response(JSON.stringify({ error: "the router did not respond" }), { status: 502 });
    }
    if (u.includes("/versions")) return new Response(JSON.stringify([version]), { status: 200 });
    if (u.includes("/draft")) return new Response(JSON.stringify({ error: "there is no pending change" }), { status: 404 });
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Show what Amberwall tells your router" }));
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("the router did not respond");
});

test("a failed fetch of the router's own configuration is announced even when the router is managed", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/router/export")) {
      return new Response(JSON.stringify({ error: "the router did not respond" }), { status: 502 });
    }
    if (u.includes("/versions")) return new Response(JSON.stringify([version]), { status: 200 });
    if (u.includes("/draft")) return new Response(JSON.stringify({ error: "there is no pending change" }), { status: 404 });
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Show the router's own configuration" }));
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("the router did not respond");
});

test("a reveal that is confirmed but then fails is announced, with no unhandled rejection", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/router/export")) {
      if (u.includes("reveal=1")) {
        return new Response(JSON.stringify({ error: "the router did not respond" }), { status: 502 });
      }
      return new Response(JSON.stringify({ export: "passphrase=••••••••", revealed: false }), { status: 200 });
    }
    if (u.includes("/versions")) return new Response(JSON.stringify([version]), { status: 200 });
    if (u.includes("/draft")) return new Response(JSON.stringify({ error: "there is no pending change" }), { status: 404 });
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Show the router's own configuration" }));
  await userEvent.click(await screen.findByRole("button", { name: "Reveal passwords" }));
  // Task 13: the reveal ask is the house dialog; confirming it starts the
  // fetch whose failure the alert then carries.
  await userEvent.click(await screen.findByRole("button", { name: "Show them" }));
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("the router did not respond");
});

// ── Task 15: the pending-change card ────────────────────────────────────────

const preview = {
  opCount: 1,
  lines: [{ text: "Change Wi-Fi network 'Home': rename to 'Home 2' — devices on 'Home' will need to reconnect", detail: "/interface/wifi/configuration set …", kind: "set" }],
  ops: ["/interface/wifi/configuration set aw:wifi:cfg:home:5g ssid=Home 2"],
  findings: [{ level: "risky", rule: "host-dhcp-range", message: "devices have to ask for a new address" }],
  guard: "safe-mode",
  guardText: "Protected by safe mode — if anything goes wrong, the router undoes every change by itself.",
  liveHash: "abc123",
  drift: [],
};

function draftRoutes(overrides: Record<string, unknown> = {}) {
  return {
    "/versions": [version],
    "/draft": { at: "2026-09-03T12:00:00Z", user: "ajay", source: "network", baseVersion: 1, intent: "schemaVersion: 1\n" },
    "/apply/current": { running: false, startedAt: "", version: 0, progress: { phase: "", index: 0, total: 0 } },
    ...overrides,
  };
}

test("a pending change shows its lines, findings and how it is protected", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(preview), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path) && init?.method !== "POST") return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  expect(await screen.findByRole("heading", { name: "Pending change" })).toBeInTheDocument();
  const card = screen.getByRole("heading", { name: "Pending change" }).closest(".aw-card")!;
  expect(within(card as HTMLElement).getByText(/rename to 'Home 2'/)).toBeInTheDocument();
  expect(within(card as HTMLElement).getByText(/devices on 'Home' will need to reconnect/)).toBeInTheDocument();
  expect(within(card as HTMLElement).getByText("devices have to ask for a new address")).toBeInTheDocument();
  expect(within(card as HTMLElement).getByText(/Protected by safe mode/)).toBeInTheDocument();
  expect(within(card as HTMLElement).getByRole("button", { name: "Apply this change" })).not.toHaveAttribute("aria-disabled");
});

// Task 13's ruling: the raw RouterOS command each preview line carries is
// kept, behind a COLLAPSED disclosure — never on the surface the household
// reads (spec §1). Pinned at the screen because the disclosure is opt-in:
// a caller that stops passing `details` fails no test of Diff's own.
test("the pending change's raw commands ride behind the collapsed disclosure", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(preview), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path) && init?.method !== "POST") return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  const { container } = render(<Maintain />);
  await screen.findByRole("heading", { name: "Pending change" });
  const card = screen.getByRole("heading", { name: "Pending change" }).closest(".aw-card")!;
  const det = within(card as HTMLElement)
    .getByText("What Amberwall will send to your router")
    .closest("details") as HTMLDetailsElement;
  expect(det).not.toHaveAttribute("open");
  expect(det.textContent).toContain(preview.lines[0].detail);
  // The surface the household reads carries the sentence and not the command.
  expect(within(card as HTMLElement).getByText(preview.lines[0].text)).toBeInTheDocument();
  expect(container.querySelector("ol.aw-diff")!.textContent).not.toContain(preview.lines[0].detail);
});

test("a change the predictor rejects cannot be applied", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const blocked = { ...preview, findings: [{ level: "fatal", rule: "amberwall-user", message: "Amberwall's own router account would be removed" }] };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(blocked), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  expect(await screen.findByText("Amberwall's own router account would be removed")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Apply this change" })).toHaveAttribute("aria-disabled", "true");
});

test("a refused, too-large change explains itself and offers force", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const refused = { ...preview, opCount: 140, guard: "", guardText: "", refused: "too large for a protected apply: 140 changes" };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(refused), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  expect(await screen.findByText(/too large for a protected apply: 140 changes/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Apply this change" })).toHaveAttribute("aria-disabled", "true");
  expect(screen.getByLabelText("Apply it anyway, without protection")).toBeInTheDocument();
});

// B10: JSX drops the whitespace between an element and text on the next line,
// so this checkbox — the one that applies a change with no rollback — rendered
// glued to its own label. The space is a rendered-DOM fact, so it is asserted
// on the label's textContent, not on the source.
test("the force switch and its label are separated by a space", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const refused = { ...preview, opCount: 140, guard: "", guardText: "", refused: "too large for a protected apply: 140 changes" };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(refused), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await screen.findByText(/too large for a protected apply/);
  const input = screen.getByLabelText("Apply it anyway, without protection");
  expect(input.closest("label")?.textContent).toMatch(/^\s/);
});

// Wave B1 fix round 1: `applying` is not only this client's doing. The apply
// stream reports ANY client's apply against the household's one draft, and
// the mount-time catch-up can set it too — so the flag can flip while the
// force box holds focus (the household ticked it and is reading the warning
// while another tab applies). The box must take the raw-control contract:
// aria-disabled while in flight, never `disabled` (which would drop focus to
// <body> — invisible to this suite without the guard), and the change
// ignored while applying (the box snaps back; the Apply button must not
// become reachable mid-apply).
test("another client's apply reaching the stream leaves the focused force box focused and unavailable", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) { listeners[name] = fn; }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  const refused = { ...preview, opCount: 140, guard: "", guardText: "", refused: "too large for a protected apply: 140 changes" };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(refused), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await screen.findByText(/too large for a protected apply/);
  const box = screen.getByLabelText("Apply it anyway, without protection");
  box.focus();
  expect(box).toHaveFocus();
  // Another client's apply, not this page's: no click, no doApply — just the
  // stream event. ("op" is the real per-op phase — format.ts's
  // isTerminalApplyPhase; the line's own sentence is the on-screen result.)
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "op", index: 1, total: 3 }) } as MessageEvent);
  });
  const card = screen.getByRole("heading", { name: "Pending change" }).closest(".aw-card") as HTMLElement;
  expect(await within(card).findByText("Change 1 of 3")).toBeInTheDocument();
  expect(box).toHaveAttribute("aria-disabled", "true");
  expect(box).not.toHaveAttribute("disabled");
  expect(box, "the box keeps the focus through the foreign apply").toHaveFocus();
  // The change is ignored while applying: force stays off, so Apply (which
  // reads `refused && !force`) does not become reachable mid-apply.
  await userEvent.click(box);
  expect(box).not.toBeChecked();
  expect(screen.getByRole("button", { name: "Apply this change" })).toHaveAttribute("aria-disabled", "true");
});

// Fix round 2, the pin that must keep working: after an own apply's done,
// the terminal event's draft reload unmounts the pending card, and the
// standalone "Applying a change" card's line mounts only then — it is the
// household's own outcome and the button they pressed has unmounted, so it
// must still take the focus.
test("an own apply's done line claims focus from the standalone card after the pending card unmounts", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) { listeners[name] = fn; }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  // The daemon clears the draft when the apply commits: any /draft read
  // after the POST sees it gone.
  let applyStarted = false;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/draft/apply")) {
      applyStarted = true;
      return new Response(JSON.stringify({ started: true }), { status: 202 });
    }
    if (applyStarted && (u.includes("/draft") && !u.includes("/apply"))) {
      return new Response(JSON.stringify({ error: "no pending change" }), { status: 404 });
    }
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(preview), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Apply this change" }));
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "done", index: 1, total: 1 }) } as MessageEvent);
  });
  // The terminal event's reload re-reads the draft (now gone) before the
  // standalone card can mount.
  await waitFor(() => expect(screen.queryByRole("heading", { name: "Pending change" })).not.toBeInTheDocument());
  const card = screen.getByRole("heading", { name: "Applying a change" }).closest(".aw-card") as HTMLElement;
  const line = await within(card).findByText("The change was applied and your router is healthy.");
  await waitFor(() => expect(line).toBe(document.activeElement));
});

// Fix round 2, the RED: a local claim lasts for ONE attempt's outcome. Once
// that outcome is gone (the superseding audit cleared the done line) and
// nothing is applying, the flag must return to false — otherwise the
// household's first own apply arms every future foreign apply to steal
// focus, here from the "Check now" control the household is holding.
test("once an own apply's outcome is cleared, a foreign apply's line no longer claims focus", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) { listeners[name] = fn; }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  let applyStarted = false;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/draft/apply")) {
      applyStarted = true;
      return new Response(JSON.stringify({ started: true }), { status: 202 });
    }
    if (applyStarted && (u.includes("/draft") && !u.includes("/apply"))) {
      return new Response(JSON.stringify({ error: "no pending change" }), { status: 404 });
    }
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(preview), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Apply this change" }));
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "done", index: 1, total: 1 }) } as MessageEvent);
  });
  await waitFor(() => expect(screen.queryByRole("heading", { name: "Pending change" })).not.toBeInTheDocument());
  const card = screen.getByRole("heading", { name: "Applying a change" }).closest(".aw-card") as HTMLElement;
  await within(card).findByText("The change was applied and your router is healthy.");
  // The household's own outcome is superseded by a fresh audit (R49): the
  // done line clears, the outcome is gone.
  act(() => {
    listeners["audit"]?.({ data: JSON.stringify({ checkedAt: "2026-09-22T00:00:00Z", items: [] }) } as MessageEvent);
  });
  await waitFor(() => expect(screen.queryByText("The change was applied and your router is healthy.")).not.toBeInTheDocument());
  // Focus is on a control of the household's choosing (AuditCard's own
  // "Check now" — Maintain's security card carries one of its own, so scope
  // to the audit card).
  const auditCard = screen.getByRole("heading", { name: "Is my router secure?" }).closest(".card") as HTMLElement;
  const check = within(auditCard).getByRole("button", { name: "Check now" });
  check.focus();
  expect(check).toHaveFocus();
  // A FOREIGN apply arrives: the line mounts fresh, and must announce
  // without taking the focus the control holds.
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "op", index: 1, total: 3 }) } as MessageEvent);
  });
  // The clear unmounted the card; the foreign apply remounts it, so re-query.
  const freshCard = screen.getByRole("heading", { name: "Applying a change" }).closest(".aw-card") as HTMLElement;
  expect(await within(freshCard).findByText("Change 1 of 3")).toBeInTheDocument();
  await act(async () => {});
  expect(check, "the foreign apply's line leaves the household's focus alone").toBe(document.activeElement);
});

test("applying streams progress and shows the result", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) { listeners[name] = fn; }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  const posted: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/draft/apply")) {
      posted.push(String(init.body));
      return new Response(JSON.stringify({ started: true }), { status: 202 });
    }
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(preview), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Apply this change" }));
  expect(JSON.parse(posted[0]).liveHash).toBe("abc123");
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "op", index: 1, total: 1, op: "/interface/wifi/configuration set …" }) } as MessageEvent);
  });
  expect(await screen.findByText("Change 1 of 1")).toBeInTheDocument();
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "done", index: 1, total: 1 }) } as MessageEvent);
  });
  expect(await screen.findByText("The change was applied and your router is healthy.")).toBeInTheDocument();
});

test("a stale preview asks the user to look again instead of retrying silently", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/draft/apply")) {
      return new Response(JSON.stringify({ error: "the router changed since this preview — review it again" }), { status: 409 });
    }
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(preview), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Apply this change" }));
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("review it again");
  expect(screen.getByRole("button", { name: "Review again" })).toBeInTheDocument();
});

// Binding web convention (M1 practice, carried into M2a): the Apply button is
// itself the confirmation step for a protected change (no extra dialog), but
// forcing an apply that could not be protected automatically needs its own
// explicit confirmation with the consequence spelled out — the checkbox alone
// is not a strong enough guard against a stray click given what "no
// protection" means here. None of the fixtures above ever check that box, so
// they must never see the house dialog either.
// Task 13: the ask is ConfirmDialog — a window.confirm defaults focus to its
// OK, so a reflex Enter applied the change unprotected. The dialog opens on
// the safe answer, and nothing is sent until it is answered.
test("applying without protection sends nothing until the house dialog is confirmed", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const refused = { ...preview, opCount: 140, guard: "", guardText: "", refused: "too large for a protected apply: 140 changes" };
  const posted: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/draft/apply")) {
      posted.push(String(init.body));
      return new Response(JSON.stringify({ started: true }), { status: 202 });
    }
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(refused), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByLabelText("Apply it anyway, without protection"));
  const applyBtn = screen.getByRole("button", { name: "Apply this change" });
  expect(applyBtn).not.toHaveAttribute("aria-disabled");
  await userEvent.click(applyBtn);
  // The house dialog asks, with the consequence spelled out.
  const dialog = await screen.findByRole("alertdialog");
  expect(dialog).toHaveTextContent(/without protection/);
  expect(dialog).toHaveTextContent(/the router will not undo it for you/);
  expect(posted).toHaveLength(0);
  // A decline sends nothing and hands the choice back.
  await userEvent.click(screen.getByRole("button", { name: "Go back" }));
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(posted).toHaveLength(0);
  // Confirming is the apply.
  await userEvent.click(applyBtn);
  await userEvent.click(await screen.findByRole("button", { name: "Apply it anyway" }));
  expect(posted).toHaveLength(1);
  expect(JSON.parse(posted[0]).force).toBe(true);
});

// Fix round 1: the dialog's focus restore and doApply's synchronous prefix
// batch into one commit — the trap's cleanup focuses the opener at the same
// moment `setApplying(true)` disables it, a no-op, and focus fell to <body>
// while the one apply a household most needs to watch was in flight. The
// progress line is the library's FocusOnMount slot (Task 10 built it for
// exactly this shape on VPN), so the sentence takes the focus the dialog
// left behind and the phase updates announce where the household already is.
test("confirming an unprotected apply keeps the household's place on the progress line", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) { listeners[name] = fn; }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  const refused = { ...preview, opCount: 140, guard: "", guardText: "", refused: "too large for a protected apply: 140 changes" };
  const posted: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/draft/apply")) {
      posted.push(String(init.body));
      return new Response(JSON.stringify({ started: true }), { status: 202 });
    }
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(refused), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByLabelText("Apply it anyway, without protection"));
  await userEvent.click(screen.getByRole("button", { name: "Apply this change" }));
  await userEvent.click(await screen.findByRole("button", { name: "Apply it anyway" }));
  // The focus is the reading position on the live region itself.
  const line = screen.getByRole("status");
  await waitFor(() => expect(document.activeElement).toBe(line));
  expect(line).toHaveAttribute("tabindex", "-1");
  expect(JSON.parse(posted[0]).force).toBe(true);
  // And it stays there while the phases arrive — the update is announced
  // where the household is already looking, not somewhere below.
  await act(async () => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "op", index: 1, total: 1 }) } as MessageEvent);
  });
  // Whether React reuses the line's node or remounts it (FocusOnMount then
  // re-grabs focus in an effect), focus stays — but findBy can resolve
  // before a remount's effect flushes, so the landing is a waitFor.
  await waitFor(() =>
    expect(screen.getByText("Change 1 of 1")).toBe(document.activeElement));
});

// ── Task 15 review, fix round 1 ─────────────────────────────────────────────

// Item 1: the disabled condition used to check only `progress?.phase ===
// "op"`, so the button (and Discard) re-enabled during "probe" and
// "committing" — a second click there got a 409 from the server (an apply was
// genuinely still running) and, before this fix, the client's own catch wiped
// the first apply's live progress off the screen. `applying` must hold from
// the click through every non-terminal phase and only clear on done/aborted/
// failed.
test("fix round 1 item 1: Apply and Discard stay disabled through probe and committing, and re-enable only on a terminal phase", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) { listeners[name] = fn; }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/draft/apply")) {
      return new Response(JSON.stringify({ started: true }), { status: 202 });
    }
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(preview), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  const applyBtn = await screen.findByRole("button", { name: "Apply this change" });
  await userEvent.click(applyBtn);
  expect(applyBtn).toHaveAttribute("aria-disabled", "true");
  expect(screen.getByRole("button", { name: "Discard this change" })).toHaveAttribute("aria-disabled", "true");
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "op", index: 1, total: 1 }) } as MessageEvent);
  });
  expect(await screen.findByText("Change 1 of 1")).toBeInTheDocument();
  expect(applyBtn).toHaveAttribute("aria-disabled", "true");
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "probe", index: 1, total: 1 }) } as MessageEvent);
  });
  expect(await screen.findByText("Checking that your router is still healthy…")).toBeInTheDocument();
  // This is exactly the state the bug left re-enabled.
  expect(applyBtn).toHaveAttribute("aria-disabled", "true");
  expect(screen.getByRole("button", { name: "Discard this change" })).toHaveAttribute("aria-disabled", "true");
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "committing", index: 1, total: 1 }) } as MessageEvent);
  });
  expect(await screen.findByText("Keeping the change…")).toBeInTheDocument();
  expect(applyBtn).toHaveAttribute("aria-disabled", "true");
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "done", index: 1, total: 1 }) } as MessageEvent);
  });
  expect(await screen.findByText("The change was applied and your router is healthy.")).toBeInTheDocument();
  expect(applyBtn).not.toHaveAttribute("aria-disabled");
  expect(screen.getByRole("button", { name: "Discard this change" })).not.toHaveAttribute("aria-disabled");
});

// Item 2: a client that mounts (or reloads) mid-apply must catch up from
// GET /apply/current, not sit there believing nothing is happening while a
// real apply is already running on the router.
test("fix round 1 item 2: a running apply caught up on mount shows its progress and disables Apply", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(preview), { status: 200 });
    const routes = draftRoutes({
      "/apply/current": { running: true, startedAt: "2026-09-04T00:00:00Z", version: 1, progress: { phase: "probe", index: 1, total: 1 } },
    });
    for (const [path, value] of Object.entries(routes)) {
      if (u.includes(path) && init?.method !== "POST") return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  expect(await screen.findByText("Checking that your router is still healthy…")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Apply this change" })).toHaveAttribute("aria-disabled", "true");
});

// Item 4 (first half): a "force" ticked for a refused plan must not silently
// carry over once a freshly loaded preview no longer needs it — otherwise an
// unrelated, perfectly protectable later change could go out unprotected
// because of a checkbox state left over from an earlier refusal.
test("fix round 1 item 4: force resets once a freshly loaded preview is no longer refused", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const refused = { ...preview, opCount: 140, guard: "", guardText: "", refused: "too large for a protected apply: 140 changes" };
  let previewCalls = 0;
  const posted: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/draft/apply")) {
      posted.push(String(init.body));
      return new Response(JSON.stringify({ error: "the router changed since this preview — review it again" }), { status: 409 });
    }
    if (u.includes("/draft/preview")) {
      previewCalls += 1;
      return new Response(JSON.stringify(previewCalls === 1 ? refused : preview), { status: 200 });
    }
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByLabelText("Apply it anyway, without protection"));
  await userEvent.click(screen.getByRole("button", { name: "Apply this change" }));
  // The house dialog asks for the refused apply (Task 13); confirming it is
  // the apply.
  await userEvent.click(await screen.findByRole("button", { name: "Apply it anyway" }));
  expect(JSON.parse(posted[0]).force).toBe(true);
  await screen.findByRole("alert");
  await userEvent.click(screen.getByRole("button", { name: "Review again" }));
  // The reloaded preview is no longer refused, so the checkbox disappears…
  await waitFor(() => expect(screen.queryByLabelText("Apply it anyway, without protection")).not.toBeInTheDocument());
  // …and the stale "force" from before must not silently carry over to this
  // unrelated, unrefused change: no second confirmation, and force:false.
  await userEvent.click(screen.getByRole("button", { name: "Apply this change" }));
  expect(JSON.parse(posted[1]).force).toBe(false);
  // posted[1] arriving proves the apply went straight out — no dialog stood
  // in front of it (one had, the button would still be waiting on it).
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
});

// Item 4 (second half): after a stale-hash 409, "Review again" must fetch a
// fresh preview, and the retried apply must post *that* liveHash — not the
// one already known to be stale, silently re-sent from a captured closure.
test("fix round 1 item 4: after a stale 409, Review again re-fetches the plan and the retry posts the refreshed liveHash", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const refreshed = { ...preview, liveHash: "def456", guardText: "Protected by safe mode — the plan was just refreshed." };
  let previewCalls = 0;
  const posted: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/draft/apply")) {
      const body = JSON.parse(String(init.body));
      posted.push(String(init.body));
      if (body.liveHash === "abc123") {
        return new Response(JSON.stringify({ error: "the router changed since this preview — review it again" }), { status: 409 });
      }
      return new Response(JSON.stringify({ started: true }), { status: 202 });
    }
    if (u.includes("/draft/preview")) {
      previewCalls += 1;
      return new Response(JSON.stringify(previewCalls === 1 ? preview : refreshed), { status: 200 });
    }
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Apply this change" }));
  expect(JSON.parse(posted[0]).liveHash).toBe("abc123");
  await screen.findByRole("alert");
  await userEvent.click(screen.getByRole("button", { name: "Review again" }));
  await screen.findByText("Protected by safe mode — the plan was just refreshed.");
  await userEvent.click(screen.getByRole("button", { name: "Apply this change" }));
  expect(JSON.parse(posted[1]).liveHash).toBe("def456");
});

// ── Launch-safety spec O1: the change made for the router Amberwall set up ──

// While another router is connected, the change waiting for review is kept,
// frozen: its review answers 409 different-router, and the card says so in
// place of Apply. A different router isn't managed, so Adopt is offered too.
const DIFFERENT_ROUTER = "This isn't the router Amberwall set up, so Amberwall only reads from it. " +
  "To manage it, set it up from scratch, or adopt it on Maintain. Your settings are kept.";
const differentRouter: RouterInfo = { ...unmanagedRouter, differentRouter: true, setUpSerial: "TESTSERIAL013" };

// mockFrozen answers a review with a 409 that carries code, different-router
// unless a test says otherwise, while away() holds, and with the pending
// change's plan once it doesn't. It keeps the change until a DELETE discards
// it; a discard answers 204, or the status a test gives it. It returns the
// DELETEs that went through.
function mockFrozen({ code = "different-router", error = DIFFERENT_ROUTER, discard = 204, away = (): boolean => true } = {}): string[] {
  const deletes: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "DELETE" && u.includes("/draft")) {
      if (discard !== 204) {
        return new Response(JSON.stringify({ error: "the change could not be discarded" }), { status: discard });
      }
      deletes.push(u);
      return new Response(null, { status: 204 });
    }
    if (u.includes("/draft/preview")) {
      return away()
        ? new Response(JSON.stringify({ error, code }), { status: 409 })
        : new Response(JSON.stringify(preview), { status: 200 });
    }
    if (u.includes("/draft") && deletes.length > 0) {
      return new Response(JSON.stringify({ error: "there is no pending change" }), { status: 404 });
    }
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    if (u.includes("/intent/attention")) return new Response(JSON.stringify({ problems: [] }), { status: 200 });
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  return deletes;
}

// The bracket names the set-up router's serial only when it has one: a host
// key means nothing to a household.
test.each([
  { serial: "TESTSERIAL013", says: "This change was made for the router Amberwall set up (serial TESTSERIAL013). " +
    "The router connected now is a different one, so Amberwall won't send it anything. " +
    "Connect the first router again to apply this change, or discard it." },
  { serial: undefined, says: "This change was made for the router Amberwall set up. " +
    "The router connected now is a different one, so Amberwall won't send it anything. " +
    "Connect the first router again to apply this change, or discard it." },
])("a change waiting while another router is connected is kept, frozen (serial $serial)", async ({ serial, says }) => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.spyOn(api, "router").mockResolvedValue({ ...differentRouter, setUpSerial: serial });
  mockFrozen();
  render(<Maintain />);
  const card = (await screen.findByText(says)).closest(".aw-card") as HTMLElement;
  expect(within(card).getByRole("heading", { name: "Pending change" })).toBeInTheDocument();
  expect(within(card).getByRole("button", { name: "Discard this change" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Apply this change" })).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Adopt this router" })).toBeInTheDocument();
});

// Discard is the frozen change's one action, through the same house dialog:
// the change goes, and the sentence that says so takes its place and the
// focus.
test("discarding a frozen change deletes it and says so where it was", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.spyOn(api, "router").mockResolvedValue(differentRouter);
  const deletes = mockFrozen();
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Discard this change" }));
  const dialog = screen.getByRole("alertdialog", { name: "Discard this change?" });
  await userEvent.click(within(dialog).getByRole("button", { name: "Discard it" }));
  const said = await screen.findByText("The change was discarded. Nothing was sent to your router.");
  await waitFor(() => expect(said).toHaveFocus());
  expect(deletes).toHaveLength(1);
  expect(screen.queryByText(/^This change was made for the router Amberwall set up/)).not.toBeInTheDocument();
});

// A discard that fails says so in the frozen card, as the pending card says
// it (B7), and the change stays.
test("a frozen change whose discard fails says so in its card", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.spyOn(api, "router").mockResolvedValue(differentRouter);
  mockFrozen({ discard: 500 });
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Discard this change" }));
  const dialog = screen.getByRole("alertdialog", { name: "Discard this change?" });
  await userEvent.click(within(dialog).getByRole("button", { name: "Discard it" }));
  const card = screen.getByRole("heading", { name: "Pending change" }).closest(".aw-card") as HTMLElement;
  expect(await within(card).findByRole("alert")).toHaveTextContent("the change could not be discarded");
  expect(within(card).getByText(/^This change was made for the router Amberwall set up/)).toBeInTheDocument();
});

// The frozen change thaws when the router it was made for is back: a review
// that goes through again shows the pending change with Apply, and the frozen
// card goes, so the change is never on the screen twice. Here an apply's last
// event is what reads the change again.
test("a frozen change thaws when the router Amberwall set up is back", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) { listeners[name] = fn; }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  let away = true;
  vi.spyOn(api, "router").mockImplementation(async () => (away ? differentRouter : managedRouter));
  mockFrozen({ away: () => away });
  render(<Maintain />);
  expect(await screen.findByText(/^This change was made for the router Amberwall set up/)).toBeInTheDocument();
  away = false;
  act(() => { listeners.apply?.({ data: JSON.stringify({ phase: "done", index: 1, total: 1 }) } as MessageEvent); });
  expect(await screen.findByRole("button", { name: "Apply this change" })).toBeInTheDocument();
  expect(screen.getAllByRole("heading", { name: "Pending change" })).toHaveLength(1);
  expect(screen.queryByText(/^This change was made for the router Amberwall set up/)).not.toBeInTheDocument();
});

// Adopt binds the router connected and deletes the change kept for the router
// Amberwall set up (Task 28), so the frozen card goes with the adoption: the
// screen is the managed router's, with its history and no pending change.
test("adopting a different router takes its frozen change away", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  let adopted = false;
  vi.spyOn(api, "router").mockImplementation(async () => (adopted ? managedRouter : differentRouter));
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/router/adopt")) {
      adopted = true;
      return new Response(JSON.stringify({ managed: true, version: 2 }), { status: 200 });
    }
    if (u.includes("/draft/preview")) {
      return new Response(JSON.stringify({ error: DIFFERENT_ROUTER, code: "different-router" }), { status: 409 });
    }
    if (u.includes("/draft") && adopted) {
      return new Response(JSON.stringify({ error: "there is no pending change" }), { status: 404 });
    }
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    if (u.includes("/intent/attention")) return new Response(JSON.stringify({ problems: [] }), { status: 200 });
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  render(<Maintain />);
  expect(await screen.findByText(/^This change was made for the router Amberwall set up/)).toBeInTheDocument();
  await userEvent.type(screen.getByLabelText("Your configuration document"), "schemaVersion: 1");
  await userEvent.type(screen.getByLabelText("Amberwall's address on your network"), "192.168.88.10");
  await userEvent.click(screen.getByRole("button", { name: "Adopt this router" }));
  expect(await screen.findByRole("heading", { name: "Change history" })).toBeInTheDocument();
  expect(screen.queryByText(/^This change was made for the router Amberwall set up/)).not.toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: "Pending change" })).not.toBeInTheDocument();
});

// Only the different-router refusal freezes the change. A review refused
// because the router isn't managed shows no pending change, as before O1:
// the change is the adopt form's business there, not a frozen one.
test("a review refused because the router isn't managed shows no pending change", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.spyOn(api, "router").mockResolvedValue(unmanagedRouter);
  mockFrozen({ code: "not-managed", error: "this router is not managed by Amberwall yet" });
  render(<Maintain />);
  expect(await screen.findByRole("button", { name: "Adopt this router" })).toBeInTheDocument();
  await waitFor(() => expect(vi.mocked(fetch).mock.calls.some(([u]) => String(u).includes("/draft/preview"))).toBe(true));
  expect(screen.queryByRole("heading", { name: "Pending change" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Discard this change" })).not.toBeInTheDocument();
});

// ── Task 18: rollback and version diffs ─────────────────────────────────────

// a version row expands to its diff and offers an undo. The mock answers 404
// for every other GET (including /draft), matching how a real server behaves
// with no pending change — the screen must treat that as "no pending change",
// as it already does elsewhere, rather than blow up. Because a pending-change
// card would also render its own <li> elements, the listitem lookup is scoped
// to the Change history card so it cannot pick up the wrong list.
test("a version row expands to its diff and offers an undo", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const older = { ...version, id: 2, current: false, source: "network", summary: ["Change Wi-Fi network 'Home'"] };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/rollback")) {
      return new Response(JSON.stringify({ draft: { at: "", user: "ajay", source: "rollback:2", baseVersion: 3, intent: "" } }), { status: 200 });
    }
    if (u.includes("/diff")) {
      return new Response(JSON.stringify({ lines: [{ text: "Change Wi-Fi network 'Home': rename to 'MyHome'", detail: "…", kind: "set" }] }), { status: 200 });
    }
    if (u.includes("/versions")) return new Response(JSON.stringify([version, older]), { status: 200 });
    return new Response(JSON.stringify({ error: "none" }), { status: 404 });
  }));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Change history" })).closest(".aw-card") as HTMLElement;
  const row = (await within(card).findAllByRole("listitem"))[1];
  await userEvent.click(within(row).getByRole("button", { name: "What changed?" }));
  expect(await within(row).findByText("Change Wi-Fi network 'Home': rename to 'MyHome'")).toBeInTheDocument();
  await userEvent.click(within(row).getByRole("button", { name: "Undo back to this" }));
  expect(await screen.findByText(/Undoing back to change 2/)).toBeInTheDocument();
});

// The M4a sweep's Task 8. A rollback replays a whole historical document, and a
// pause inside it comes back with nothing behind it that will ever end it — the
// deadline lives in the pauses table and never in the document — so the parked
// draft's own diff cannot show that absence. The server's sentence rides the
// rollback answer and appears beside the notice, warn-toned, with no fourth
// confirm door to click through.
test("undoing to a version that carries a pause says what comes back with it", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const older = { ...version, id: 2, current: false, source: "pause", summary: ["paused Kids iPad"] };
  const warned = "Kids iPad is paused in that change, and the pause comes back with it. " +
    "It has no end time, so it stays paused until somebody presses Resume.";
  // The first undo answers with the sentence; the second answers with nothing,
  // so the test can also pin that a later undo clears the last one's words.
  let undos = 0;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/rollback")) {
      undos += 1;
      const draft = { at: "", user: "ajay", source: "rollback:2", baseVersion: 3, intent: "" };
      return new Response(JSON.stringify(undos === 1 ? { draft, warning: warned } : { draft }), { status: 200 });
    }
    if (u.includes("/versions")) return new Response(JSON.stringify([version, older]), { status: 200 });
    return new Response(JSON.stringify({ error: "none" }), { status: 404 });
  }));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Change history" })).closest(".aw-card") as HTMLElement;
  const olderRow = (await within(card).findAllByRole("listitem"))[1];
  await userEvent.click(within(olderRow).getByRole("button", { name: "Undo back to this" }));
  expect(await screen.findByText(warned)).toBeInTheDocument();
  // The same warn-toned line Rules.tsx gives the blocklist warning: a dot with
  // its own word beside the sentence, so the colour is never the only signal.
  const line = screen.getByText(warned).closest("p") as HTMLElement;
  expect(line).toHaveClass("warn");
  expect(within(line).getByText("No end time")).toBeInTheDocument();

  // An undo with nothing to say clears the last sentence: a warning about a
  // rollback the household has moved on from is worse than none.
  const again = within(card).getAllByRole("listitem")[1];
  await userEvent.click(within(again).getByRole("button", { name: "Undo back to this" }));
  await waitFor(() => expect(screen.queryByText(warned)).not.toBeInTheDocument());
});

// Fix wave, item F2: the same clearing when the undo FAILS. Clearing only the
// error left the previous undo's notice and warning standing beside it, so a
// refusal read as though it had parked that change and brought those pauses
// back — when nothing was parked at all, which is the whole reason the
// refusal is worth showing.
test("a failed undo does not stand beside the previous undo's warning", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const older = { ...version, id: 2, current: false, source: "pause", summary: ["paused Kids iPad"] };
  const warned = "Kids iPad is paused in that change, and the pause comes back with it. " +
    "It has no end time, so it stays paused until somebody presses Resume.";
  let undos = 0;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/rollback")) {
      undos += 1;
      const draft = { at: "", user: "ajay", source: "rollback:2", baseVersion: 3, intent: "" };
      // The first parks the change and brings a pause with it. The second is
      // the realistic refusal: an apply already running, seconds after the
      // change the household is undoing.
      return undos === 1
        ? new Response(JSON.stringify({ draft, warning: warned }), { status: 200 })
        : new Response(JSON.stringify({ error: "a change is already being applied" }), { status: 409 });
    }
    if (u.includes("/versions")) return new Response(JSON.stringify([version, older]), { status: 200 });
    return new Response(JSON.stringify({ error: "none" }), { status: 404 });
  }));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Change history" })).closest(".aw-card") as HTMLElement;
  const olderRow = (await within(card).findAllByRole("listitem"))[1];
  await userEvent.click(within(olderRow).getByRole("button", { name: "Undo back to this" }));
  expect(await screen.findByText(warned)).toBeInTheDocument();

  const again = within(card).getAllByRole("listitem")[1];
  await userEvent.click(within(again).getByRole("button", { name: "Undo back to this" }));
  expect(await screen.findByText("a change is already being applied")).toBeInTheDocument();
  expect(screen.queryByText(warned)).not.toBeInTheDocument();
  expect(screen.queryByText(/Undoing back to change 2/)).not.toBeInTheDocument();
});

// ── Task 20: drift ───────────────────────────────────────────────────────

// driftReport builds a well-shaped report; every field is present because
// the real server always sends all of them (reconcile.Drift never returns a
// nil slice), and the drift card's own optional-chained JSX relies on that
// exactly the way the rest of this test file's mocks assume a real shape.
function driftReport(overrides: Partial<{ checkedAt: string; items: unknown[]; ignores: unknown[]; hash: string; leftovers: unknown[] }> = {}) {
  return { checkedAt: "2026-09-03T12:00:00Z", items: [], ignores: [], hash: "", leftovers: [], ...overrides };
}

// mockMaintainFetch answers GET routes from a fixed table and POST/DELETE
// routes via onPost, deliberately leaving out /draft and /apply/current (a
// 404 catch-all instead): loadDraft's own try/catch already treats "no
// draft" as the normal, unmanaged-adjacent case elsewhere in this file (see
// "a version row expands to its diff" above), so these drift-only tests
// never have to also fabricate a whole pending-change preview just to keep
// the mount effect from throwing.
function mockMaintainFetch(routes: Record<string, unknown>, opts: { onPost?: (url: string, body: string) => unknown } = {}) {
  return vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method && init.method !== "GET") {
      const body = opts.onPost?.(u, String(init.body ?? ""));
      return new Response(JSON.stringify(body ?? {}), { status: 200 });
    }
    for (const [path, value] of Object.entries(routes)) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    // M5c §2.5: nothing needs attention unless a test names the route. The
    // 404 below would fail that read, and put its failure card on every
    // managed screen these tests render.
    if (u.includes("/intent/attention")) return new Response(JSON.stringify({ problems: [] }), { status: 200 });
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  });
}

test("a clean drift report shows the router matches", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", mockMaintainFetch({ "/versions": [version], "/drift": driftReport() }));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Changes made outside Amberwall" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByText("Matches")).toBeInTheDocument();
  expect(within(card).getByText("Your router matches the configuration Amberwall has.")).toBeInTheDocument();
});

test("a drifted item shows its summary with a Changed label", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const item = { menu: "/ip/firewall/filter", kind: "untagged", fingerprint: "abc", ignored: false,
    summary: "Someone added a protection rule outside Amberwall" };
  vi.stubGlobal("fetch", mockMaintainFetch({ "/versions": [version], "/drift": driftReport({ items: [item] }) }));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Changes made outside Amberwall" })).closest(".aw-card") as HTMLElement;
  const row = (await within(card).findAllByRole("listitem"))[0];
  expect(row).toHaveTextContent("Changed");
  expect(row).toHaveTextContent("Someone added a protection rule outside Amberwall");
  expect(within(row).getByRole("button", { name: "Ignore this" })).toBeInTheDocument();
});

test("an ignored item renders greyed with Stop ignoring", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const item = { menu: "/ip/firewall/filter", kind: "untagged", fingerprint: "abc", ignored: true,
    summary: "Someone added a protection rule outside Amberwall" };
  const ignore = { id: 9, menu: "/ip/firewall/filter", fingerprint: "abc", note: "my VPN box" };
  vi.stubGlobal("fetch", mockMaintainFetch({ "/versions": [version], "/drift": driftReport({ items: [item], ignores: [ignore] }) }));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Changes made outside Amberwall" })).closest(".aw-card") as HTMLElement;
  const row = (await within(card).findAllByRole("listitem"))[0];
  expect(row).toHaveTextContent("Ignored");
  expect(row.className).toContain("muted");
  expect(within(row).getByRole("button", { name: "Stop ignoring" })).toBeInTheDocument();
  // an all-ignored report offers nothing to re-assert
  expect(within(card).queryByRole("button", { name: "Put the router back" })).not.toBeInTheDocument();
});

test("ignoring an item asks for a note in the house and posts it", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const item = { menu: "/ip/firewall/filter", kind: "untagged", fingerprint: "abc", ignored: false, summary: "Someone added a protection rule" };
  const posted: string[] = [];
  vi.stubGlobal("fetch", mockMaintainFetch(
    { "/versions": [version], "/drift": driftReport({ items: [item] }) },
    { onPost: (url, body) => { if (url.includes("/drift/ignore")) posted.push(body); return { id: 1 }; } },
  ));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Changes made outside Amberwall" })).closest(".aw-card") as HTMLElement;
  await userEvent.click(within(card).getByRole("button", { name: "Ignore this" }));
  // Task 15 fix round 1: the note is asked by an inline form, not
  // window.prompt — the last browser dialog in web/src, caught by no-alert
  // once the rule ran. The form replaced the button that asked, so the
  // question is the focus destination (identity, never containment).
  const question = await within(card).findByText("Why should Amberwall leave this alone?");
  await waitFor(() => expect(question).toHaveFocus());
  await userEvent.type(within(card).getByLabelText("Why Amberwall should leave this alone"), "my VPN box needs it");
  await userEvent.click(within(card).getByRole("button", { name: "Ignore it" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(JSON.parse(posted[0])).toEqual({ menu: "/ip/firewall/filter", fingerprint: "abc", note: "my VPN box needs it" });
});

test("Put the router back posts removeAdditions true when the box is ticked", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const item = { menu: "/ip/firewall/filter", kind: "untagged", fingerprint: "abc", ignored: false, summary: "Someone added a protection rule" };
  const posted: string[] = [];
  vi.stubGlobal("fetch", mockMaintainFetch(
    { "/versions": [version], "/drift": driftReport({ items: [item] }) },
    { onPost: (url, body) => { if (url.includes("/drift/reassert")) posted.push(body); return { source: "reassert" }; } },
  ));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Changes made outside Amberwall" })).closest(".aw-card") as HTMLElement;
  await userEvent.click(within(card).getByLabelText("Also remove anything that was added"));
  await userEvent.click(within(card).getByRole("button", { name: "Put the router back" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(JSON.parse(posted[0])).toEqual({ removeAdditions: true });
});

// Launch-safety spec O4: the ticked box says, in a muted line under it, that
// the re-assert also removes things Amberwall didn't make, and the box is
// described by that line. Unticked, the line is gone.
test("the ticked box says it also removes things Amberwall didn't make", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const item = { menu: "/ip/firewall/filter", kind: "untagged", fingerprint: "abc", ignored: false, summary: "Someone added a protection rule" };
  vi.stubGlobal("fetch", mockMaintainFetch({ "/versions": [version], "/drift": driftReport({ items: [item] }) }));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Changes made outside Amberwall" })).closest(".aw-card") as HTMLElement;
  const box = await within(card).findByLabelText("Also remove anything that was added");
  const said = "This also removes things Amberwall didn't make. The review lists each one.";
  expect(within(card).queryByText(said)).not.toBeInTheDocument();
  expect(box).not.toHaveAccessibleDescription();
  await userEvent.click(box);
  const line = within(card).getByText(said);
  expect(line).toHaveClass("muted");
  expect(box.compareDocumentPosition(line) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(box).toHaveAccessibleDescription(said);
  await userEvent.click(box);
  expect(within(card).queryByText(said)).not.toBeInTheDocument();
  expect(box).not.toHaveAccessibleDescription();
});

// Task 17 (D25): re-assert is the one drift action with no visible result of
// its own — it parks a draft elsewhere on the page — so the press has to answer
// for itself: "Ready to review above", since the pending-change card renders
// above the drift card (fix round 1, item 1). The sentence clears on the next
// press (before that press has even answered) and on a fresh drift report; a
// failed press shows the existing error instead, never this sentence.
test("Put the router back says it is ready to review until the next press or report", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) {
      listeners[name] = fn;
    }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  const item = { menu: "/ip/firewall/filter", kind: "untagged", fingerprint: "abc", ignored: false,
    summary: "Someone added a protection rule" };
  // "hold" answers the re-assert with a promise that never settles: the press's
  // own clearing is observable without a response arriving at all.
  let mode: "ok" | "hold" = "ok";
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method && init.method !== "GET") {
      if (u.includes("/drift/reassert")) {
        if (mode === "hold") return new Promise<Response>(() => {});
        return new Response(JSON.stringify({ source: "reassert" }), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }
    if (u.includes("/drift")) return new Response(JSON.stringify(driftReport({ items: [item] })), { status: 200 });
    if (u.includes("/versions")) return new Response(JSON.stringify([version]), { status: 200 });
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Changes made outside Amberwall" })).closest(".aw-card") as HTMLElement;
  const button = within(card).getByRole("button", { name: "Put the router back" });
  expect(within(card).queryByText("Ready to review above")).not.toBeInTheDocument();

  await userEvent.click(button);
  expect(await within(card).findByText("Ready to review above")).toBeInTheDocument();

  act(() => {
    listeners["drift"]?.({ data: JSON.stringify(driftReport({ items: [item] })) } as MessageEvent);
  });
  await waitFor(() => expect(within(card).queryByText("Ready to review above")).not.toBeInTheDocument());

  await userEvent.click(button);
  expect(await within(card).findByText("Ready to review above")).toBeInTheDocument();
  mode = "hold";
  await userEvent.click(button);
  await waitFor(() => expect(within(card).queryByText("Ready to review above")).not.toBeInTheDocument());
});

test("a failed Put the router back shows the error and not the ready sentence", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const item = { menu: "/ip/firewall/filter", kind: "untagged", fingerprint: "abc", ignored: false,
    summary: "Someone added a protection rule" };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method && init.method !== "GET") {
      return new Response(JSON.stringify({ error: "the router could not be reached" }), { status: 502 });
    }
    if (u.includes("/drift")) return new Response(JSON.stringify(driftReport({ items: [item] })), { status: 200 });
    if (u.includes("/versions")) return new Response(JSON.stringify([version]), { status: 200 });
    if (u.includes("/audit")) return new Response(JSON.stringify({ checkedAt: "2026-09-04T10:00:00Z", pass: 14, warn: 2, fail: 1, items: [] }), { status: 200 });
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Changes made outside Amberwall" })).closest(".aw-card") as HTMLElement;
  await userEvent.click(within(card).getByRole("button", { name: "Put the router back" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("the router could not be reached");
  expect(within(card).queryByText("Ready to review above")).not.toBeInTheDocument();
});

test("a drift SSE emit re-renders the list", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) {
      listeners[name] = fn;
    }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  vi.stubGlobal("fetch", mockMaintainFetch({ "/versions": [version], "/drift": driftReport() }));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Changes made outside Amberwall" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByText("Matches")).toBeInTheDocument();
  const pushed = driftReport({ items: [{ menu: "/ip/dns/static", kind: "untagged", fingerprint: "zzz", ignored: false,
    summary: "Someone added a name lookup entry outside Amberwall" }] });
  act(() => {
    listeners["drift"]?.({ data: JSON.stringify(pushed) } as MessageEvent);
  });
  expect(await within(card).findByText("Someone added a name lookup entry outside Amberwall")).toBeInTheDocument();
});

// TestRunEmitsTheStoredReportWithAnErrorWhenACheckFails (Go side) proves a
// failed check's SSE payload carries the previously-stored report with
// `error` set; this is the paired UI proof (I6, whole-branch review): the
// card must say the check could not complete, and must never say "matches"
// while that is true — a failed check flipping the card to a green "Your
// router matches" moments after failing to read the router is worse than
// showing nothing.
test("a failed check shows it could not complete, never matches", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) {
      listeners[name] = fn;
    }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  vi.stubGlobal("fetch", mockMaintainFetch({ "/versions": [version], "/drift": driftReport() }));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Changes made outside Amberwall" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByText("Matches")).toBeInTheDocument();

  const failed = { ...driftReport(), error: "the router did not answer" };
  act(() => {
    listeners["drift"]?.({ data: JSON.stringify(failed) } as MessageEvent);
  });
  expect(await within(card).findByText("The last check could not complete: the router did not answer")).toBeInTheDocument();
  expect(within(card).queryByText("Matches")).not.toBeInTheDocument();
  expect(within(card).queryByText("Your router matches the configuration Amberwall has.")).not.toBeInTheDocument();
});

// ── Fix round 1, item 5 ──────────────────────────────────────────────────

test("a failed Check now shows the server's own sentence", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/drift/check")) {
      return new Response(JSON.stringify({ error: "the router did not respond" }), { status: 502 });
    }
    if (u.includes("/versions")) return new Response(JSON.stringify([version]), { status: 200 });
    if (u.includes("/drift")) return new Response(JSON.stringify(driftReport()), { status: 200 });
    if (u.includes("/audit")) return new Response(JSON.stringify({ checkedAt: "2026-09-04T10:00:00Z", pass: 14, warn: 2, fail: 1, items: [] }), { status: 200 });
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Changes made outside Amberwall" })).closest(".aw-card") as HTMLElement;
  await userEvent.click(within(card).getByRole("button", { name: "Check now" }));
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("the router did not respond");
});

test("a report that has never been checked shows 'never', not a nonsense duration", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", mockMaintainFetch({ "/versions": [version], "/drift": driftReport({ checkedAt: "0001-01-01T00:00:00Z" }) }));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Changes made outside Amberwall" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByText("Last checked never.")).toBeInTheDocument();
});

// Bench replay (M2a acceptance, 2026-09-04): the very first apply on an
// unmanaged router — an adopt-converge draft — with the real sequence the
// server emits afterwards: op, probe, committing, the post-apply drift
// check's "drift" event, the "versions" event from the recorded version, then
// "done"; the fetches flip from "unmanaged" (no versions, GET /drift refused)
// to "managed" (version 1, a clean report, no draft) exactly as they do on
// the wire. The blank page seen on the bench turned out to be the empty
// draft covered below, but the screen must survive this sequence regardless.
test("the first apply on an unmanaged router survives the server's post-apply events", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) { listeners[name] = fn; }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  const v1 = { ...version, source: "adopt-converge", summary: ["Change router account 'admin': turn off"] };
  const converge = { at: "2026-09-04T20:34:57Z", user: "ajayr", source: "adopt-converge", baseVersion: 0, intent: "schemaVersion: 1\n" };
  let applied = false;
  vi.spyOn(api, "router").mockImplementation(async () => (applied ? managedRouter : unmanagedRouter));
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/draft/apply")) {
      applied = true;
      return new Response(JSON.stringify({ started: true }), { status: 202 });
    }
    if (u.includes("/draft/preview")) return new Response(JSON.stringify({ ...preview, findings: [] }), { status: 200 });
    if (u.includes("/versions")) return new Response(JSON.stringify(applied ? [v1] : []), { status: 200 });
    if (u.includes("/draft")) {
      return applied
        ? new Response(JSON.stringify({ error: "there is no pending change" }), { status: 404 })
        : new Response(JSON.stringify(converge), { status: 200 });
    }
    if (u.includes("/drift")) {
      return applied
        ? new Response(JSON.stringify(driftReport()), { status: 200 })
        : new Response(JSON.stringify({ error: "this router is not managed by Amberwall yet" }), { status: 409 });
    }
    if (u.includes("/apply/current")) {
      return new Response(JSON.stringify({ running: false, startedAt: "", version: 0, progress: { phase: "", index: 0, total: 0 } }), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Apply this change" }));
  expect(screen.getByRole("button", { name: "Adopt this router" })).toBeInTheDocument();
  const emit = (name: string, data: unknown) =>
    act(() => { listeners[name]?.({ data: JSON.stringify(data) } as MessageEvent); });
  emit("apply", { phase: "op", index: 1, total: 1, op: "/user set name:admin disabled=yes" });
  expect(await screen.findByText("Change 1 of 1")).toBeInTheDocument();
  emit("apply", { phase: "probe", index: 1, total: 1 });
  emit("apply", { phase: "committing", index: 1, total: 1 });
  emit("drift", driftReport());
  emit("versions", v1);
  emit("apply", { phase: "done", index: 1, total: 1 });
  expect(await screen.findByText("Adopted and brought into line")).toBeInTheDocument();
  expect(await screen.findByText("Your router matches the configuration Amberwall has.")).toBeInTheDocument();
  // O1: the router is managed once its first apply lands, and the screen
  // reads that from the router: Adopt goes without a reload.
  expect(screen.queryByRole("button", { name: "Adopt this router" })).not.toBeInTheDocument();
});

// ── Task 22: the "Is my router secure?" card ────────────────────────────

test("the security card updates when a check runs elsewhere", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) {
      listeners[name] = fn;
    }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  const report = {
    checkedAt: "2026-09-04T10:00:00Z", pass: 14, warn: 2, fail: 1,
    items: [{ id: "admin-disabled", title: "The router's built-in admin account is switched off",
      level: "pass", reason: "", fixKind: "none" }],
  };
  vi.stubGlobal("fetch", mockMaintainFetch({ "/versions": [version], "/drift": driftReport(), "/audit": report }));
  render(<Maintain />);
  expect(await screen.findByRole("heading", { name: "Is my router secure?" })).toBeInTheDocument();
  act(() => {
    listeners["audit"]?.({ data: JSON.stringify({ ...report, fail: 0, pass: 15 }) } as MessageEvent);
  });
  expect(await screen.findByText("Nothing needs fixing, 2 worth fixing, 15 fine")).toBeInTheDocument();
});

// mockNoDraftFetch is the fetch stub every no-draft "Applying a change" test
// below shares: a managed router (one version) with no pending change at
// all, so the "Pending change" card never has anything to compete with the
// standalone progress card for the same `progress` state.
function mockNoDraftFetch() {
  return vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method && init.method !== "GET") return new Response(JSON.stringify({}), { status: 200 });
    if (u.includes("/versions")) return new Response(JSON.stringify([version]), { status: 200 });
    if (u.includes("/draft")) return new Response(JSON.stringify({ error: "there is no pending change" }), { status: 404 });
    if (u.includes("/drift")) return new Response(JSON.stringify(driftReport()), { status: 200 });
    if (u.includes("/apply/current")) {
      return new Response(JSON.stringify({ running: false, startedAt: "", version: 0, progress: { phase: "", index: 0, total: 0 } }), { status: 200 });
    }
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  });
}

// renderNoDraft mounts Maintain over mockNoDraftFetch with a listener-
// capturing FakeEventSource, returning the SSE listeners so a test can emit
// "apply"/"audit" events directly — the same shape every other SSE test in
// this file uses.
function renderNoDraft(): Record<string, (ev: MessageEvent) => void> {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) {
      listeners[name] = fn;
    }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  vi.stubGlobal("fetch", mockNoDraftFetch());
  render(<Maintain />);
  return listeners;
}

// Fix round 1, Important 2 (ruling R47): a maintenance-kind audit fix never
// creates a draft, so the "Pending change" card — the only place `progress`
// used to render — never mounts for it, even though the very same guarded
// apply pipeline is running and emitting the very same `apply` SSE progress.
// With no draft at all, that progress must still show up somewhere.
test("a maintenance-kind fix's progress shows even with no pending change", async () => {
  const listeners = renderNoDraft();
  await screen.findByRole("heading", { name: "Change history" });
  expect(screen.queryByRole("heading", { name: "Pending change" })).not.toBeInTheDocument();
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "op", index: 1, total: 1, op: "/ip/service set telnet disabled=yes" }) } as MessageEvent);
  });
  expect(await screen.findByRole("heading", { name: "Applying a change" })).toBeInTheDocument();
  expect(screen.getByText("Change 1 of 1")).toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: "Pending change" })).not.toBeInTheDocument();
});

// Fix round 2, ruling R48 (item 2): a terminal phase used to sit above the
// audit card forever, with nothing that ever cleared it. It now grows a
// Dismiss button once the phase is terminal.
test("a terminal apply phase shows the sentence and a Dismiss button", async () => {
  const listeners = renderNoDraft();
  await screen.findByRole("heading", { name: "Change history" });
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "done", index: 1, total: 1 }) } as MessageEvent);
  });
  expect(await screen.findByText("The change was applied and your router is healthy.")).toBeInTheDocument();
  const card = screen.getByRole("heading", { name: "Applying a change" }).closest(".aw-card") as HTMLElement;
  expect(within(card).getByRole("button", { name: "Dismiss" })).toBeInTheDocument();
});

// B11: with the server's message absent, the sentence stopped dead at a
// colon — "…your router was put back: " — at the exact moment a household is
// being told the apply failed and the router was restored. The colon and the
// detail belong together or not at all.
test("a failed apply with no message does not end its sentence at a colon", async () => {
  const listeners = renderNoDraft();
  await screen.findByRole("heading", { name: "Change history" });
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "failed", index: 1, total: 1, outcome: "put-back" }) } as MessageEvent);
  });
  const sentence = await screen.findByText(/your router was put back/);
  expect(sentence.textContent).not.toMatch(/: ?$/);
  expect(sentence.textContent).toMatch(/put back\.$/);
  saysNoDetails();
});

// Safe mode puts a failed change back on the router's own clock, and the
// server waits for it before it says "aborted". Until then the line says the
// router is being put back, not that it was, there is nothing to dismiss, and
// the error waits for the end: nothing offers its Technical details.
// "aborted" then replaces it.
test("a failed change says it is putting the router back while it does", async () => {
  const listeners = renderNoDraft();
  await screen.findByRole("heading", { name: "Change history" });
  const message = "the router was not healthy after the change: internet route";
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "reverting", index: 0, total: 3, message }) } as MessageEvent);
  });
  expect(await screen.findByText("The change did not work. Putting your router back…")).toBeInTheDocument();
  const card = screen.getByRole("heading", { name: "Applying a change" }).closest(".aw-card") as HTMLElement;
  expect(within(card).queryByRole("button", { name: "Dismiss" })).not.toBeInTheDocument();
  saysNoDetails();
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "aborted", index: 0, total: 3, message, outcome: "put-back" }) } as MessageEvent);
  });
  expect(await screen.findByText("The change did not work, so your router was put back.")).toBeInTheDocument();
  saysOutcome(card, "The change did not work, so your router was put back.", message);
});

// saysOutcome checks the line a change's end reads as, in card: the outcome's
// sentence alone in the live region, and the error behind it in a closed
// "Technical details" directly after it, as the take-over shows its errors.
function saysOutcome(card: HTMLElement, sentence: string, detail: string) {
  const said = within(card).getByRole("status");
  expect(said.textContent).toBe(sentence);
  const details = said.nextElementSibling as HTMLDetailsElement;
  expect(details.tagName).toBe("DETAILS");
  expect(details.open).toBe(false);
  expect(within(details).getByText("Technical details").tagName).toBe("SUMMARY");
  expect(details).toHaveTextContent(detail);
}

const failedCheck = "the router was not healthy after the change: router answers (the router did not answer)";
const clock = (iso: string) => new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });

// A change's end says what is known of the router afterwards, by the outcome
// the server sends with it. Only a change safe mode was seen to put back says
// it was put back, and an end with no outcome says no more than that the
// change did not work. The scheduler guard's restore time is the household's
// own clock, also when keeping the change failed and the restore may still
// run.
test.each<[string, object, string]>([
  ["put back", { outcome: "put-back" }, "The change did not work, so your router was put back."],
  ["restarted", { outcome: "restarted" },
    "Your router restarted during the change, so it may have kept part of it. Try the change again to finish it."],
  ["unconfirmed", { outcome: "unconfirmed" },
    "The change did not work, and Amberwall could not confirm your router was put back."],
  ["scheduled", { outcome: "scheduled", restoreAt: "2026-11-08T21:30:00Z" },
    `The change did not work. Your router will put it back at ${clock("2026-11-08T21:30:00Z")} by restarting with the settings it had before.`],
  ["scheduled with no time", { outcome: "scheduled" },
    "The change did not work. Your router will put it back by restarting with the settings it had before."],
  ["unprotected", { outcome: "unprotected" },
    "The change did not work. It was made without protection, so your router keeps whatever part of it went through."],
  ["not started", { outcome: "not-started" }, "The change could not start, so nothing on your router was changed."],
  ["release failed", { outcome: "release-failed" },
    "The change passed its checks, but Amberwall could not finish keeping it, so your router may undo it by itself."],
  ["release failed with the restore still armed", { outcome: "release-failed", restoreAt: "2026-11-08T21:30:00Z" },
    "The change passed its checks, but Amberwall could not finish keeping it, so your router may put it back at " +
    `${clock("2026-11-08T21:30:00Z")} by restarting with the settings it had before.`],
  ["nothing sent", { outcome: "nothing-sent" }, "Nothing was sent; your router failed its health check."],
  ["with no outcome", {}, "The change did not work."],
])("a change that ended %s says only what is known of the router", async (_name, outcome, sentence) => {
  const listeners = renderNoDraft();
  await screen.findByRole("heading", { name: "Change history" });
  emitApply(listeners, { phase: "aborted", index: 0, total: 3, message: failedCheck, ...outcome });
  const card = (await screen.findByRole("heading", { name: "Applying a change" })).closest(".aw-card") as HTMLElement;
  saysOutcome(card, sentence, failedCheck);
});

// The server has its own sentence for some errors: the router was still
// putting a change back, or it showed a certificate Amberwall does not trust.
// The line says it after the outcome's sentence, in the open. The error is
// those same words, so nothing offers Technical details.
const stillHeld = "The router was still undoing a change that didn't go through, so Amberwall changed nothing. " +
  "Try again in a few minutes.";
const otherCertificate = "Amberwall was shown a different web certificate from the one it trusts for your router. " +
  "It will check with the router over its secure connection before sending anything more.";
test.each<[string, object, string, string]>([
  ["could not start while the router was still putting a change back", { phase: "failed", outcome: "not-started" },
    "The change could not start, so nothing on your router was changed.", stillHeld],
  ["was stopped by the router's certificate", { outcome: "put-back" },
    "The change did not work, so your router was put back.", otherCertificate],
])("a change that %s says the server's own words in the open", async (_name, end, sentence, words) => {
  const listeners = renderNoDraft();
  await screen.findByRole("heading", { name: "Change history" });
  emitApply(listeners, { phase: "aborted", index: 0, total: 3, message: words, words, ...end });
  const card = (await screen.findByRole("heading", { name: "Applying a change" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByRole("status").textContent).toBe(`${sentence} ${words}`);
  saysNoDetails();
});

// The router restarted during the pending change's own apply, so it may have
// kept part of it. The change stays waiting, and its review, read again from
// the router, shows what is still to do above the line that says so. The
// apply's warnings follow as a list, each error under its own Technical
// details.
test("after a restart, the pending change says it is what is still to do", async () => {
  const listeners = renderPendingChange();
  const card = (await screen.findByRole("heading", { name: "Pending change" })).closest(".aw-card") as HTMLElement;
  const warning = { words: "Amberwall could not release the change's protection cleanly.",
    detail: "closing the connection: broken pipe" };
  emitApply(listeners, { phase: "aborted", index: 1, total: 1, message: failedCheck, outcome: "restarted",
    warnings: [warning], draft: true });
  const sentence = "Your router restarted during the change, so it may have kept part of it. The pending change " +
    "above is what is still to do: apply it to finish the change. Discarding it leaves your router as the restart left it.";
  await waitFor(() => saysOutcome(card, sentence, failedCheck));
  const line = within(card).getByRole("status");
  const change = within(card).getByText(preview.lines[0].text);
  expect(change.compareDocumentPosition(line) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(within(card).getByRole("button", { name: "Apply this change" })).toBeInTheDocument();
  expect(within(card).getByRole("button", { name: "Discard this change" })).toBeInTheDocument();
  const item = within(card).getByText(warning.words).closest("li") as HTMLElement;
  expect(item.parentElement?.tagName).toBe("UL");
  expect(line.compareDocumentPosition(item) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  saysOnlyInDetails(item, warning.detail);
});

// After a restart that kept the whole change, the review read again from the
// router has nothing left to do: the card says so, and the line must say the
// router kept it rather than ask for the change again.
test("after a restart that kept the whole change, the pending change says the router kept it", async () => {
  const kept = { ...preview, opCount: 0, lines: [], ops: [], changes: [] };
  const listeners = renderPendingChange({}, [], [preview, kept]);
  const card = (await screen.findByRole("heading", { name: "Pending change" })).closest(".aw-card") as HTMLElement;
  emitApply(listeners, { phase: "aborted", index: 1, total: 1, message: failedCheck, outcome: "restarted", draft: true });
  const sentence = "Your router restarted during the change, but it kept the whole change.";
  await waitFor(() => saysOutcome(card, sentence, failedCheck));
  const line = within(card).getByRole("status");
  expect(line.textContent).not.toContain("apply it");
  expect(line.textContent).not.toContain("Discarding");
  expect(within(card).getByText("This change would not alter anything on your router.")).toBeInTheDocument();
});

// A restart in another change, with a pending change that alters nothing: the
// line must still ask for that other change to be tried again, not claim this
// one was kept. It passes before the fix too; the mutation proves it pins the
// pending-change term.
test("a restart in another change does not say a pending change that alters nothing was kept", async () => {
  const empty = { ...preview, opCount: 0, lines: [], ops: [], changes: [] };
  const listeners = renderPendingChange({}, [], [empty]);
  const card = (await screen.findByRole("heading", { name: "Pending change" })).closest(".aw-card") as HTMLElement;
  emitApply(listeners, { phase: "aborted", index: 1, total: 1, message: failedCheck, outcome: "restarted" });
  await waitFor(() => saysOutcome(card,
    "Your router restarted during the change, so it may have kept part of it. Try the change again to finish it.",
    failedCheck));
});

// A fix from the security check, or a pause, can run while a change waits for
// review, and the pending change's card shows its line too. Its events carry
// no draft, so a restart there asks for that change to be tried again, and
// does not point at the waiting one.
test("a fix from the security check that ends in a restart does not name the pending change", async () => {
  const listeners = renderPendingChange();
  const card = (await screen.findByRole("heading", { name: "Pending change" })).closest(".aw-card") as HTMLElement;
  emitApply(listeners, { phase: "aborted", index: 1, total: 1, message: failedCheck, outcome: "restarted" });
  await waitFor(() => saysOutcome(card,
    "Your router restarted during the change, so it may have kept part of it. Try the change again to finish it.",
    failedCheck));
});

// A change that worked can still have something to say: the router still
// differs from the configuration, say. Its warnings show as a list under the
// line, and they stay through the security check that follows every change
// that worked, until the household dismisses them.
test("a change's warnings show as a list and stay until dismissed", async () => {
  const listeners = renderNoDraft();
  await screen.findByRole("heading", { name: "Change history" });
  const warning = "Your router still differs from the configuration in 2 places.";
  emitApply(listeners, { phase: "done", index: 1, total: 1, warnings: [{ words: warning }] });
  const card = (await screen.findByRole("heading", { name: "Applying a change" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByRole("status").textContent).toBe("The change was applied and your router is healthy.");
  expect(within(card).getByText(warning).closest("li")?.parentElement?.tagName).toBe("UL");
  saysNoDetails();
  act(() => {
    listeners["audit"]?.({ data: JSON.stringify({ checkedAt: "2026-11-08T19:45:00Z", items: [] }) } as MessageEvent);
  });
  expect(within(card).getByText(warning)).toBeInTheDocument();
  await userEvent.click(within(card).getByRole("button", { name: "Dismiss" }));
  expect(screen.queryByText(warning)).not.toBeInTheDocument();
});

// A warning says its sentence in the open. The error behind it waits in a
// closed Technical details inside the warning's own row, and nowhere else.
test("a warning's error shows only under its Technical details", async () => {
  const listeners = renderNoDraft();
  await screen.findByRole("heading", { name: "Change history" });
  const warning = { words: "Amberwall could not add this change to the change history.",
    detail: "constraint failed: the disk is full (1811)" };
  emitApply(listeners, { phase: "done", index: 1, total: 1, warnings: [warning] });
  const card = (await screen.findByRole("heading", { name: "Applying a change" })).closest(".aw-card") as HTMLElement;
  const item = within(card).getByText(warning.words).closest("li") as HTMLElement;
  const details = within(item).getByText("Technical details").parentElement as HTMLDetailsElement;
  expect(details.tagName).toBe("DETAILS");
  expect(details.open).toBe(false);
  saysOnlyInDetails(card, warning.detail);
});

// The post-apply audit that follows every successful apply (manager_apply.go)
// auto-dismisses the card on its own, without waiting for a manual Dismiss.
test("the next audit event auto-dismisses the progress card", async () => {
  const listeners = renderNoDraft();
  await screen.findByRole("heading", { name: "Change history" });
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "done", index: 1, total: 1 }) } as MessageEvent);
  });
  expect(await screen.findByRole("heading", { name: "Applying a change" })).toBeInTheDocument();
  act(() => {
    listeners["audit"]?.({
      data: JSON.stringify({ checkedAt: "2026-09-05T00:00:00Z", pass: 17, warn: 0, fail: 0, items: [] }),
    } as MessageEvent);
  });
  await waitFor(() => expect(screen.queryByRole("heading", { name: "Applying a change" })).not.toBeInTheDocument());
});

test("clicking Dismiss removes the progress card", async () => {
  const listeners = renderNoDraft();
  await screen.findByRole("heading", { name: "Change history" });
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "done", index: 1, total: 1 }) } as MessageEvent);
  });
  const card = (await screen.findByRole("heading", { name: "Applying a change" })).closest(".aw-card") as HTMLElement;
  await userEvent.click(within(card).getByRole("button", { name: "Dismiss" }));
  expect(screen.queryByRole("heading", { name: "Applying a change" })).not.toBeInTheDocument();
});

// ── Fix round 3, ruling R49 ──────────────────────────────────────────────
//
// Round 2's onAudit reset `progress` unconditionally on the premise that an
// audit only ever runs after a successful apply. Wrong: Manager.Audit also
// runs from the daily scheduler, the wizard's step 9 and any client's own
// "Check now" — so an unrelated audit must never erase an aborted/failed
// apply's own sentence, which explains a draft manager_apply.go deliberately
// leaves in place (or, with no draft, a card the user has not dismissed yet).
// Only a `done` sentence is what a post-apply audit genuinely supersedes.

test("an aborted apply's sentence and Dismiss button survive an unrelated audit event", async () => {
  const listeners = renderNoDraft();
  await screen.findByRole("heading", { name: "Change history" });
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "aborted", index: 1, total: 1, message: "boom", outcome: "put-back" }) } as MessageEvent);
  });
  expect(await screen.findByText(/did not work, so your router was put back\./)).toBeInTheDocument();
  act(() => {
    listeners["audit"]?.({
      data: JSON.stringify({ checkedAt: "2026-09-05T00:00:00Z", pass: 17, warn: 0, fail: 0, items: [] }),
    } as MessageEvent);
  });
  expect(screen.getByText(/did not work, so your router was put back\./)).toBeInTheDocument();
  const card = screen.getByRole("heading", { name: "Applying a change" }).closest(".aw-card") as HTMLElement;
  expect(within(card).getByRole("button", { name: "Dismiss" })).toBeInTheDocument();
});

test("a failed apply's sentence survives an unrelated audit event while the draft is still pending", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) {
      listeners[name] = fn;
    }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(preview), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path) && init?.method !== "POST") return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  expect(await screen.findByRole("heading", { name: "Pending change" })).toBeInTheDocument();
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "failed", index: 1, total: 1, message: "boom", outcome: "put-back" }) } as MessageEvent);
  });
  expect(await screen.findByText(/did not work, so your router was put back\./)).toBeInTheDocument();
  act(() => {
    listeners["audit"]?.({
      data: JSON.stringify({ checkedAt: "2026-09-05T00:00:00Z", pass: 17, warn: 0, fail: 0, items: [] }),
    } as MessageEvent);
  });
  // manager_apply.go leaves a failed apply's draft in place, so the card
  // stays mounted (draftRoutes() keeps serving the same draft/preview
  // regardless) — the sentence must still read exactly as it did before.
  expect(screen.getByText(/did not work, so your router was put back\./)).toBeInTheDocument();
  expect(await screen.findByRole("heading", { name: "Pending change" })).toBeInTheDocument();
});

test("a protection change reads as a sentence in the history", () => {
  expect(sourceLabel("protect")).toBe("Protection settings changed");
  // And nothing prints a raw enum value.
  expect(sourceLabel("protect")).not.toContain("protect");
});

// D7 (finding 19): the two bedtime changes and the rule change all record
// the same source, and the history used to print the raw word for it.
test("a rule or bedtime change reads as a sentence in the history", () => {
  expect(sourceLabel("rules")).toBe("Rules or bedtime changed");
});

// Task 17 (M3b, spec §5): the list sync holds the same lock an apply does and
// reports the phase "lists" for exactly that span (internal/reconcile's
// HoldApply), emitting it on the very same "apply" SSE kind — so the line
// appears while the sync runs, with no draft and nothing for a household to
// click.
test("the lists phase says what is happening", async () => {
  const listeners = renderNoDraft();
  await screen.findByRole("heading", { name: "Change history" });
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "lists", index: 2, total: 7,
      message: "updating the router's lists" }) } as MessageEvent);
  });
  expect(await screen.findByText("Amberwall is updating the router's lists…")).toBeInTheDocument();
});

// When a list sync lets go of the apply lock, the server puts back the last
// apply's progress and sends it on the "apply" kind, marked restored. That is
// not a change ending: the page puts back what it showed before the sync's
// first "lists" event, and nothing else. renderPendingChange mounts Maintain
// over a pending change with a listener-capturing stream, and records every
// read, so a test can tell the screen read nothing again.
function renderPendingChange(routes: Record<string, unknown> = {}, gets: string[] = [],
  previews: unknown[] = [preview]) {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  let previewReads = 0;
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) { listeners[name] = fn; }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    // gets is every read the page makes: each GET, and the review's POST,
    // which reads the router and changes nothing.
    if (!init?.method || init.method === "GET" || u.includes("/draft/preview")) gets.push(u);
    if (u.includes("/draft/preview")) {
      const p = previews[Math.min(previewReads, previews.length - 1)];
      previewReads++;
      return new Response(JSON.stringify(p), { status: 200 });
    }
    for (const [path, value] of Object.entries(draftRoutes(routes))) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  return listeners;
}

function emitApply(listeners: Record<string, (ev: MessageEvent) => void>, p: object) {
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify(p) } as MessageEvent);
  });
}

const listsEvent = { phase: "lists", index: 1, total: 1, message: "updating the router's lists" };

test.each([
  ["a list sync's end after a change that worked shows no outcome", { phase: "done", index: 1, total: 1, restored: true }],
  ["a list sync's end after a change that failed does not say so again",
    { phase: "aborted", index: 1, total: 1, message: "the router refused an operation", restored: true }],
  ["a list sync's end on a fresh daemon leaves Apply enabled", { phase: "", index: 0, total: 0, restored: true }],
])("%s", async (_name, ended) => {
  const gets: string[] = [];
  const listeners = renderPendingChange({}, gets);
  const apply = await screen.findByRole("button", { name: "Apply this change" });
  expect(apply).not.toHaveAttribute("aria-disabled");
  emitApply(listeners, listsEvent);
  expect(await screen.findByText("Amberwall is updating the router's lists…")).toBeInTheDocument();
  expect(apply).toHaveAttribute("aria-disabled", "true");
  const read = gets.length;
  emitApply(listeners, ended);
  // The page showed no line before the sync, so it shows none now: no
  // outcome, and no error, from a change that ended before the sync began.
  expect(screen.queryByText("Amberwall is updating the router's lists…")).not.toBeInTheDocument();
  expect(screen.queryByText("The change was applied and your router is healthy.")).not.toBeInTheDocument();
  expect(screen.queryByText(/so your router was put back/)).not.toBeInTheDocument();
  expect(screen.queryByText(/the router refused an operation/)).not.toBeInTheDocument();
  expect(apply).not.toHaveAttribute("aria-disabled");
  expect(screen.getByRole("button", { name: "Discard this change" })).not.toHaveAttribute("aria-disabled");
  expect(screen.queryByRole("status")).not.toBeInTheDocument();
  expect(gets.slice(read)).toEqual([]);
});

// A sync of several lists reports a "lists" event per list. The outcome the
// page showed before the first is what comes back, and the second does not
// take its place. Once dismissed, it stays gone through the next sync.
test("a change's outcome comes back after a list sync", async () => {
  const listeners = renderNoDraft();
  await screen.findByRole("heading", { name: "Change history" });
  emitApply(listeners, { phase: "aborted", index: 1, total: 1, message: "boom", outcome: "put-back" });
  expect(await screen.findByText(/did not work, so your router was put back\./)).toBeInTheDocument();
  emitApply(listeners, { ...listsEvent, total: 2 });
  emitApply(listeners, { ...listsEvent, index: 2, total: 2 });
  expect(await screen.findByText("Amberwall is updating the router's lists…")).toBeInTheDocument();
  emitApply(listeners, { phase: "aborted", index: 1, total: 1, message: "boom", outcome: "put-back", restored: true });
  expect(await screen.findByText(/did not work, so your router was put back\./)).toBeInTheDocument();
  expect(screen.queryByText("Amberwall is updating the router's lists…")).not.toBeInTheDocument();
  const card = screen.getByRole("heading", { name: "Applying a change" }).closest(".aw-card") as HTMLElement;
  await userEvent.click(within(card).getByRole("button", { name: "Dismiss" }));
  emitApply(listeners, listsEvent);
  expect(await screen.findByText("Amberwall is updating the router's lists…")).toBeInTheDocument();
  emitApply(listeners, { phase: "aborted", index: 1, total: 1, message: "boom", outcome: "put-back", restored: true });
  await waitFor(() => expect(screen.queryByRole("heading", { name: "Applying a change" })).not.toBeInTheDocument());
  expect(screen.queryByText(/boom/)).not.toBeInTheDocument();
});

// A page opened while a sync runs catches up on its line and holds Apply. It
// showed nothing before the sync, so the sync's end puts back no line, as a
// reload then would, whether or not another list was still to go.
test.each([
  ["at its last list", []],
  ["with another list to go", [{ ...listsEvent, index: 2, total: 2 }]],
])("a page opened during a list sync is ready to apply when it ends, %s", async (_name, more) => {
  const listeners = renderPendingChange({ "/apply/current": { running: true, startedAt: "", version: 0,
    progress: { ...listsEvent, total: 2 } } });
  const apply = await screen.findByRole("button", { name: "Apply this change" });
  expect(await screen.findByText("Amberwall is updating the router's lists…")).toBeInTheDocument();
  expect(apply).toHaveAttribute("aria-disabled", "true");
  for (const p of more) emitApply(listeners, p);
  emitApply(listeners, { phase: "done", index: 3, total: 3, restored: true });
  expect(screen.queryByText("Amberwall is updating the router's lists…")).not.toBeInTheDocument();
  expect(screen.queryByText("The change was applied and your router is healthy.")).not.toBeInTheDocument();
  expect(apply).not.toHaveAttribute("aria-disabled");
});

// A fix the audit card started waits for its own apply's end, which the page
// passes on to the card. A sync's end is not that end: the card still says
// the fix is under way, and says no failure.
test("a list sync's end is not a fix's end", async () => {
  const report = { checkedAt: "2026-09-04T10:00:00Z", pass: 0, warn: 1, fail: 0, notChecked: 0, items: [
    { id: "syslog-arriving", title: "The router is telling Amberwall what it is doing", level: "warn",
      reason: "nothing has arrived in 30 hours", fixKind: "maintenance" }] };
  const listeners = renderPendingChange({ "/audit/fix/": { kind: "maintenance", started: true }, "/audit": report });
  const row = (await screen.findByText(/nothing has arrived in 30 hours/)).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Fix this" }));
  expect(await screen.findByText(/Amberwall is fixing this now/)).toBeInTheDocument();
  emitApply(listeners, listsEvent);
  emitApply(listeners, { phase: "aborted", index: 1, total: 1, message: "the router refused an operation", restored: true });
  expect(screen.getByText(/Amberwall is fixing this now/)).toBeInTheDocument();
  expect(screen.queryByText(/The fix did not work/)).not.toBeInTheDocument();
});

// The page passes a failed apply's own sentence to the audit card with its
// error, so a fix that could not start says why on its row, in the open.
test("a fix that fails says the server's own words on its row", async () => {
  const report = { checkedAt: "2026-09-04T10:00:00Z", pass: 0, warn: 1, fail: 0, notChecked: 0, items: [
    { id: "syslog-arriving", title: "The router is telling Amberwall what it is doing", level: "warn",
      reason: "nothing has arrived in 30 hours", fixKind: "maintenance" }] };
  const listeners = renderPendingChange({ "/audit/fix/": { kind: "maintenance", started: true }, "/audit": report });
  const row = (await screen.findByText(/nothing has arrived in 30 hours/)).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Fix this" }));
  expect(await screen.findByText(/Amberwall is fixing this now/)).toBeInTheDocument();
  emitApply(listeners, { phase: "failed", index: 0, total: 1, message: stillHeld, words: stillHeld, outcome: "not-started" });
  expect((await within(row).findByRole("alert")).textContent).toBe(`The fix did not work. ${stillHeld}`);
  expect(within(row).queryByText("Technical details")).not.toBeInTheDocument();
});

// A sync can start the moment a change or another sync ends: one that waited
// for a change runs as the change finishes, and one asked for while a sync
// runs follows it straight away. Both events can reach the page before it
// renders, and what that end showed still comes back when the sync ends.
const boom = { phase: "aborted", index: 1, total: 1, message: "boom", outcome: "put-back" };
test.each<[string, object[], object]>([
  ["a change", [], boom],
  ["another sync", [boom, listsEvent], { ...boom, restored: true }],
])("a sync that starts the moment %s ends puts back what that end showed", async (_name, before, ending) => {
  const listeners = renderNoDraft();
  await screen.findByRole("heading", { name: "Change history" });
  for (const p of before) emitApply(listeners, p);
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify(ending) } as MessageEvent);
    listeners["apply"]?.({ data: JSON.stringify(listsEvent) } as MessageEvent);
  });
  expect(await screen.findByText("Amberwall is updating the router's lists…")).toBeInTheDocument();
  emitApply(listeners, { ...boom, restored: true });
  expect(await screen.findByText(/did not work, so your router was put back\./)).toBeInTheDocument();
  expect(screen.queryByText("Amberwall is updating the router's lists…")).not.toBeInTheDocument();
});

// After a change that worked, the server sends the change's "done" twice
// (Apply's, then the manager's), then the audit, and a sync that waited for
// the change starts at once: its first "lists" event can reach the page
// before it renders. The audit cleared the change's line, so the sync's end
// puts back none.
test("a sync that starts as the audit after a change arrives puts back no line", async () => {
  const listeners = renderNoDraft();
  await screen.findByRole("heading", { name: "Change history" });
  emitApply(listeners, { phase: "done", index: 1, total: 1 });
  emitApply(listeners, { phase: "done", index: 1, total: 1 });
  expect(await screen.findByText("The change was applied and your router is healthy.")).toBeInTheDocument();
  act(() => {
    listeners["audit"]?.({ data: JSON.stringify({ checkedAt: "2026-09-22T00:00:00Z", items: [] }) } as MessageEvent);
    listeners["apply"]?.({ data: JSON.stringify(listsEvent) } as MessageEvent);
  });
  expect(await screen.findByText("Amberwall is updating the router's lists…")).toBeInTheDocument();
  emitApply(listeners, { phase: "done", index: 1, total: 1, restored: true });
  expect(screen.queryByText("Amberwall is updating the router's lists…")).not.toBeInTheDocument();
  expect(screen.queryByText("The change was applied and your router is healthy.")).not.toBeInTheDocument();
});

// A sync's end can reach the page with no start before it: the sync could
// not reach the router, or the page's connection missed its first event. It
// clears only a sync's line, so a change's outcome stays, and a sync that
// starts before the page renders still puts that outcome back.
test("a sync's end with no start seen leaves a change's outcome", async () => {
  const listeners = renderNoDraft();
  await screen.findByRole("heading", { name: "Change history" });
  emitApply(listeners, boom);
  expect(await screen.findByText(/did not work, so your router was put back\./)).toBeInTheDocument();
  emitApply(listeners, { ...boom, restored: true });
  expect(screen.queryByText(/did not work, so your router was put back\./), "an end with no start seen")
    .toBeInTheDocument();
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ ...boom, restored: true }) } as MessageEvent);
    listeners["apply"]?.({ data: JSON.stringify(listsEvent) } as MessageEvent);
  });
  expect(await screen.findByText("Amberwall is updating the router's lists…")).toBeInTheDocument();
  emitApply(listeners, { ...boom, restored: true });
  expect(screen.queryByText(/did not work, so your router was put back\./), "a sync that started at once")
    .toBeInTheDocument();
  expect(screen.queryByText("Amberwall is updating the router's lists…")).not.toBeInTheDocument();
});

// ── Task 6: pauses and resumes are hidden until asked for ───────────────────

// pauseVersion is what a pause records: its own source, its own household
// sentence, and every other field a version has — because it IS a version
// (StartInstant records the changed document), which is why it can be rolled
// back to once it is shown.
const pauseVersion = { ...version, id: 2, current: false, source: "pause",
  summary: ["paused Kids iPad"] };

// resumeVersion is the other half of the pair decision 1 hides — the row a
// household sees at the top of the history the moment a resume stops being the
// current version. Its summary deliberately says "resumed" rather than the
// bare source token, so a row that fell back to printing `source` is caught by
// the assertion below and not by its own summary text.
const resumeVersion = { ...version, id: 3, current: false, source: "resume",
  summary: ["resumed kids-ipad"] };

// overridesFetch answers /versions two ways and records what was asked for, so
// a test can prove the screen asked the server rather than fetching everything
// and hiding half of it.
function overridesFetch(asked: string[]) {
  return vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/versions")) {
      asked.push(u);
      const all = u.includes("overrides=include");
      return new Response(JSON.stringify(all ? [resumeVersion, pauseVersion, version] : [version]), { status: 200 });
    }
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  });
}

// Decision 1 (2026-09-17): a week of school-night pauses is fourteen versions
// burying real configuration changes, so they are left out by default with a
// way to show them — and an override shown is a whole row, rollback and all.
test("pauses and resumes are hidden until the household asks for them", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const asked: string[] = [];
  vi.stubGlobal("fetch", overridesFetch(asked));
  render(<Maintain />);
  expect(await screen.findByRole("heading", { name: "Change history" })).toBeInTheDocument();
  expect(screen.getByText("Pauses and resumes are hidden.")).toBeInTheDocument();
  expect(screen.queryByText("paused Kids iPad")).not.toBeInTheDocument();
  // The screen ASKS for the shorter list; it does not fetch everything and
  // render half of it.
  expect(asked[0]).not.toContain("overrides=include");

  await userEvent.click(screen.getByRole("button", { name: "Show pauses and resumes" }));
  expect(await screen.findByText("paused Kids iPad")).toBeInTheDocument();
  expect(asked[asked.length - 1]).toContain("overrides=include");
  // Rollback stays correct: the rows that appeared are real versions and are
  // still selectable, and each source reads as a sentence, never the raw enum.
  // Scoped to the history card the same way the diff test above scopes its own
  // listitem lookup, so no other list on the page can satisfy it.
  const card = screen.getByRole("heading", { name: "Change history" }).closest(".aw-card") as HTMLElement;
  const rows = within(card).getAllByRole("listitem");
  expect(within(rows[0]).getByRole("button", { name: "Undo back to this" })).toBeInTheDocument();
  expect(within(rows[0]).getByText("A pause ended")).toBeInTheDocument();
  expect(within(rows[1]).getByRole("button", { name: "Undo back to this" })).toBeInTheDocument();
  expect(within(rows[1]).getByText("Something was paused")).toBeInTheDocument();
  // …and neither row prints the raw enum either. Each check is an element's
  // OWN text, never the row's concatenated textContent: adjacent elements glue
  // together there, so a stray "resume" after the label reads as
  // "A pause endedresume" — no word boundary for a /\bresume\b/ scan, and a
  // real raw token would go unseen. The two summaries say "resumed"/"paused",
  // which match neither form.
  expect(within(rows[0]).queryByText("resume")).not.toBeInTheDocument();
  expect(within(rows[1]).queryByText("pause")).not.toBeInTheDocument();
});

// The stream effect is mount-only (it must not tear down and reopen on every
// state change), so it can only ever call the reload it captured at mount. If
// that reload reads the choice out of its own closure, the next versions event
// silently re-hides what the household just asked to see.
test("a versions event does not put the pauses back out of sight", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) {
      listeners[name] = fn;
    }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  const asked: string[] = [];
  vi.stubGlobal("fetch", overridesFetch(asked));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Show pauses and resumes" }));
  expect(await screen.findByText("paused Kids iPad")).toBeInTheDocument();
  await act(async () => {
    listeners["versions"]?.({ data: "{}" } as MessageEvent);
  });
  expect(await screen.findByText("paused Kids iPad")).toBeInTheDocument();
  expect(asked[asked.length - 1]).toContain("overrides=include");
});

// The filter must not be able to answer "is this router managed?", which the
// screen reads off this list's length. The route never hides the CURRENT
// version, whatever its source, so a router whose last action was a pause
// still has a history — and still has its "Current" mark.
test("a router whose newest version is a pause is still managed", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const currentPause = { ...pauseVersion, id: 5, current: true };
  vi.stubGlobal("fetch", mockFetch({ "/versions": [currentPause] }));
  render(<Maintain />);
  expect(await screen.findByRole("heading", { name: "Change history" })).toBeInTheDocument();
  expect(screen.queryByText("Amberwall is not managing this router's configuration yet."))
    .not.toBeInTheDocument();
  const row = await screen.findByRole("listitem");
  expect(within(row).getByText("Current")).toBeInTheDocument();
});

// ── B3: a failed version load is not "unmanaged" ────────────────────────────

// An empty versions array is what `managed` is computed from, so a load that
// FAILS must never land there: a network blip would otherwise have this
// screen tell the household Amberwall is not managing the router it is
// managing, and offer to adopt it a second time. A failed load says so
// instead, with the same way out every other screen gives. The falsehood is
// the defect, so its absence is asserted in the document, not inferred from
// the error's presence.
test("a failed version load does not claim the router is unmanaged", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/versions")) {
      return new Response(JSON.stringify({ error: "the version history could not be read" }), { status: 500 });
    }
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  render(<Maintain />);
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("the version history could not be read");
  expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
  expect(screen.queryByText("Amberwall is not managing this router's configuration yet."))
    .not.toBeInTheDocument();
});

// Launch-safety spec O1: managed is the router's answer now, so a failed read
// of the router is not "unmanaged" either. The gate says the failure, with
// Try again, which reads the router again, and not the history it has.
test("a failed read of the router does not claim it is unmanaged", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const router = vi.spyOn(api, "router").mockRejectedValue(new ApiError(500, "the router's details could not be read"));
  vi.stubGlobal("fetch", mockFetch({ "/versions": [version] }));
  render(<Maintain />);
  expect(await screen.findByText("the router's details could not be read")).toHaveAttribute("role", "alert");
  expect(screen.queryByText("Amberwall is not managing this router's configuration yet."))
    .not.toBeInTheDocument();
  router.mockResolvedValue(managedRouter);
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("heading", { name: "Change history" })).toBeInTheDocument();
  expect(vi.mocked(fetch).mock.calls.filter(([u]) => String(u).includes("/versions"))).toHaveLength(1);
});

// The gate's Try again reads again whichever read failed: here the history,
// with the router read fine, which it does not read again.
test("Try again after a failed version load reads the history again, and not the router", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const router = vi.spyOn(api, "router").mockResolvedValue(managedRouter);
  router.mockClear();
  let versionsFail = true;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/versions")) {
      return versionsFail
        ? new Response(JSON.stringify({ error: "the version history could not be read" }), { status: 500 })
        : new Response(JSON.stringify([version]), { status: 200 });
    }
    if (String(url).includes("/intent/attention")) return new Response(JSON.stringify({ problems: [] }), { status: 200 });
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  render(<Maintain />);
  expect(await screen.findByText("the version history could not be read")).toHaveAttribute("role", "alert");
  versionsFail = false;
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("heading", { name: "Change history" })).toBeInTheDocument();
  expect(router).toHaveBeenCalledTimes(1);
});

// ── Fix round 1: a failed reload has somewhere to be seen ──────────────────

// versionsErr had five write sites and one render location: only the mount
// reload can run while versions is still null, so a toggleOverrides or
// SSE-triggered reload that failed rendered its message nowhere. The shared
// err fixes that — and this test pins BOTH halves of the contract: the
// failure is announced, and the history the household was looking at is
// still on screen. The second half is what stops the obvious "fix" of
// hoisting LoadFailed above the gate, which would wipe a working screen
// exactly the way B4 did.
test("a failed Show-pauses reload says so and keeps the history", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  // The mount reads succeed; only the history reload fails — this test's
  // scenario is that one failure, and F11 makes every read's failure speak,
  // so the others must answer well for the sentence to be attributable.
  let versionReads = 0;
  const auditBody = { checkedAt: "2026-09-04T10:00:00Z", pass: 14, warn: 2, fail: 1, items: [] };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/audit")) return new Response(JSON.stringify(auditBody), { status: 200 });
    if (u.includes("/drift")) return new Response(JSON.stringify(driftReport()), { status: 200 });
    if (u.includes("/intent/attention")) return new Response(JSON.stringify({ problems: [] }), { status: 200 });
    versionReads++;
    if (versionReads === 1) return new Response(JSON.stringify([version]), { status: 200 });
    return new Response(JSON.stringify({ error: "the version history could not be re-read" }), { status: 500 });
  }));
  render(<Maintain />);
  await screen.findByRole("heading", { name: "Change history" });
  await userEvent.click(screen.getByRole("button", { name: "Show pauses and resumes" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("the version history could not be re-read");
  // The screen it was already showing survives: the history is still there.
  expect(screen.getByRole("heading", { name: "Change history" })).toBeInTheDocument();
  expect(screen.getByRole("listitem")).toBeInTheDocument();
  // A reload failure has nothing to "try again" — and hoisting LoadFailed
  // above the gate would put that button here.
  expect(screen.queryByRole("button", { name: "Try again" })).not.toBeInTheDocument();
});

// §4.1: the shell's app-bar title is the page's h1, so this screen renders
// none of its own — and every heading it does render is a card's h2. No axe
// sweep catches a duplicate (page-has-heading-one only checks that at least
// one h1 exists), so each screen pins its own absence here.
test("maintain renders no h1 of its own; its cards start at h2", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", mockMaintainFetch({ "/versions": [version], "/drift": driftReport() }));
  render(<Maintain />);
  await screen.findByRole("heading", { name: "Change history" });
  expect(screen.queryAllByRole("heading", { level: 1 })).toEqual([]);
  for (const h of screen.getAllByRole("heading")) expect(h.tagName).toBe("H2");
});

// ── Wave B2: every outcome lands where the household is looking ────────────

// §1: the apply request failing synchronously is an outcome the household
// must read first — the error takes the focus, in the pending card, keyed
// per failure. Unfixed, the sentence announced (role=alert) but the focus
// stayed on the Apply button.
test("an apply that fails says so where the household is, keyed per failure", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/draft/apply")) {
      return new Response(JSON.stringify({ error: "the router did not answer" }), { status: 500 });
    }
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(preview), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Apply this change" }));
  const card = screen.getByRole("heading", { name: "Pending change" }).closest(".aw-card") as HTMLElement;
  const err = await within(card).findByText("the router did not answer");
  await waitFor(() => expect(document.activeElement).toBe(err));
  // The second failure is a new event: the error takes the focus again.
  await userEvent.click(screen.getByRole("button", { name: "Apply this change" }));
  const err2 = await within(card).findByText("the router did not answer");
  await waitFor(() => expect(document.activeElement).toBe(err2));
});

// §1: a repeated attempt is a new event. After a terminal failed phase the
// progress line is still mounted (the failure's own sentence is the
// household's reading position), so a retry that only REPLACED the line's
// content never re-claimed the focus — the line is keyed per apply attempt
// this client starts.
test("a retry after a failed apply lands on the new attempt's progress line", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class RetryES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) { listeners[name] = fn; }
  }
  vi.stubGlobal("EventSource", RetryES as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/draft/apply")) {
      return new Response(JSON.stringify({ started: true }), { status: 202 });
    }
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(preview), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Apply this change" }));
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "failed", index: 1, total: 1, message: "the router refused the change" }) } as MessageEvent);
  });
  await screen.findByText(/The change did not work/);
  // The retry: a new attempt this client started. Its line takes the focus
  // the way the first attempt's did.
  await userEvent.click(screen.getByRole("button", { name: "Apply this change" }));
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "op", index: 1, total: 1 }) } as MessageEvent);
  });
  const line = await screen.findByText("Change 1 of 1");
  await waitFor(() => expect(document.activeElement).toBe(line));
});

// §1: the standalone card's line holds the focus while it shows (the own
// apply's landing). When the card LEAVES while holding focus — the audit
// clearing a done line — the security card's heading, which takes its place
// on screen, is where the household's place goes.
test("the standalone apply card leaving under the focus lands on the security card's heading", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class LeaveES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) { listeners[name] = fn; }
  }
  vi.stubGlobal("EventSource", LeaveES as unknown as typeof EventSource);
  let haveDraft = true;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/draft/apply")) {
      return new Response(JSON.stringify({ started: true }), { status: 202 });
    }
    if (init?.method === "POST" && u.includes("/audit/check")) return new Response(JSON.stringify(driftReport()), { status: 200 });
    if (u.includes("/draft/preview")) return haveDraft ? new Response(JSON.stringify(preview), { status: 200 }) : new Response("{}", { status: 404 });
    if (u.includes("/draft")) return haveDraft ? new Response(JSON.stringify(draftRoutes()["/draft"]), { status: 200 }) : new Response("{}", { status: 404 });
    if (u.includes("/audit")) return new Response(JSON.stringify(driftReport()), { status: 200 });
    if (u.includes("/versions")) return new Response(JSON.stringify([version]), { status: 200 });
    if (u.includes("/apply/current")) return new Response(JSON.stringify({ running: false, startedAt: "", version: 0, progress: { phase: "", index: 0, total: 0 } }), { status: 200 });
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Apply this change" }));
  haveDraft = false;
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "done", index: 1, total: 1 }) } as MessageEvent);
  });
  // The terminal event's draft reload unmounts the pending card; the
  // standalone card's line is the household's own outcome and takes the
  // focus (the B1 fix-round-2 pin, re-asserted here as the setup's anchor).
  // The pending card's own line is a DIFFERENT node that unmounted with the
  // card — query inside the card that actually shows.
  await screen.findByRole("heading", { name: "Applying a change" });
  const standaloneCard = screen.getByRole("heading", { name: "Applying a change" }).closest(".aw-card") as HTMLElement;
  const line = await within(standaloneCard).findByText("The change was applied and your router is healthy.");
  await waitFor(() => expect(document.activeElement).toBe(line));
  // The daily scheduler's audit — here, a plain audit event — clears a done
  // line. The card leaves UNDER the focus, so the focus moves with it: to
  // the security card's heading, which takes the leaving card's place.
  act(() => {
    listeners["audit"]?.({ data: JSON.stringify(driftReport()) } as MessageEvent);
  });
  await waitFor(() => expect(screen.queryByRole("heading", { name: "Applying a change" })).not.toBeInTheDocument());
  const security = screen.getByRole("heading", { name: "Is my router secure?" });
  expect(security).toHaveFocus();
});

// The other half of the same hand-off, pinned so the hand-off cannot be
// flattened: an audit that arrives while the household is LOOKING ELSEWHERE
// — the scheduler's daily run, any client's Check now — must never move the
// focus. This passed before and after the fix; it is what the flag is for.
test("an audit clearing the standalone card from afar leaves the household's focus alone", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class AfarES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) { listeners[name] = fn; }
  }
  vi.stubGlobal("EventSource", AfarES as unknown as typeof EventSource);
  let haveDraft = true;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/draft/apply")) {
      return new Response(JSON.stringify({ started: true }), { status: 202 });
    }
    if (u.includes("/draft/preview")) return haveDraft ? new Response(JSON.stringify(preview), { status: 200 }) : new Response("{}", { status: 404 });
    if (u.includes("/draft")) return haveDraft ? new Response(JSON.stringify(draftRoutes()["/draft"]), { status: 200 }) : new Response("{}", { status: 404 });
    if (u.includes("/audit")) return new Response(JSON.stringify(driftReport()), { status: 200 });
    if (u.includes("/versions")) return new Response(JSON.stringify([version]), { status: 200 });
    if (u.includes("/apply/current")) return new Response(JSON.stringify({ running: false, startedAt: "", version: 0, progress: { phase: "", index: 0, total: 0 } }), { status: 200 });
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Apply this change" }));
  haveDraft = false;
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "done", index: 1, total: 1 }) } as MessageEvent);
  });
  await screen.findByText("The change was applied and your router is healthy.");
  // The household reads the security card instead: Check now takes the focus
  // and survives its own action. Maintain has two "Check now" buttons — this
  // is the security card's own.
  const securityCard = screen.getByRole("heading", { name: "Is my router secure?" }).closest(".card") as HTMLElement;
  const check = within(securityCard).getByRole("button", { name: "Check now" });
  await userEvent.click(check);
  await waitFor(() => expect(check).toHaveFocus());
  act(() => {
    listeners["audit"]?.({ data: JSON.stringify(driftReport()) } as MessageEvent);
  });
  await waitFor(() => expect(screen.queryByRole("heading", { name: "Applying a change" })).not.toBeInTheDocument());
  expect(check, "the scheduler's audit never moves the focus").toBe(document.activeElement);
});

// The Dismiss path of the same hand-off: the card leaves while its own
// Dismiss button holds the focus.
test("dismissing the standalone apply card lands on the security card's heading", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class DismissES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) { listeners[name] = fn; }
  }
  vi.stubGlobal("EventSource", DismissES as unknown as typeof EventSource);
  let haveDraft = true;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/draft/apply")) {
      return new Response(JSON.stringify({ started: true }), { status: 202 });
    }
    if (u.includes("/draft/preview")) return haveDraft ? new Response(JSON.stringify(preview), { status: 200 }) : new Response("{}", { status: 404 });
    if (u.includes("/draft")) return haveDraft ? new Response(JSON.stringify(draftRoutes()["/draft"]), { status: 200 }) : new Response("{}", { status: 404 });
    if (u.includes("/audit")) return new Response(JSON.stringify(driftReport()), { status: 200 });
    if (u.includes("/versions")) return new Response(JSON.stringify([version]), { status: 200 });
    if (u.includes("/apply/current")) return new Response(JSON.stringify({ running: false, startedAt: "", version: 0, progress: { phase: "", index: 0, total: 0 } }), { status: 200 });
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Apply this change" }));
  haveDraft = false;
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "failed", index: 1, total: 1, message: "the router refused" }) } as MessageEvent);
  });
  await screen.findByText(/The change did not work/);
  await userEvent.click(screen.getByRole("button", { name: "Dismiss" }));
  await waitFor(() => expect(screen.queryByRole("heading", { name: "Applying a change" })).not.toBeInTheDocument());
  expect(screen.getByRole("heading", { name: "Is my router secure?" })).toHaveFocus();
});

// §1: Discard succeeds, the pending card unmounts, and the outcome sentence
// stands where the card was — verbatim, and keyed per discard.
test("a successful discard says so where the card was and takes the focus", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  let discarded = false;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "DELETE" && u.includes("/draft")) { discarded = true; return new Response(null, { status: 204 }); }
    if (discarded && (u.includes("/draft") )) return new Response("{}", { status: 404 });
    if (u.includes("/draft/preview") && !discarded) return new Response(JSON.stringify(preview), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Discard this change" }));
  // Through the house dialog (Wave B3 §3): B2's after-success destination
  // must still land with the dialog in front of the card.
  await userEvent.click(await screen.findByRole("button", { name: "Discard it" }));
  const said = await screen.findByText("The change was discarded. Nothing was sent to your router.");
  await waitFor(() => expect(document.activeElement).toBe(said));
  expect(screen.queryByRole("heading", { name: "Pending change" })).not.toBeInTheDocument();
});

// §1: the drift-ignore form's Cancel hands the focus back to that item's
// "Ignore this" — the opener the form replaced.
test("the drift-ignore form's Cancel hands focus back to that item's Ignore this", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const item = { menu: "/ip/firewall/filter", kind: "untagged", fingerprint: "abc", ignored: false, summary: "Someone added a protection rule" };
  vi.stubGlobal("fetch", mockMaintainFetch({ "/versions": [version], "/drift": driftReport({ items: [item] }) }));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Changes made outside Amberwall" })).closest(".aw-card") as HTMLElement;
  await userEvent.click(within(card).getByRole("button", { name: "Ignore this" }));
  await within(card).findByText("Why should Amberwall leave this alone?");
  await userEvent.click(within(card).getByRole("button", { name: "Cancel" }));
  expect(within(card).getByRole("button", { name: "Ignore this" })).toHaveFocus();
});

// §1 + §2: a successful Ignore — and Stop ignoring — are outcomes the
// household must read: keyed sentences in the drift card, each taking the
// focus, because the control that asked unmounted with the row's own
// re-render.
test("a successful Ignore says the leave-alone sentence in the drift card and takes the focus", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const item = { menu: "/ip/firewall/filter", kind: "untagged", fingerprint: "abc", ignored: false, summary: "Someone added a protection rule" };
  vi.stubGlobal("fetch", mockMaintainFetch(
    { "/versions": [version], "/drift": driftReport({ items: [item] }) },
    { onPost: (url) => { if (url.includes("/drift/ignore")) return { id: 1 }; return {}; } },
  ));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Changes made outside Amberwall" })).closest(".aw-card") as HTMLElement;
  await userEvent.click(within(card).getByRole("button", { name: "Ignore this" }));
  await userEvent.type(within(card).getByLabelText("Why Amberwall should leave this alone"), "my VPN box needs it");
  await userEvent.click(within(card).getByRole("button", { name: "Ignore it" }));
  const said = await within(card).findByText("Amberwall will leave this alone: Someone added a protection rule.");
  await waitFor(() => expect(document.activeElement).toBe(said));
});

test("Stop ignoring says the point-it-out sentence in the drift card and takes the focus", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const item = { menu: "/ip/service", kind: "changed", name: "telnet", fingerprint: "e2e-drift-2", ignored: true, summary: "router service 'telnet' was edited outside Amberwall" };
  const ignore = { id: 7, menu: "/ip/service", fingerprint: "e2e-drift-2" };
  vi.stubGlobal("fetch", mockMaintainFetch(
    { "/versions": [version], "/drift": driftReport({ items: [item], ignores: [ignore] }) },
    { onPost: (url) => { if (url.includes("/drift/ignore/7")) return null; return {}; } },
  ));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Changes made outside Amberwall" })).closest(".aw-card") as HTMLElement;
  await userEvent.click(within(card).getByRole("button", { name: "Stop ignoring" }));
  const said = await within(card).findByText("Amberwall will point this out again: router service 'telnet' was edited outside Amberwall.");
  await waitFor(() => expect(document.activeElement).toBe(said));
});

// §2: the history row's own failures are announced where the row is.
test("a version diff failure and a failed rollback carry role=alert", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    const method = init?.method ?? "GET";
    if (method === "POST" && u.includes("/rollback")) return new Response(JSON.stringify({ error: "the router did not answer" }), { status: 500 });
    if (u.includes("/versions/2/diff")) return new Response(JSON.stringify({ error: "the router did not answer" }), { status: 500 });
    if (u.includes("/versions")) return new Response(JSON.stringify([{ ...version, id: 2, current: false }, version]), { status: 200 });
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  render(<Maintain />);
  const rows = await screen.findAllByRole("listitem");
  const earlier = rows[0];
  await userEvent.click(within(earlier).getByRole("button", { name: "What changed?" }));
  const diffErr = await within(earlier).findByText("the router did not answer");
  expect(diffErr).toHaveAttribute("role", "alert");
  await userEvent.click(within(earlier).getByRole("button", { name: "Undo back to this" }));
  // The diff error stays open beside the rollback error — both are the row's
  // own failures, so both carry role=alert.
  const errs = await within(earlier).findAllByText("the router did not answer");
  expect(errs.length).toBeGreaterThanOrEqual(2);
  for (const e of errs) expect(e).toHaveAttribute("role", "alert");
});

// --- Wave C (F11): a failed read must never read as emptiness --------------

// A failed drift read used to park null, and the card answered "Last checked
// never." over an empty list — on the one card whose emptiness reads as "the
// router matches", a sentence a dead read has no right to say.
test("a failed drift read says so in the drift card, never 'Last checked never.'", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  let failDrift = true;
  const fetchMock = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.includes("/drift") && init?.method !== "POST") {
      if (failDrift) return new Response(JSON.stringify({ error: "the router could not be reached" }), { status: 500 });
      return new Response(JSON.stringify(driftReport()), { status: 200 });
    }
    return mockMaintainFetch({ "/versions": [version] })(url, init);
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Changes made outside Amberwall" })).closest(".aw-card") as HTMLElement;
  expect(await within(card).findByRole("alert")).toHaveTextContent("the router could not be reached");
  expect(within(card).queryByText(/Last checked/)).toBeNull();
  expect(within(card).queryByText("Matches")).toBeNull();
  failDrift = false;
  await userEvent.click(within(card).getByRole("button", { name: "Try again" }));
  expect(await within(card).findByText("Matches")).toBeInTheDocument();
  expect(within(card).queryByRole("alert")).toBeNull();
});

// A failed audit read used to park null, and the security card answered
// "Amberwall has not checked your router yet." — false whenever a check had
// really run. The card says the failure instead.
test("a failed audit read says so in the security card, never 'has not checked your router yet.'", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  let failAudit = true;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.includes("/audit") && init?.method !== "POST") {
      if (failAudit) return new Response(JSON.stringify({ error: "the router could not be reached" }), { status: 500 });
      return new Response(JSON.stringify({
        checkedAt: "2026-09-04T10:00:00Z", pass: 14, warn: 2, fail: 1, items: [],
      }), { status: 200 });
    }
    return mockMaintainFetch({ "/versions": [version] })(url, init);
  }));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Is my router secure?" })).closest(".card") as HTMLElement;
  expect(await within(card).findByRole("alert")).toHaveTextContent("the router could not be reached");
  expect(within(card).queryByText("Amberwall has not checked your router yet.")).toBeNull();
  failAudit = false;
  await userEvent.click(within(card).getByRole("button", { name: "Try again" }));
  expect(await within(card).findByText("1 needs fixing, 2 worth fixing, 14 fine")).toBeInTheDocument();
});

// ── M5b: earlier changes that never reached the router ──────────────────

// The fixtures are the server's own JSON, dumped from a throwaway Go test
// during M5b Task 21: a drift check, then Finish, on the router the
// reconcile tests build for Finish (a version an older Amberwall saved, a
// rule added in WinBox and one edited by hand). The draft's intent is cut
// short and the preview's drift list left empty: the screen reads neither.
const leftovers = [
  { menu: "/ip/firewall/filter", ref: "aw:fw:in:established", op: "set",
    sentence: "Change allow replies to the router rule: connection-state → established,related,untracked" },
  { menu: "/ip/firewall/filter", ref: "aw:fw:in:drop", op: "set",
    sentence: "Change block unwanted Internet traffic rule: turn on" },
  { menu: "/ip/firewall/filter", ref: "aw:rule:no-tiktok-kids", op: "set",
    sentence: "Change protection rule 'No TikTok for kids': time → at any time" },
];
const finishDraft = { at: "2026-09-03T12:00:00Z", user: "ajay", source: "finish", baseVersion: 2, intent: "schemaVersion: 2\n" };
const finishPreview = {
  opCount: 4,
  lines: [
    { text: "Change allow replies to the router rule: connection-state → established,related,untracked",
      detail: "/ip/firewall/filter set aw:fw:in:established connection-state=established,related,untracked", kind: "set" },
    { text: "Change allow network diagnostics rule: action → accept",
      detail: "/ip/firewall/filter set aw:fw:in:icmp action=accept", kind: "set" },
    { text: "Change block unwanted Internet traffic rule: turn on",
      detail: "/ip/firewall/filter set aw:fw:in:drop disabled=no", kind: "set" },
    { text: "Change protection rule 'No TikTok for kids': time → at any time",
      detail: "/ip/firewall/filter set aw:rule:no-tiktok-kids !time", kind: "set" },
  ],
  ops: [
    "/ip/firewall/filter set aw:fw:in:established connection-state=established,related,untracked",
    "/ip/firewall/filter set aw:fw:in:icmp action=accept",
    "/ip/firewall/filter set aw:fw:in:drop disabled=no",
    "/ip/firewall/filter set aw:rule:no-tiktok-kids !time",
  ],
  changes: [
    { op: 0, menu: "/ip/firewall/filter", key: "aw:fw:in:established", prop: "connection-state",
      from: "established,related", to: "established,related,untracked" },
    { op: 1, menu: "/ip/firewall/filter", key: "aw:fw:in:icmp", prop: "action", from: "drop", to: "accept" },
    { op: 2, menu: "/ip/firewall/filter", key: "aw:fw:in:drop", prop: "disabled", from: "yes", to: "no" },
    { op: 3, menu: "/ip/firewall/filter", key: "aw:rule:no-tiktok-kids", prop: "time",
      from: "20h-23h,sat,sun", to: "", cleared: true },
  ],
  findings: [], guard: "safe-mode",
  guardText: "Protected by safe mode — if anything goes wrong, the router undoes every change by itself.",
  liveHash: "21228fd803f916593fea7a0b6b2276ba8a691cdee1bd7653e03c55f5fa7a0c44", drift: [],
};
const unfinished = "Some earlier changes didn't fully reach the router";
const waiting = "You have a change waiting for review. Applying it will finish these too.";

// mockLeftovers answers a managed router whose drift report lists the
// leftovers above. Finish parks finishDraft and answers with it, as the
// server does, or answers with refuse's error. waiting parks it before the
// screen loads (Finish pressed on another device). It returns every write
// the screen sends: the count's preview read is a POST, but a read.
function mockLeftovers(opts: { waiting?: boolean; refuse?: { status: number; error: string } } = {}) {
  const writes: string[] = [];
  let parked = opts.waiting ?? false;
  const noDraft = () => new Response(JSON.stringify({ error: "there is no pending change" }), { status: 404 });
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.includes("/draft/preview")) return parked ? new Response(JSON.stringify(finishPreview), { status: 200 }) : noDraft();
    if (init?.method && init.method !== "GET") {
      writes.push(`${init.method} ${u}`);
      if (u.includes("/drift/finish")) {
        if (opts.refuse) return new Response(JSON.stringify({ error: opts.refuse.error }), { status: opts.refuse.status });
        parked = true;
        return new Response(JSON.stringify(finishDraft), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }
    if (u.includes("/draft")) return parked ? new Response(JSON.stringify(finishDraft), { status: 200 }) : noDraft();
    if (u.includes("/drift")) return new Response(JSON.stringify(driftReport({ leftovers })), { status: 200 });
    if (u.includes("/versions")) return new Response(JSON.stringify([version]), { status: 200 });
    if (u.includes("/audit")) {
      return new Response(JSON.stringify({ checkedAt: "2026-09-04T10:00:00Z", pass: 14, warn: 2, fail: 1, items: [] }), { status: 200 });
    }
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  return writes;
}

async function leftoversCard() {
  return (await screen.findByRole("heading", { name: unfinished })).closest(".aw-card") as HTMLElement;
}

// The card (M5b spec §6.6), right after the drift card: the alarm's own
// title, one line per earlier change in the review's own words, and the
// button.
test("the card lists each earlier change under the alarm's title, beside the drift card", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  mockLeftovers();
  render(<Maintain />);
  const card = await leftoversCard();
  expect(within(card).getAllByRole("listitem").map((li) => li.textContent)).toEqual(leftovers.map((l) => l.sentence));
  expect(within(card).getByRole("button", { name: "Finish these changes" })).toBeInTheDocument();
  expect(within(card).queryByText(waiting)).not.toBeInTheDocument();
  expect(card.previousElementSibling).toBe(document.getElementById("drift"));
});

// Nothing left, no card: the state of every router this Amberwall applied
// to. "Matches" proves the report arrived before the absence is read.
test("a report with no earlier changes left shows no card", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", mockMaintainFetch({ "/versions": [version], "/drift": driftReport() }));
  render(<Maintain />);
  const drift = (await screen.findByRole("heading", { name: "Changes made outside Amberwall" })).closest(".aw-card") as HTMLElement;
  expect(await within(drift).findByText("Matches")).toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: unfinished })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Finish these changes" })).not.toBeInTheDocument();
});

// Finish goes to the review the way Put back does (M5b spec §6.6): the draft
// parks in the pending card above. Unlike Put back, the press also tells the
// count, so the tray and the review button appear now, not at the next
// navigation (Wave D's rule for an action that parks a draft). The button
// leaves as its draft arrives, so "Ready to review above" takes the
// household's place, and the card says what is waiting instead.
test("Finish these changes parks the review, tells the count and says where it is", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const writes = mockLeftovers();
  render(<MemoryRouter><PendingCountProvider><PendingReviewButton /><Maintain /></PendingCountProvider></MemoryRouter>);
  const card = await leftoversCard();
  await userEvent.click(within(card).getByRole("button", { name: "Finish these changes" }));
  expect(writes).toEqual(["POST /api/v1/drift/finish"]);
  await waitFor(() => expect(within(card).getByText("Ready to review above")).toHaveFocus());
  const pending = (await screen.findByRole("heading", { name: "Pending change" })).closest(".aw-card") as HTMLElement;
  expect(within(pending).getByText("Change protection rule 'No TikTok for kids': time → at any time")).toBeInTheDocument();
  expect(await screen.findByRole("link", { name: "Review & apply 4 changes" })).toBeInTheDocument();
  expect(within(card).queryByRole("button", { name: "Finish these changes" })).not.toBeInTheDocument();
  expect(within(card).getByText(waiting)).toBeInTheDocument();
});

// While a change is waiting for review, Finish would overwrite it (M5b spec
// §6.5), so the card offers no button and says what is true instead: every
// apply renders the whole document, so applying that change finishes these
// too (§6.6). A draft parked before this visit is not this visit's press, so
// nothing says "Ready to review above".
test("while a change is waiting for review, the card says applying it will finish these too", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  mockLeftovers({ waiting: true });
  render(<Maintain />);
  await screen.findByRole("heading", { name: "Pending change" });
  const card = await leftoversCard();
  expect(within(card).getByText(waiting)).toBeInTheDocument();
  expect(within(card).queryByRole("button", { name: "Finish these changes" })).not.toBeInTheDocument();
  expect(screen.queryByText("Ready to review above")).not.toBeInTheDocument();
});

// A refused Finish shows the server's own sentence where a failed Put back
// shows its error, and parks nothing: the button stays, and nothing says it
// is ready. Here another device parked a change after this screen loaded,
// which is §6.5's 409.
test("a refused Finish says why and parks nothing", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  mockLeftovers({ refuse: { status: 409, error: waiting } });
  render(<Maintain />);
  const card = await leftoversCard();
  await userEvent.click(within(card).getByRole("button", { name: "Finish these changes" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(waiting);
  expect(within(card).getByRole("button", { name: "Finish these changes" })).toBeInTheDocument();
  expect(screen.queryByText("Ready to review above")).not.toBeInTheDocument();
});

// The card follows the drift report wherever it comes from (M5b spec §6.6).
// A failed check keeps it (Review Focus 4): the server's failed-check event
// carries the stored list unchanged, and a check that could not read the
// router must never read as finished. A check that finds none takes it
// away, as the apply's own check does.
test("a failed check keeps the card and a check that finds none takes it away", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) {
      listeners[name] = fn;
    }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  mockLeftovers();
  render(<Maintain />);
  await leftoversCard();
  const failed = { ...driftReport({ leftovers }), error: "the router did not answer" };
  act(() => {
    listeners["drift"]?.({ data: JSON.stringify(failed) } as MessageEvent);
  });
  const drift = screen.getByRole("heading", { name: "Changes made outside Amberwall" }).closest(".aw-card") as HTMLElement;
  expect(await within(drift).findByText("Could not check")).toBeInTheDocument();
  const kept = screen.getByRole("heading", { name: unfinished }).closest(".aw-card") as HTMLElement;
  expect(within(kept).getAllByRole("listitem").map((li) => li.textContent)).toEqual(leftovers.map((l) => l.sentence));
  act(() => {
    listeners["drift"]?.({ data: JSON.stringify(driftReport()) } as MessageEvent);
  });
  await waitFor(() => expect(screen.queryByRole("heading", { name: unfinished })).not.toBeInTheDocument());
});

// Finish's version in the history (M5b spec §6.5).
test("a version Finish made reads as a sentence in the history", () => {
  expect(sourceLabel("finish")).toBe("Finished earlier changes");
});

// ── M5c §2.5: settings that need attention ──────────────────────────────────

// Three settings in the current version that the rules now refuse, as GET
// /intent/attention answers them: one for each kind of place the card names.
const needsAttention = [
  { path: "devices[old-tv].notes",
    message: "The note on 'Old TV' has a hidden character in it, such as a tab or a line break: type it again without one." },
  { path: "router.timezone",
    message: "The time zone 'London' isn't one the router knows: use a name from its list, like Europe/London, or UTC." },
  { path: "wifi.radios[5g].country",
    message: "The country of the 5 GHz radio, 'UK', isn't one the router knows: use a name from its list, like United Kingdom." },
];

// Spec §2.5: "Maintain shows 'Some settings need attention' and the sentences
// whenever the list is not empty. Each sentence says where the setting is
// changed."
test("the settings that need attention are listed, each with where it is changed", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", mockMaintainFetch({
    "/versions": [version], "/drift": driftReport(), "/intent/attention": { problems: needsAttention },
  }));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Some settings need attention" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
    "The note on 'Old TV' has a hidden character in it, such as a tab or a line break: type it again without one. Change it on the Devices page.",
    "The time zone 'London' isn't one the router knows: use a name from its list, like Europe/London, or UTC. Change it in the configuration file.",
    "The country of the 5 GHz radio, 'UK', isn't one the router knows: use a name from its list, like United Kingdom. Change it on the Network page, under 5 GHz radio.",
  ]);
});

// With nothing to attend to, nothing is said: no card and no heading. The
// list has been read and answered before its absence is asserted.
test("nothing is shown when no setting needs attention", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const fetchMock = mockMaintainFetch({ "/versions": [version], "/drift": driftReport(), "/intent/attention": { problems: [] } });
  vi.stubGlobal("fetch", fetchMock);
  render(<Maintain />);
  await screen.findByRole("heading", { name: "Change history" });
  await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u).includes("/intent/attention"))).toBe(true));
  await act(async () => {});
  expect(screen.queryByRole("heading", { name: "Some settings need attention" })).not.toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: "Settings that need attention" })).not.toBeInTheDocument();
});

// A failed read is not "nothing needs attention" (F11): the card says the
// read failed and lists nothing, and Try again reads the list again.
test("a failed read of the settings that need attention says so, and Try again reads it again", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  let reads = 0;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/intent/attention")) {
      reads++;
      if (reads === 1) return new Response(JSON.stringify({ error: "the settings could not be read" }), { status: 502 });
      return new Response(JSON.stringify({ problems: needsAttention.slice(0, 1) }), { status: 200 });
    }
    if (u.includes("/versions")) return new Response(JSON.stringify([version]), { status: 200 });
    if (u.includes("/drift")) return new Response(JSON.stringify(driftReport()), { status: 200 });
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  render(<Maintain />);
  const card = (await screen.findByRole("heading", { name: "Settings that need attention" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByText("Amberwall could not check your settings: the settings could not be read")).toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: "Some settings need attention" })).not.toBeInTheDocument();
  await userEvent.click(within(card).getByRole("button", { name: "Try again" }));
  const listed = (await screen.findByRole("heading", { name: "Some settings need attention" })).closest(".aw-card") as HTMLElement;
  expect(within(listed).getByRole("listitem")).toHaveTextContent(
    "The note on 'Old TV' has a hidden character in it, such as a tab or a line break: type it again without one. Change it on the Devices page.");
  expect(screen.queryByRole("heading", { name: "Settings that need attention" })).not.toBeInTheDocument();
});

// The list is the current version's, so a version that becomes current (the
// stream's "versions" event, after an apply or an undo) reads it again.
test("a version that becomes current reads the settings that need attention again", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class FakeES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) { listeners[name] = fn; }
  }
  vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);
  let problems: typeof needsAttention = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/intent/attention")) return new Response(JSON.stringify({ problems }), { status: 200 });
    if (u.includes("/versions")) return new Response(JSON.stringify([version]), { status: 200 });
    if (u.includes("/drift")) return new Response(JSON.stringify(driftReport()), { status: 200 });
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  render(<Maintain />);
  await screen.findByRole("heading", { name: "Change history" });
  problems = needsAttention.slice(1, 2);
  await act(async () => {
    listeners["versions"]?.(new MessageEvent("versions", { data: JSON.stringify({ ...version, id: 2 }) }));
  });
  const card = (await screen.findByRole("heading", { name: "Some settings need attention" })).closest(".aw-card") as HTMLElement;
  expect(within(card).getByRole("listitem")).toHaveTextContent(
    "The time zone 'London' isn't one the router knows: use a name from its list, like Europe/London, or UTC. Change it in the configuration file.");
});

// M5c spec §4.1: the review judges exactly as the forced apply will. Forced, a
// change with a Blocked finding is refused all the same (StartApply checks the
// findings before it runs anything), and Apply stays disabled, so the force
// box could only mislead: it is not offered. The refusal still says why the
// change cannot be protected. A refused change with only warnings keeps the
// box, because forced it runs.
function renderRefused(findings: { level: string; rule: string; message: string }[]) {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const refused = { ...preview, findings, opCount: 140, guard: "", guardText: "", refused: "too large for a protected apply: 140 changes" };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(refused), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
}

test("a refused change with a blocked finding offers no force, and still says why", async () => {
  const blocked = { level: "fatal", rule: "winbox-off", message: "the router's WinBox recovery access would be switched off; keep it on unless you are sure you have another way in" };
  renderRefused([blocked, ...preview.findings]);
  expect(await screen.findByText(blocked.message)).toBeInTheDocument();
  expect(screen.getByText("This change cannot be applied safely: too large for a protected apply: 140 changes.")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Apply this change" })).toHaveAttribute("aria-disabled", "true");
  expect(screen.queryByLabelText("Apply it anyway, without protection")).not.toBeInTheDocument();
});

test("a refused change with only warnings still offers force", async () => {
  renderRefused(preview.findings);
  expect(await screen.findByText(preview.findings[0].message)).toBeInTheDocument();
  expect(screen.getByText("This change cannot be applied safely: too large for a protected apply: 140 changes.")).toBeInTheDocument();
  expect(screen.getByLabelText("Apply it anyway, without protection")).toBeInTheDocument();
});

// ── M5c Task 44: the devices a warning names (spec §4.5, §4.8) ──────────────

// renderFindings shows the pending change carrying findings. It renders
// inside a router, because the names are links to the devices' own pages.
function renderFindings(findings: Finding[]) {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const withFindings = { ...preview, findings };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(withFindings), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<MemoryRouter><Maintain /></MemoryRouter>);
}

// namesUnder is the line of names under the finding whose sentence is
// message: it belongs to that finding's own row.
async function namesUnder(message: string): Promise<HTMLElement> {
  const row = (await screen.findByText(message)).closest("li") as HTMLElement;
  return within(row).getByText(/^Connected there now:/);
}

const passwordChanged =
  "the Wi-Fi password for 'MyHome' would change; every device on it would drop off until it is given the new password";
const eightDevices = [
  { id: 3, name: "Kitchen speaker" }, { id: 4, name: "Ring doorbell" }, { id: 5, name: "Sam's phone" },
  { id: 6, name: "Living room TV" }, { id: 7, name: "Work laptop" }, { id: 8, name: "Printer" },
  { id: 9, name: "Games console" }, { id: 10, name: "Baby monitor" },
];

// Spec §4.5: up to 5 names appear under the sentence, as links to the
// devices, then "and N more". Each row is one count either side of the cap.
test.each([
  ["one device", 1, "Connected there now: Kitchen speaker"],
  ["two devices", 2, "Connected there now: Kitchen speaker and Ring doorbell"],
  ["five devices", 5, "Connected there now: Kitchen speaker, Ring doorbell, Sam's phone, Living room TV and Work laptop"],
  ["six devices", 6, "Connected there now: Kitchen speaker, Ring doorbell, Sam's phone, Living room TV, Work laptop and 1 more"],
  ["eight devices", 8, "Connected there now: Kitchen speaker, Ring doorbell, Sam's phone, Living room TV, Work laptop and 3 more"],
])("a warning names the devices connected there now: %s", async (_name, count, want) => {
  renderFindings([{ level: "risky", rule: "wifi-reconnect", message: passwordChanged, devices: eightDevices.slice(0, count) }]);
  expect((await namesUnder(passwordChanged)).textContent).toBe(want);
});

test("the names under a warning link to the devices' own pages", async () => {
  renderFindings([{ level: "risky", rule: "wifi-reconnect", message: passwordChanged, devices: eightDevices }]);
  const links = within(await namesUnder(passwordChanged)).getAllByRole("link");
  expect(links.map((a) => [a.textContent, a.getAttribute("href")])).toEqual([
    ["Kitchen speaker", "/devices/3"], ["Ring doorbell", "/devices/4"], ["Sam's phone", "/devices/5"],
    ["Living room TV", "/devices/6"], ["Work laptop", "/devices/7"],
  ]);
});

// A device set up for remote access has no page of its own: the finding
// carries its name and no id (spec §4.5), so its name is not a link.
test("a device set up for remote access is named without a link", async () => {
  const moved =
    "remote access would move from port 51820 to port 51821; no device set up for remote access could reach your home until its code is replaced";
  renderFindings([{ level: "risky", rule: "vpn-reconnect", message: moved, devices: [{ name: "Ada's phone" }, { name: "The laptop" }] }]);
  const names = await namesUnder(moved);
  expect(names.textContent).toBe("Connected there now: Ada's phone and The laptop");
  expect(within(names).queryAllByRole("link")).toHaveLength(0);
});

// Spec §4.5: with nothing known, no names are shown. The server leaves the
// field out when it knows nobody; an empty list reads the same.
test("a warning that knows nobody connected there names nobody", async () => {
  const removed = "the Wi-Fi network 'MyHome-Guest' would be removed; every device on it would drop off";
  const radioOff = "the 2.4 GHz radio would be switched off; devices on 2.4 GHz that cannot move to 5 GHz would drop off";
  renderFindings([
    { level: "risky", rule: "band-dropped", message: removed },
    { level: "risky", rule: "radio-off", message: radioOff, devices: [] },
  ]);
  expect(await screen.findByText(removed)).toBeInTheDocument();
  expect(screen.getByText(radioOff)).toBeInTheDocument();
  expect(screen.queryByText(/Connected there now/)).not.toBeInTheDocument();
});

// ── M5c: every refusal, every problem, in its place ─────────────────────────

// pendingChange answers the reads of a screen with one change waiting for
// review, and every write with 200 for refuseWrites to narrow. Once the
// change is discarded, there is none.
function pendingChange() {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  let discarded = false;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "DELETE" && u.endsWith("/draft")) {
      discarded = true;
      return new Response(null, { status: 204 });
    }
    if (discarded && u.includes("/draft")) return new Response(JSON.stringify({ error: "there is no pending change" }), { status: 404 });
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(preview), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
}

// Render refuses the settings at the apply (spec §2.4, N1): a 409 whose
// problems are all said, after the renderer's own sentence, once.
test("a refused apply says every problem in the pending-change card", async () => {
  pendingChange();
  const refused = refuseWrites(409, UNRENDERABLE, (u) => u.includes("/draft/apply"));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Apply this change" }));
  const card = screen.getByRole("heading", { name: "Pending change" }).closest(".aw-card") as HTMLElement;
  expect(await within(card).findByText(SAYS_UNRENDERABLE)).toHaveAttribute("role", "alert");
  expect(refused.map((r) => r.url)).toEqual(["/api/v1/draft/apply"]);
});

// A 409 used to mean an apply was already running, whose progress the stream
// goes on to fill in, so the line stayed. A 409 that carries problems is the
// settings refused: nothing started and nothing will replace the line, which
// stood as an empty "Applying a change" card once the change was discarded.
test("a refused apply leaves no progress behind once the change is discarded", async () => {
  pendingChange();
  refuseWrites(409, UNRENDERABLE, (u) => u.includes("/draft/apply"));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Apply this change" }));
  await screen.findByText(SAYS_UNRENDERABLE);
  await userEvent.click(screen.getByRole("button", { name: "Discard this change" }));
  await userEvent.click(await screen.findByRole("button", { name: "Discard it" }));
  expect(await screen.findByText("The change was discarded. Nothing was sent to your router.")).toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: "Applying a change" })).not.toBeInTheDocument();
});

// The other half: a 409 without problems is an apply already running, from
// another screen or another household member, and its stream goes on filling
// the line in. What the stream has said so far stays.
test("an apply turned away because another is running keeps the progress the stream has shown", async () => {
  const listeners: Record<string, (ev: MessageEvent) => void> = {};
  class StreamingES {
    close() {}
    addEventListener(name: string, fn: (ev: MessageEvent) => void) { listeners[name] = fn; }
  }
  vi.stubGlobal("EventSource", StreamingES as unknown as typeof EventSource);
  let answer: (r: Response) => void = () => {};
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/draft/apply")) return new Promise<Response>((resolve) => { answer = resolve; });
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(preview), { status: 200 });
    for (const [path, value] of Object.entries(draftRoutes())) {
      if (u.includes(path)) return new Response(JSON.stringify(value), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  }));
  render(<Maintain />);
  await userEvent.click(await screen.findByRole("button", { name: "Apply this change" }));
  act(() => {
    listeners["apply"]?.({ data: JSON.stringify({ phase: "op", index: 2, total: 5 }) } as MessageEvent);
  });
  expect(await screen.findByText("Change 2 of 5")).toBeInTheDocument();
  await act(async () => {
    answer(new Response(JSON.stringify({ error: "a change is already being applied" }), { status: 409 }));
  });
  expect(await screen.findByText("a change is already being applied")).toHaveAttribute("role", "alert");
  expect(screen.getByText("Change 2 of 5")).toBeInTheDocument();
});

// Task 17's places for an adopt's problems: the address beside its box, and
// the names Amberwall keeps for the router's certificate and its key file,
// which the form never sends, on the screen's alert line.
const HOST_NOT_AN_ADDRESS = {
  path: "hostIp",
  message: "Amberwall's address on your network must be an IPv4 address, like 192.168.88.10, not 'amberwall.local'.",
};
const CERT_NAME = {
  path: "certName",
  message: "The name of the router's certificate must be letters without accents, digits, dots, dashes and underscores, like aw-rest, not 'my cert'.",
};
const KEY_FILE = {
  path: "sshKeyFile",
  message: "The name of Amberwall's key file must be letters without accents, digits, dots, dashes and underscores, like amberwall.pub, not 'my key'.",
};

async function adoptRefused(...problems: { path: string; message: string }[]) {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.spyOn(api, "router").mockResolvedValue(unmanagedRouter);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/draft")) return new Response(JSON.stringify({ error: "there is no pending change" }), { status: 404 });
    return new Response(JSON.stringify(u.includes("/versions") ? [] : {}), { status: 200 });
  }));
  refuseWrites(400, refusal(...problems), (u) => u.endsWith("/router/adopt"));
  render(<Maintain />);
  const doc = await screen.findByLabelText("Your configuration document");
  const host = screen.getByLabelText("Amberwall's address on your network");
  await userEvent.type(doc, "schemaVersion: 1");
  await userEvent.type(host, "amberwall.local");
  await userEvent.click(screen.getByRole("button", { name: "Adopt this router" }));
  return { doc, host };
}

test("an adopt refused for its address says so beside the address", async () => {
  const { doc, host } = await adoptRefused(WIFI_PASSWORD, HOST_NOT_AN_ADDRESS);
  await waitFor(() => expect(host).toHaveAccessibleDescription(HOST_NOT_AN_ADDRESS.message));
  expect(host).toBeInvalid();
  expect(screen.getByText(HOST_NOT_AN_ADDRESS.message)).toHaveAttribute("role", "alert");
  expect(doc).toHaveAccessibleDescription(WIFI_PASSWORD.message);
  expect(screen.getAllByRole("alert").map((a) => a.textContent)).toEqual([WIFI_PASSWORD.message, HOST_NOT_AN_ADDRESS.message]);
  expect((host as HTMLInputElement).value).toBe("amberwall.local");
});

test("an adopt refused for the names it keeps says them on the alert line", async () => {
  const { doc, host } = await adoptRefused(CERT_NAME, KEY_FILE);
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toBe(`${CERT_NAME.message} ${KEY_FILE.message}`);
  expect(doc).not.toBeInvalid();
  expect(host).not.toBeInvalid();
});

// ── M5c §5.6: Put back tells the count; remote access has a history label ──

// M5b-1: Put the router back parks a draft exactly as Finish does, so it
// tells the count at once, as Finish does — the review button appears now,
// not at the next navigation. The drift item is the one the Put back tests
// above use; the preview is Finish's, cut to the one change a Put back would
// park, so the count it must reach is 1.
test("Put the router back tells the count at once, as Finish does", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const item = { menu: "/ip/firewall/filter", kind: "untagged", fingerprint: "abc", ignored: false,
    summary: "Someone added a protection rule" };
  const reassertDraft = { at: "2026-09-03T12:05:00Z", user: "ajay", source: "reassert", baseVersion: 2,
    intent: "schemaVersion: 2\n" };
  const reassertPreview = { ...finishPreview, opCount: 1, lines: [finishPreview.lines[2]], ops: [finishPreview.ops[2]],
    changes: [{ ...finishPreview.changes[2], op: 0 }] };
  // Nothing is parked until the press lands: before it, every draft read is
  // the server's "no pending change", and the count reads 0.
  let parked = false;
  const noDraft = () => new Response(JSON.stringify({ error: "there is no pending change" }), { status: 404 });
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.includes("/draft/preview")) {
      return parked ? new Response(JSON.stringify(reassertPreview), { status: 200 }) : noDraft();
    }
    if (init?.method && init.method !== "GET") {
      if (u.includes("/drift/reassert")) {
        parked = true;
        return new Response(JSON.stringify(reassertDraft), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }
    if (u.includes("/draft")) return parked ? new Response(JSON.stringify(reassertDraft), { status: 200 }) : noDraft();
    if (u.includes("/drift")) return new Response(JSON.stringify(driftReport({ items: [item] })), { status: 200 });
    if (u.includes("/versions")) return new Response(JSON.stringify([version]), { status: 200 });
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }));
  render(<MemoryRouter><PendingCountProvider><PendingReviewButton /><Maintain /></PendingCountProvider></MemoryRouter>);
  const card = (await screen.findByRole("heading", { name: "Changes made outside Amberwall" })).closest(".aw-card") as HTMLElement;
  expect(screen.queryByRole("link", { name: /Review & apply/ })).not.toBeInTheDocument();
  await userEvent.click(within(card).getByRole("button", { name: "Put the router back" }));
  expect(await within(card).findByText("Ready to review above")).toBeInTheDocument();
  const pending = (await screen.findByRole("heading", { name: "Pending change" })).closest(".aw-card") as HTMLElement;
  expect(within(pending).getByText("Change block unwanted Internet traffic rule: turn on")).toBeInTheDocument();
  expect(await screen.findByRole("link", { name: "Review & apply 1 change" })).toBeInTheDocument();
});

// M5b-2: remote access records its versions with the source "vpn"
// (internal/reconcile/vpn.go), and the history showed that raw word.
test("a version remote access made reads as a sentence in the history", () => {
  expect(sourceLabel("vpn")).toBe("Remote access settings changed");
});
