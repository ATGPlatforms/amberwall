import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Link, MemoryRouter } from "react-router-dom";
import { vi } from "vitest";
import { PendingBanner, PendingCountProvider, PendingReviewButton, usePendingCount } from "./PendingBanner";

// jsdom lays nothing out, so the 44 px floor and the dock cannot be measured
// here — they are pinned where they live, in the sheet the browser consumes
// (the same arrangement Button.test.tsx uses). The rendered tests assert what
// jsdom can see: structure, names, classes, roles.
const hearth = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "hearth.css"), "utf8");
const rule = (selector: string) => {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = hearth.match(new RegExp(`(?:^|\\n)${escaped}\\s*\\{([^}]*)\\}`));
  if (!m) throw new Error(`no rule for ${selector} in hearth.css`);
  return m[1];
};

// The previews below are the REAL derivation's JSON (internal/reconcile's
// buildPreview on the hap-ax3-home fixture), captured during this task — the
// tray reads opCount from the same read Maintain confirms with.

// A draft doing two things: the DHCP lease and the SSID rename, 3 ops.
const combinedPreview = {
  opCount: 3,
  lines: [
    { text: "Change address handout 'Home': addresses now last 12h", detail: "/ip/dhcp-server set aw:net:main:dhcp lease-time=12h", kind: "set" },
    { text: "Rename Wi-Fi network 'MyHome' to 'Kitchen Wi-Fi' — devices on 'MyHome' will need to reconnect", detail: "/interface/wifi/configuration set aw:wifi:cfg:home:2g ssid=Kitchen Wi-Fi", kind: "set" },
    { text: "Rename Wi-Fi network 'MyHome' to 'Kitchen Wi-Fi' — devices on 'MyHome' will need to reconnect", detail: "/interface/wifi/configuration set aw:wifi:cfg:home:5g ssid=Kitchen Wi-Fi", kind: "set" },
  ],
  ops: ["/ip/dhcp-server set …", "/interface/wifi/configuration set …", "/interface/wifi/configuration set …"],
  changes: [
    { op: 0, menu: "/ip/dhcp-server", key: "aw:net:main:dhcp", prop: "lease-time", from: "1d", to: "12h" },
    { op: 1, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:home:2g", prop: "ssid", from: "MyHome", to: "Kitchen Wi-Fi" },
    { op: 2, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:home:5g", prop: "ssid", from: "MyHome", to: "Kitchen Wi-Fi" },
  ],
  findings: [],
  guard: "safe-mode",
  guardText: "Protected by safe mode.",
  liveHash: "abc",
  drift: [],
};

// The most likely draft anyone creates: only the Wi-Fi password changed, so
// opCount is 1 and changes is [] (the only changed property is write-only).
const passwordOnlyPreview = {
  opCount: 1,
  lines: [
    { text: "Change Wi-Fi password 'MyHome'", detail: "/interface/wifi/security set aw:wifi:sec:home passphrase=***", kind: "set" },
  ],
  ops: ["/interface/wifi/security set …"],
  changes: [],
  findings: [],
  guard: "safe-mode",
  guardText: "Protected by safe mode.",
  liveHash: "abc",
  drift: [],
};

function mockPreview(body: unknown, status = 200) {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/draft/preview")) {
      return new Response(JSON.stringify(body), { status });
    }
    return new Response("{}", { status: 404 });
  }));
}

// The tray renders from the shell's provider now (Wave C §2): the tests
// mount the real provider, whose preview read the mocks below answer.
function renderTray() {
  return render(
    <MemoryRouter>
      <PendingCountProvider>
        <PendingBanner />
      </PendingCountProvider>
    </MemoryRouter>,
  );
}

// §5.1: the tray announces itself (role="status" — a parked change is news),
// carries the count, the saved-here sentence, and BOTH actions as full-size
// controls. "Review & apply" is an in-app anchor styled as the primary
// button; "Not now" is a real button.
test("the tray announces the change with count, sentence and both actions", async () => {
  mockPreview(combinedPreview);
  renderTray();
  const tray = await screen.findByRole("status");
  expect(within(tray).getByText("3 changes are waiting")).toBeInTheDocument();
  expect(within(tray).getByText("They are saved here. Your router is still running what it had before.")).toBeInTheDocument();
  const review = within(tray).getByRole("link", { name: "Review & apply" });
  expect(review).toHaveAttribute("href", "/maintain");
  expect(review).toHaveClass("aw-btn", "aw-btn-primary");
  expect(within(tray).getByRole("button", { name: "Not now" })).toHaveClass("aw-btn", "aw-btn-outline");
});

// Singular and plural both read naturally — "1 changes" is the copy defect
// this tray exists to bury.
test("the count reads naturally in the singular, not only the plural", async () => {
  mockPreview(passwordOnlyPreview);
  renderTray();
  const tray = await screen.findByRole("status");
  expect(within(tray).getByText("1 change is waiting")).toBeInTheDocument();
});

// "Not now" defers: the tray leaves this screen. The draft stays parked —
// deferring is not discarding, and nothing here calls DELETE.
test("Not now hides the tray without touching the draft", async () => {
  mockPreview(combinedPreview);
  renderTray();
  await screen.findByRole("status");
  await userEvent.click(screen.getByRole("button", { name: "Not now" }));
  expect(screen.queryByRole("status")).not.toBeInTheDocument();
});

// Wave B2 (hunt 2): "Not now" unmounts the control that was clicked, and a
// focused element that leaves must hand its focus to what replaces it — here
// the screen's own heading, the shell h1 the tray sits under (§4.1, rendered
// here as the shell renders it, focusable programmatically). Without the
// hand-off, deferring dropped a keyboard user to <body> — the sweep's most
// repeated escape.
test("Not now hands focus to the screen's heading, not <body>", async () => {
  mockPreview(combinedPreview);
  const view = render(
    <MemoryRouter>
      <h1 tabIndex={-1}>Devices</h1>
      <PendingCountProvider>
        <PendingBanner />
      </PendingCountProvider>
    </MemoryRouter>,
  );
  await screen.findByRole("status");
  await userEvent.click(screen.getByRole("button", { name: "Not now" }));
  expect(screen.queryByRole("status")).not.toBeInTheDocument();
  const h1 = view.container.querySelector("h1");
  expect(h1).not.toBeNull();
  expect(h1).toHaveFocus();
});

// A preview that cannot be read (no draft — the screen's pending flag raced
// an apply, or the read failed) renders nothing at all. An empty tray, or one
// claiming a count it does not have, is the lying-affordance class of bug.
test("a draft that cannot be read renders no tray", async () => {
  mockPreview({ error: "there is no pending change" }, 404);
  renderTray();
  expect(screen.queryByRole("status")).not.toBeInTheDocument();
});

// §4.4: on the desktop the tray becomes a full-width band above the content
// (in flow — position falls back to static past the sidebar's breakpoint),
// and the top bar gains the review button with the count in it.
test("the desktop top bar carries the review button with the count", async () => {
  mockPreview(combinedPreview);
  render(<MemoryRouter><PendingCountProvider><PendingReviewButton /></PendingCountProvider></MemoryRouter>);
  const review = await screen.findByRole("link", { name: "Review & apply 3 changes" });
  expect(review).toHaveAttribute("href", "/maintain");
  expect(review).toHaveClass("aw-btn", "aw-btn-primary");
});

test("a desktop review button with no readable draft does not render", async () => {
  mockPreview({}, 200);
  render(<MemoryRouter><PendingCountProvider><PendingReviewButton /></PendingCountProvider></MemoryRouter>);
  expect(screen.queryByRole("link")).not.toBeInTheDocument();
});

// --- the room half: the mounted tray reserves its own space on the page ----

// matchMedia is stubbed because jsdom always answers "no" to every query,
// and the tray publishes its clearance only while it believes it is docked.
function stubPhone(matching: boolean) {
  vi.stubGlobal("matchMedia", vi.fn(() => ({
    matches: matching,
    addEventListener: () => {},
    removeEventListener: () => {},
  })));
}

test("while the tray is mounted the page reserves room for it, and unmounting releases it", async () => {
  stubPhone(true);
  mockPreview(passwordOnlyPreview);
  const view = renderTray();
  await screen.findByRole("status");
  // jsdom lays nothing out, so the measured height is 0 and the clearance
  // is the 12 px gap alone. What is pinned here is the MECHANISM: a px
  // value exists on the root exactly while the tray is mounted. The real
  // geometry is pinned in web/e2e/pending-tray.spec.ts.
  // The clearance is published by a passive effect (useTrayClearance), and
  // findByRole resolves on a microtask — the assertion used to read the
  // variable before that effect flushed and lose the race under load (one
  // failure in ten full-suite runs during Wave B3's gate loop). Wave A's
  // rule: an assertion that depends on a passive effect is waitFor-wrapped.
  await waitFor(() =>
    expect(document.documentElement.style.getPropertyValue("--aw-tray-clearance")).toMatch(/^\d+px$/),
  );
  view.unmount();
  expect(document.documentElement.style.getPropertyValue("--aw-tray-clearance")).toBe("");
  vi.unstubAllGlobals();
});

test("Not now releases the room along with the tray", async () => {
  stubPhone(true);
  mockPreview(combinedPreview);
  renderTray();
  await screen.findByRole("status");
  // The clearance is published by a passive effect and findByRole resolves
  // on a microtask — the same race its sibling above documents (Wave B3's
  // one-in-ten). Wave A's rule: an assertion that depends on a passive
  // effect is waitFor-wrapped.
  await waitFor(() =>
    expect(document.documentElement.style.getPropertyValue("--aw-tray-clearance")).not.toBe(""),
  );
  await userEvent.click(screen.getByRole("button", { name: "Not now" }));
  expect(screen.queryByRole("status")).not.toBeInTheDocument();
  expect(document.documentElement.style.getPropertyValue("--aw-tray-clearance")).toBe("");
  vi.unstubAllGlobals();
});

test("on the desktop the in-flow band contributes no clearance", async () => {
  stubPhone(false);
  mockPreview(combinedPreview);
  renderTray();
  await screen.findByRole("status");
  expect(document.documentElement.style.getPropertyValue("--aw-tray-clearance")).toBe("");
  vi.unstubAllGlobals();
});

// --- the sheet half: what jsdom cannot measure -----------------------------

test("the tray's floor and dock live in the sheet: 44 px actions, amber from a token", () => {
  // Both actions are .aw-btn, whose 44 px min-height hearth.css pins.
  expect(rule(".aw-btn")).toMatch(/min-height:\s*44px/);
  // The tray is drawn in the identity colour through a token mix — a hex
  // here would be the sheet's first literal and hearth.css.test.ts's colour
  // scan would catch it; this pins the token choice itself.
  expect(rule(".aw-tray")).toMatch(/border:\s*1px solid color-mix\(in srgb, var\(--warn\)/);
  expect(rule(".aw-tray")).toMatch(/position:\s*fixed/);
});

test("the tray docks with the page's own tab-bar clearance, stated once", () => {
  // One fact — how far the fixed tab bar reaches up the page — stated once,
  // as a variable read by BOTH main's padding and the tray's bottom, so the
  // tray can never drift under the bar or strand above it. M5c (W1) moved it
  // from .aw-app to :root in styles.css, where the root's scroll padding can
  // read it too (styles.test.ts pins it there); this sheet may not restate it.
  expect(hearth).not.toMatch(/--aw-tab-clearance\s*:/);
  // main pads for the tab bar AND the tray together: --aw-tray-clearance is
  // published by the tray itself while it is mounted (measured, never a
  // hard-coded height — see useTrayClearance). Padding for the tab bar
  // alone is the defect that let the tray cover the bottom of five screens.
  expect(rule(".aw-app main")).toMatch(
    /padding-bottom:\s*calc\(var\(--aw-tab-clearance\)\s*\+\s*var\(--aw-tray-clearance,\s*0px\)\)/,
  );
  expect(rule(".aw-tray")).toMatch(/bottom:\s*var\(--aw-tab-clearance\)/);
  // Past the sidebar's breakpoint the tray is an in-flow band, not a dock.
  const desktop = hearth.slice(hearth.indexOf("@media (min-width: 1024px)"));
  expect(desktop).toMatch(/\.aw-tray\s*\{[^}]*position:\s*static/);
});

// --- Wave C §2: one pending count, shared and kept fresh --------------------

// The provider's three freshness triggers, each pinned with a stateful
// preview: the count is one fact about ONE draft, so anything that can move
// it — a save this screen made, a navigation, an apply finishing anywhere —
// must re-read before the tray or the top-bar button can go stale.

// jsdom has no EventSource; this fake lets the test emit the stream event
// the daemon would publish when an apply reaches its terminal phase.
class FakeStream {
  static last: FakeStream | null = null;
  handlers: Record<string, (ev: MessageEvent) => void> = {};
  constructor(public url: string) { FakeStream.last = this; }
  addEventListener(name: string, fn: (ev: MessageEvent) => void) { this.handlers[name] = fn; }
  close() {}
  emit(name: string, data: unknown) {
    this.handlers[name]?.(new MessageEvent(name, { data: JSON.stringify(data) }));
  }
}

// A probe card a test renders beside the tray to act as the screen: it
// calls the shared refresh() exactly the way a save that parks a draft does.
function RefreshProbe() {
  const { refresh } = usePendingCount();
  return <button onClick={refresh}>park a change</button>;
}

test("a save that parks a draft re-reads the count in place", async () => {
  let parked = false;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/draft/preview")) {
      return new Response(JSON.stringify(parked ? passwordOnlyPreview : { opCount: 0 }), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  }));
  render(
    <MemoryRouter>
      <PendingCountProvider>
        <RefreshProbe />
        <PendingBanner />
      </PendingCountProvider>
    </MemoryRouter>,
  );
  expect(screen.queryByRole("status")).not.toBeInTheDocument(); // nothing parked yet
  // The save parks it; the refresh the save triggers then reads 1.
  parked = true;
  await userEvent.click(screen.getByRole("button", { name: "park a change" }));
  expect(await screen.findByRole("status")).toHaveTextContent("1 change is waiting");
});

test("a navigation re-reads the count", async () => {
  let onDevices = false;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/draft/preview")) {
      return new Response(JSON.stringify(onDevices ? passwordOnlyPreview : { opCount: 0 }), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  }));
  render(
    <MemoryRouter initialEntries={["/rules"]}>
      <PendingCountProvider>
        <Link to="/devices">Devices</Link>
        <PendingBanner />
      </PendingCountProvider>
    </MemoryRouter>,
  );
  expect(screen.queryByRole("status")).not.toBeInTheDocument();
  onDevices = true;
  await userEvent.click(screen.getByRole("link", { name: "Devices" }));
  expect(await screen.findByRole("status")).toHaveTextContent("1 change is waiting");
});

test("a terminal apply event re-reads the count, so a change that applied stops being offered", async () => {
  vi.stubGlobal("EventSource", FakeStream as unknown as typeof EventSource);
  let applied = false;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/draft/preview")) {
      return new Response(JSON.stringify(applied ? { opCount: 0 } : passwordOnlyPreview), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  }));
  render(
    <MemoryRouter>
      <PendingCountProvider>
        <PendingBanner />
      </PendingCountProvider>
    </MemoryRouter>,
  );
  expect(await screen.findByRole("status")).toHaveTextContent("1 change is waiting");
  applied = true;
  await act(async () => {
    FakeStream.last!.emit("apply", { phase: "done", index: 1, total: 1 });
  });
  expect(screen.queryByRole("status")).not.toBeInTheDocument();
});

test("an older refresh answer cannot overwrite a newer one", async () => {
  // Two refreshes race: the FIRST call's answer is held back and lands
  // after the second's, and the count must stay the second's truth.
  let release: (() => void) | null = null;
  const firstIsInFlight = vi.fn();
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/draft/preview")) {
      if (!firstIsInFlight.mock.calls.length) {
        firstIsInFlight();
        await new Promise<void>((resolve) => { release = resolve; });
        return new Response(JSON.stringify({ opCount: 3 }), { status: 200 });
      }
      return new Response(JSON.stringify({ opCount: 0 }), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  }));
  render(
    <MemoryRouter>
      <PendingCountProvider>
        <RefreshProbe />
        <PendingBanner />
      </PendingCountProvider>
    </MemoryRouter>,
  );
  await screen.findByRole("button", { name: "park a change" });
  // The mount read is the held one; the click's read answers at once with 0.
  await userEvent.click(screen.getByRole("button", { name: "park a change" }));
  await waitFor(() => expect(release).not.toBeNull());
  await act(async () => { release!(); });
  // The stale 3 must not win over the fresh 0.
  expect(screen.queryByRole("status")).not.toBeInTheDocument();
});
