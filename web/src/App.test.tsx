import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import App from "./App";

test("an account already set up shows the sign-in screen, not the set-up form", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.endsWith("/auth/me")) return new Response(JSON.stringify({ error: "unauthorized" }), { status: 401 });
    if (u.endsWith("/auth/state")) return new Response(JSON.stringify({ setupDone: true }), { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<App />);
  expect(await screen.findByRole("button", { name: "Sign in" })).toBeInTheDocument();
});

test("a router nobody has set up yet shows the set-up form", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.endsWith("/auth/me")) return new Response(JSON.stringify({ error: "unauthorized" }), { status: 401 });
    if (u.endsWith("/auth/state")) return new Response(JSON.stringify({ setupDone: false }), { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<App />);
  expect(await screen.findByRole("heading", { name: "Welcome to Amberwall" })).toBeInTheDocument();
  // The account is created here, and usernames are case-sensitive in the
  // database: a capitalised first character becomes the stored name.
  const su = screen.getByLabelText("Username");
  expect(su).toHaveAttribute("autocapitalize", "none");
  expect(su).toHaveAttribute("autocorrect", "off");
  expect(su).toHaveAttribute("spellcheck", "false");
});

// P16: a failed check must not read as "nobody has set this up yet" — that
// would show a stranger the account-creation form.
test("a failed state check falls back to the sign-in screen, not the set-up form", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.endsWith("/auth/me")) return new Response(JSON.stringify({ error: "unauthorized" }), { status: 401 });
    if (u.endsWith("/auth/state")) return new Response(JSON.stringify({ error: "internal error" }), { status: 500 });
    return new Response("{}", { status: 200 });
  }));
  render(<App />);
  expect(await screen.findByRole("button", { name: "Sign in" })).toBeInTheDocument();
});

// D14: Rules gets a route and a tab of its own. jsdom's own URL is what
// BrowserRouter reads, so the screen under test is chosen by pushing it
// rather than by mounting a router of this test's own.
test("Rules has a route and a tab of its own", async () => {
  window.history.pushState({}, "", "/rules");
  vi.stubGlobal("EventSource", class { addEventListener() {} close() {} } as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.endsWith("/auth/me")) return new Response(JSON.stringify({ id: 1, name: "ajay", totpEnabled: false }), { status: 200 });
    if (u.endsWith("/rules")) return new Response(JSON.stringify({ rules: [], pending: false }), { status: 200 });
    // Task 4: the shell reads /status for the bell's count on every page.
    if (u.endsWith("/status")) return new Response(JSON.stringify({ alarms: { new: 0 } }), { status: 200 });
    if (u.includes("/devices") || u.includes("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<App />);
  expect(await screen.findByText(
    "No rules yet. A rule blocks or allows something for some of your devices.",
  )).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Rules" })).toHaveAttribute("href", "/rules");
  window.history.pushState({}, "", "/");
});

// D20: after Amberwall's data folder was rebuilt its certificate changed, and
// iOS Safari served the cached page but could not reach the API at all — the
// fetch itself fails, so no HTTP status ever arrives and `req` has no
// ApiError to throw. The household saw a screen that simply did nothing. A
// rejection that is not an ApiError is the browser being unable to reach
// Amberwall, and the gate must say so rather than offer a sign-in form that
// cannot work.
test("a browser that cannot reach Amberwall is told so, not shown the sign-in form", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.endsWith("/auth/me")) throw new TypeError("Load failed");
    return new Response("{}", { status: 200 });
  }));
  render(<App />);
  expect(await screen.findByRole("heading", {
    name: "Amberwall can't be reached from this browser",
  })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Sign in" })).not.toBeInTheDocument();
});

// The other half of the same rule: Amberwall answered, with an error status.
// That is not a browser that cannot reach it, so the sign-in screen stays.
test("a server that answered with an error still shows the sign-in screen", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.endsWith("/auth/me")) {
      return new Response(JSON.stringify({ error: "internal error" }), { status: 500 });
    }
    return new Response("{}", { status: 200 });
  }));
  render(<App />);
  expect(await screen.findByRole("button", { name: "Sign in" })).toBeInTheDocument();
});

test("the unreachable screen's Try again reloads the page", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.endsWith("/auth/me")) throw new TypeError("NetworkError when attempting to fetch resource");
    return new Response("{}", { status: 200 });
  }));
  // jsdom's own Location refuses a spy on `reload` ("Cannot redefine
  // property"), so the whole object is swapped for the duration of the test
  // and put back afterwards.
  const reload = vi.fn();
  const realLocation = window.location;
  Object.defineProperty(window, "location", { configurable: true, value: { reload } });
  try {
    render(<App />);
    await userEvent.click(await screen.findByRole("button", { name: "Try again" }));
    expect(reload).toHaveBeenCalledTimes(1);
  } finally {
    Object.defineProperty(window, "location", { configurable: true, value: realLocation });
  }
});

// Finding 36 (bench 2026-09-27): the service worker answers every page load,
// so a bare reload is answered from what it holds and never reaches Amberwall:
// the browser never meets the new certificate, so it never offers to accept
// it. Try again takes the worker and its caches away first, and only then
// reloads, so the reload is the browser's own. jsdom has neither a service
// worker nor caches, so each test lends the ones it needs and takes them
// back; calls records the order everything happened in.
async function pressTryAgain(
  calls: string[],
  lend: {
    getRegistrations?: () => Promise<{ unregister: () => Promise<boolean> }[]>;
    caches?: { keys: () => Promise<string[]>; delete: (name: string) => Promise<boolean> };
  },
) {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).endsWith("/auth/me")) throw new TypeError("Load failed");
    return new Response("{}", { status: 200 });
  }));
  const reload = vi.fn(() => { calls.push("reload"); });
  const realLocation = window.location;
  Object.defineProperty(window, "location", { configurable: true, value: { reload } });
  if (lend.getRegistrations) {
    Object.defineProperty(navigator, "serviceWorker", {
      configurable: true, value: { getRegistrations: lend.getRegistrations },
    });
  }
  if (lend.caches) vi.stubGlobal("caches", lend.caches);
  try {
    render(<App />);
    await userEvent.click(await screen.findByRole("button", { name: "Try again" }));
    await waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
  } finally {
    Object.defineProperty(window, "location", { configurable: true, value: realLocation });
    Reflect.deleteProperty(navigator, "serviceWorker");
    vi.unstubAllGlobals();
  }
}

// Each removal is recorded when it FINISHES, a timer tick after it starts, as
// a browser's would: a reload that did not wait for them lands in calls first.
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));
const registration = (calls: string[], n: number) => ({
  unregister: vi.fn(async () => { await tick(); calls.push(`unregister ${n}`); return true; }),
});
const cachesOf = (calls: string[], names: string[]) => ({
  keys: vi.fn(async () => names),
  delete: vi.fn(async (name: string) => { await tick(); calls.push(`delete ${name}`); return true; }),
});

test("Try again removes the service worker and its caches, and only then reloads", async () => {
  const calls: string[] = [];
  await pressTryAgain(calls, {
    getRegistrations: async () => [registration(calls, 1), registration(calls, 2)],
    caches: cachesOf(calls, ["workbox-precache-v2", "workbox-runtime"]),
  });
  expect(calls).toEqual([
    "unregister 1", "unregister 2", "delete workbox-precache-v2", "delete workbox-runtime", "reload",
  ]);
});

// Each step sits in its own try: a browser that refuses one of them still
// gets the other, and the reload.
test("a service worker that cannot be read still leaves the caches cleared and the page reloaded", async () => {
  const calls: string[] = [];
  await pressTryAgain(calls, {
    getRegistrations: async () => { throw new DOMException("The operation is insecure.", "SecurityError"); },
    caches: cachesOf(calls, ["workbox-precache-v2"]),
  });
  expect(calls).toEqual(["delete workbox-precache-v2", "reload"]);
});

test("caches that cannot be read still leave the service worker removed and the page reloaded", async () => {
  const calls: string[] = [];
  await pressTryAgain(calls, {
    getRegistrations: async () => [registration(calls, 1)],
    caches: {
      keys: async () => { throw new DOMException("The operation is insecure.", "SecurityError"); },
      delete: async () => true,
    },
  });
  expect(calls).toEqual(["unregister 1", "reload"]);
});

// A browser with neither (jsdom itself, or a page served without TLS) is
// reloaded all the same.
test("with no service worker and no caches, Try again only reloads", async () => {
  const calls: string[] = [];
  await pressTryAgain(calls, {});
  expect(calls).toEqual(["reload"]);
});

// The guidance says what Try again is for, and the iPhone steps end by
// closing Safari: on the bench the old worker outlived its Website Data until
// Safari was swiped away.
test("the unreachable screen says to press Try again first, and how to close Safari", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).endsWith("/auth/me")) throw new TypeError("Load failed");
    return new Response("{}", { status: 200 });
  }));
  render(<App />);
  expect(await screen.findByText(
    "Amberwall's certificate changed — after a reinstall, a rebuilt data folder or a replaced certificate — " +
      "and this browser still expects the old one. Press Try again first: your browser should then warn you " +
      "about the new certificate, and you can accept it. If it doesn't, clear this site's data, then open " +
      "Amberwall again and accept its certificate.",
  )).toBeInTheDocument();
  expect(screen.getByText(
    "Safari on a Mac: Safari → Settings → Privacy → Manage Website Data, find this address, then Remove. " +
      "Then quit Safari and open it again.",
  )).toBeInTheDocument();
  expect(screen.getByText(
    "Safari on iPhone or iPad: Settings → Safari → Advanced → Website Data, find this address, then Delete. " +
      "Then close Safari completely — swipe it away in the app switcher — and open Amberwall again.",
  )).toBeInTheDocument();
});

test("the unreachable screen carries the footer", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).endsWith("/auth/me")) return Promise.reject(new TypeError("gone"));
    return new Response("{}", { status: 200 });
  }));
  render(<App />);
  await screen.findByRole("heading", { name: /can't be reached/ });
  expect(screen.getByRole("contentinfo")).toHaveTextContent("Free software under the AGPL");
});

// --- Task 4: the shell -----------------------------------------------------

// The shell renders a real screen behind it; /rules with no rules is the
// cheapest known-good one (the D14 test above), /dashboard the one the
// heading rule is about. The shell adds reads of its own: /status for the
// bell's count, /router for the drawer's identity line (only when the drawer
// opens), and the Dashboard's DNS summary when the path is /dashboard.
async function renderShell(status: unknown | "fail" = { alarms: { new: 0 } }, path = "/rules") {
  window.history.pushState({}, "", path);
  vi.stubGlobal("EventSource", class { addEventListener() {} close() {} } as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.endsWith("/auth/me")) return new Response(JSON.stringify({ id: 1, name: "ajay", totpEnabled: false }), { status: 200 });
    if (u.endsWith("/status")) {
      if (status === "fail") return new Response("{}", { status: 500 });
      return new Response(JSON.stringify(status), { status: 200 });
    }
    if (u.endsWith("/rules")) return new Response(JSON.stringify({ rules: [], pending: false }), { status: 200 });
    // /alarms?state=new — the screen's default filter rides on the query.
    if (u.includes("/alarms")) return new Response("[]", { status: 200 });
    if (u.endsWith("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    }
    if (u.includes("/devices") || u.includes("/groups")) return new Response("[]", { status: 200 });
    // Settings' own reads, for tests that render it under the shell: empty
    // lists, and "{}" objects where the screen only checks truthiness.
    if (u.includes("/notify/channels") || u.includes("/users")) return new Response("[]", { status: 200 });
    if (u.endsWith("/settings/retention") || u.endsWith("/settings/updates")) return new Response("{}", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<App />);
  // The shell is up — its own h1 is the one guaranteed heading, whatever the
  // screen behind it is still loading.
  await screen.findByRole("heading", { level: 1 });
}

// §4.1's ruling, pinned where it will be inherited from: the bar that names
// the screen IS the page's heading. Exactly one h1 per rendered page, it is
// the shell's, and it carries the household name for where they are.
test("the page's only h1 is the shell's, and it names the screen", async () => {
  await renderShell({
    router: { configured: true, reachable: true, lastPollAt: new Date().toISOString() },
    wan: { state: "up", interface: "ether1", rxBps: 1_250_000, txBps: 125_000 },
    health: { cpu: 7, memFree: 700_000_000, memTotal: 1_073_741_824, uptimeSeconds: 86_400, temperature: 38 },
    devices: { online: 5, total: 12 },
    alarms: { new: 0 },
    threats: { blockedLastDay: 12, devicesLastDay: 2 },
    usage: { topTalkers: [{ deviceId: 1, name: "Ajay's laptop", upBps: 1200, downBps: 8_400_000 }],
      today: { up: 640_000_000, down: 3_100_000_000, routerUp: 700_000_000, routerDown: 3_600_000_000 } },
    amberwall: { problem: "" },
  }, "/dashboard");
  await screen.findByText("5 of 12 online");
  const h1s = screen.getAllByRole("heading", { level: 1 });
  expect(h1s).toHaveLength(1);
  expect(h1s[0]).toHaveTextContent("Home");
  expect(h1s[0]).toHaveClass("aw-appbar-title");
});

// The footer (docs spec DL2): the shell carries it below the screen, on
// every signed-in screen, phone and desktop.
test("the shell carries the footer below the screen", async () => {
  await renderShell();
  const footer = screen.getByRole("contentinfo");
  expect(footer).toHaveTextContent("Free software under the AGPL");
  expect(footer).toHaveTextContent("Source code");
  expect(screen.getAllByRole("contentinfo")).toHaveLength(1);
  // "Below the screen" is an order, not a presence: the footer must follow
  // <main> in the document, so a footer hoisted above the app bar fails here.
  const main = document.querySelector("main")!;
  expect(main.compareDocumentPosition(footer) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
});

test("the tab bar is exactly the four household destinations, and aria-current marks the page alone", async () => {
  await renderShell();
  const nav = screen.getByRole("navigation", { name: "Main" });
  const tabs = within(nav).getAllByRole("link");
  expect(tabs.map((t) => t.textContent)).toEqual(["Home", "Devices", "Protect", "Rules"]);
  expect(tabs.map((t) => t.getAttribute("href"))).toEqual(["/dashboard", "/devices", "/protect", "/rules"]);
  // The page is Rules; its tab carries the one aria-current, and no other.
  expect(tabs[3]).toHaveAttribute("aria-current", "page");
  for (const t of tabs.slice(0, 3)) expect(t).not.toHaveAttribute("aria-current");
});

// §4.1 via Q1: the bell is the only route to Alerts on a phone, so it renders
// at every count. At zero the pill is gone but the button is not. The count
// arrives from /status after the shell, so these find, not get.
test("the bell renders at zero alarms, named none new, with no pill", async () => {
  await renderShell();
  const bell = await screen.findByRole("button", { name: "Alerts, none new" });
  expect(bell.querySelector(".aw-iconbtn-badge")).toBeNull();
});

test("the bell carries the unacknowledged count in words", async () => {
  await renderShell({ alarms: { new: 3 } });
  await screen.findByRole("button", { name: "Alerts, 3 new" });
});

// A failed count read may not vanish the bell (it is the only route to
// Alerts) and may not claim a number it does not have.
test("a failed count read leaves the bell rendered and plainly named", async () => {
  await renderShell("fail");
  await screen.findByRole("button", { name: "Alerts" });
});

test("the bell is the route to Alerts", async () => {
  await renderShell();
  await userEvent.click(await screen.findByRole("button", { name: "Alerts, none new" }));
  expect(await screen.findByRole("group", { name: "State filter" })).toBeInTheDocument();
  expect(window.location.pathname).toBe("/alerts");
});

// §4.3: the drawer is a modal dialog opened by the hamburger; Escape closes
// it and focus returns to the hamburger — a keyboard user is never dumped at
// the top of the document.
test("the drawer opens from the hamburger, and Escape closes it back onto the hamburger", async () => {
  await renderShell();
  const menu = screen.getByRole("button", { name: "Menu" });
  await userEvent.click(menu);
  const panel = screen.getByRole("dialog", { name: "Menu" });
  expect(panel).toHaveAttribute("aria-modal", "true");
  expect(panel).toHaveFocus();
  await userEvent.keyboard("{Escape}");
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(menu).toHaveFocus();
});

// The drawer's rows are the household's names, and the three destinations
// that had only developer names until now get their first navigation entry:
// "Manage configuration" is Maintain, "Remote access" is VPN, "Set up a
// router" is Takeover (§4.3).
test("the drawer navigates by the household names", async () => {
  await renderShell();
  await userEvent.click(screen.getByRole("button", { name: "Menu" }));
  const panel = screen.getByRole("dialog", { name: "Menu" });
  const href = (label: string) => within(panel).getByRole("link", { name: label }).getAttribute("href");
  expect(href("Network")).toBe("/network");
  expect(href("Router")).toBe("/router");
  expect(href("Remote access")).toBe("/vpn");
  expect(href("Manage configuration")).toBe("/maintain");
  expect(href("Set up a router")).toBe("/takeover");
  // Ruling E: People stays on Settings, and its row points at the People
  // SECTION of that page — not at the route both rows used to share.
  expect(href("People")).toBe("/settings#people");
  expect(href("Settings")).toBe("/settings");
});

// Finding (fix round 1): the drawer's rows were plain Links and never
// carried aria-current at all — the tab bar and the sidebar mark the page;
// the phone drawer did not. A screen-reader user opening the drawer could
// not tell which page they were on. Same rule as the sidebar's, including
// the section rule, so People and Settings are never both current there.
test("the drawer marks the page it is on, and never both of the People/Settings pair", async () => {
  await renderShell(undefined, "/settings");
  await userEvent.click(screen.getByRole("button", { name: "Menu" }));
  const panel = screen.getByRole("dialog", { name: "Menu" });
  expect(within(panel).getByRole("link", { name: "Settings" })).toHaveAttribute("aria-current", "page");
  expect(within(panel).getByRole("link", { name: "People" })).not.toHaveAttribute("aria-current");
  expect(within(panel).getByRole("link", { name: "Network" })).not.toHaveAttribute("aria-current");
  // The drawer closes on the tap; on the People section the OTHER row of
  // the pair is current.
  await userEvent.click(within(panel).getByRole("link", { name: "People" }));
  await waitFor(() => expect(window.location.hash).toBe("#people"));
  await userEvent.click(screen.getByRole("button", { name: "Menu" }));
  const panel2 = screen.getByRole("dialog", { name: "Menu" });
  expect(within(panel2).getByRole("link", { name: "People" })).toHaveAttribute("aria-current", "page");
  expect(within(panel2).getByRole("link", { name: "Settings" })).not.toHaveAttribute("aria-current");
});

// The gate screens return before the shell: no app bar, no tab bar, none of
// the tab bar's bottom clearance — they are not pages inside the app.
test("the pre-auth screens render without the shell", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.endsWith("/auth/me")) return new Response(JSON.stringify({ error: "unauthorized" }), { status: 401 });
    if (u.endsWith("/auth/state")) return new Response(JSON.stringify({ setupDone: true }), { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<App />);
  expect(await screen.findByRole("button", { name: "Sign in" })).toBeInTheDocument();
  expect(screen.queryByRole("navigation", { name: "Main" })).toBeNull();
  expect(document.querySelector(".aw-appbar")).toBeNull();
  expect(document.querySelector(".aw-tabs")).toBeNull();
});

// --- Task 5: the desktop shell ----------------------------------------------

// §4.4: above 1024 px the sidebar replaces the drawer and the tab bar, and
// the drawer is UNMOUNTED, never hidden — a display:none drawer leaves a
// keyboard user a focus trap with no visible panel. The mounting decision is
// the shell's own matchMedia read, and jsdom has no matchMedia (setupTests
// answers "phone"), so this test stubs a matching query and pins what
// mounts: the Main nav becomes the sidebar's twelve destinations with
// aria-current on the page's row, and no hamburger, no tab bar and above all
// no dialog survives. desktop.spec.ts proves the same in a real viewport,
// including across a live resize; this pins the mount logic itself.
test("above the breakpoint the sidebar mounts and the drawer, tab bar and hamburger unmount", async () => {
  window.history.pushState({}, "", "/rules");
  vi.stubGlobal("EventSource", class { addEventListener() {} close() {} } as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.endsWith("/auth/me")) return new Response(JSON.stringify({ id: 1, name: "ajay", totpEnabled: false }), { status: 200 });
    if (u.endsWith("/status")) return new Response(JSON.stringify({ alarms: { new: 0 } }), { status: 200 });
    if (u.endsWith("/rules")) return new Response(JSON.stringify({ rules: [], pending: false }), { status: 200 });
    if (u.includes("/devices") || u.includes("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  vi.stubGlobal("matchMedia", (query: string) => ({
    matches: query === "(min-width: 1024px)",
    media: query,
    onchange: null,
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  }));
  try {
    render(<App />);
    const sidebar = await screen.findByRole("navigation", { name: "Main" });
    const rows = within(sidebar).getAllByRole("link");
    expect(rows).toHaveLength(12);
    // /rules is the page: its sidebar row is the one aria-current marks.
    expect(within(sidebar).getByRole("link", { name: "Rules" })).toHaveAttribute("aria-current", "page");
    expect(within(sidebar).getByRole("link", { name: "Home" })).not.toHaveAttribute("aria-current");
    expect(screen.queryByRole("button", { name: "Menu" })).not.toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(document.querySelector(".aw-tabs")).toBeNull();
  } finally {
    // The stub must not leak into the tests after this one — they render
    // the phone shell and would find a sidebar instead of their tabs.
    vi.unstubAllGlobals();
  }
});

// Ruling E: People stays on Settings, and its row points at the People
// SECTION of that page rather than at the route — two rows to one route
// carried aria-current together. On /settings the Settings row is current
// and the People row is not; on /settings#people it is the other way
// round. Exactly one of the pair, always.
test("the People row points at its section, and only one of the pair is ever current", async () => {
  window.history.pushState({}, "", "/settings");
  vi.stubGlobal("EventSource", class { addEventListener() {} close() {} } as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.endsWith("/auth/me")) return new Response(JSON.stringify({ id: 1, name: "ajay", totpEnabled: false }), { status: 200 });
    if (u.endsWith("/status")) return new Response(JSON.stringify({ alarms: { new: 0 } }), { status: 200 });
    if (u.includes("/notify/channels") || u.includes("/users") || u.includes("/groups") || u.includes("/devices")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  vi.stubGlobal("matchMedia", (query: string) => ({
    matches: query === "(min-width: 1024px)",
    media: query,
    onchange: null,
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  }));
  try {
    render(<App />);
    const sidebar = await screen.findByRole("navigation", { name: "Main" });
    const settings = within(sidebar).getByRole("link", { name: "Settings" });
    const people = within(sidebar).getByRole("link", { name: "People" });
    expect(settings).toHaveAttribute("aria-current", "page");
    expect(people).not.toHaveAttribute("aria-current");
    await userEvent.click(people);
    await waitFor(() => expect(window.location.hash).toBe("#people"));
    expect(people).toHaveAttribute("aria-current", "page");
    expect(settings).not.toHaveAttribute("aria-current");
  } finally {
    vi.unstubAllGlobals();
  }
});

// --- Task 7: the draft tray (§5.1) -------------------------------------------

// On the desktop the tray is a band above the content, and the top bar
// carries the review affordance with the count — the one piece of the tray
// that lives in the shell rather than in a screen. Like the bell's count,
// the count travels in words, and a draft that cannot be read mounts
// nothing: a review button that says "Review & apply" with no number and no
// draft behind it would be this redesign's lying affordance.
test("the desktop top bar carries the review button with the count when a change is parked", async () => {
  window.history.pushState({}, "", "/rules");
  vi.stubGlobal("EventSource", class { addEventListener() {} close() {} } as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.endsWith("/auth/me")) return new Response(JSON.stringify({ id: 1, name: "ajay", totpEnabled: false }), { status: 200 });
    if (u.endsWith("/status")) return new Response(JSON.stringify({ alarms: { new: 0 } }), { status: 200 });
    if (u.endsWith("/rules")) return new Response(JSON.stringify({ rules: [], pending: false }), { status: 200 });
    if (u.endsWith("/draft/preview")) {
      return new Response(JSON.stringify({ opCount: 2, lines: [], ops: [], changes: [], findings: [], guard: "", guardText: "", liveHash: "", drift: [] }), { status: 200 });
    }
    if (u.includes("/devices") || u.includes("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  vi.stubGlobal("matchMedia", (query: string) => ({
    matches: query === "(min-width: 1024px)",
    media: query,
    onchange: null,
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  }));
  try {
    render(<App />);
    const review = await screen.findByRole("link", { name: "Review & apply 2 changes" });
    expect(review).toHaveAttribute("href", "/maintain");
    // It sits in the app bar, beside the bell — not in the page's content.
    expect(review.closest("header")?.className).toContain("aw-appbar");
  } finally {
    vi.unstubAllGlobals();
  }
});

// ── M5c (W4): a route change moves the focus to the page's name ────────────

// The shell hands useRouteFocus its own h1, the page's name. The rules are
// pinned in components/useRouteFocus.test.tsx and, in a real browser, in
// e2e/route-focus.spec.ts; these pin the wiring. Flush, then assert once.
test("a tab moves the focus to the page's name", async () => {
  await renderShell();
  const nav = screen.getByRole("navigation", { name: "Main" });
  await userEvent.click(within(nav).getByRole("link", { name: "Devices" }));
  const h1 = await screen.findByRole("heading", { level: 1, name: "Devices" });
  await act(async () => {});
  expect(document.activeElement).toBe(h1);
});

test("a drawer row lands the focus on the page's name, not back on the hamburger", async () => {
  await renderShell();
  await userEvent.click(screen.getByRole("button", { name: "Menu" }));
  await userEvent.click(within(screen.getByRole("dialog", { name: "Menu" })).getByRole("link", { name: "Settings" }));
  const h1 = await screen.findByRole("heading", { level: 1, name: "Settings" });
  await act(async () => {});
  expect(document.activeElement).toBe(h1);
});

test("the People row lands the focus on the People heading", async () => {
  await renderShell();
  await userEvent.click(screen.getByRole("button", { name: "Menu" }));
  await userEvent.click(within(screen.getByRole("dialog", { name: "Menu" })).getByRole("link", { name: "People" }));
  const people = await screen.findByRole("heading", { level: 2, name: "People" });
  await act(async () => {});
  expect(document.activeElement).toBe(people);
});

test("a hash that cannot be decoded leaves the page up; it used to blank the whole app", async () => {
  await renderShell(undefined, "/settings#%E0%A4%A");
  await act(async () => {});
  expect(screen.getByRole("heading", { level: 1, name: "Settings" })).toBeInTheDocument();
});
