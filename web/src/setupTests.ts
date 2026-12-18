import "@testing-library/jest-dom/vitest";
import { toBeDisabled as rawToBeDisabled, toBeEnabled as rawToBeEnabled } from "@testing-library/jest-dom/matchers";
import { takeFocusViolations } from "./test/focusGuard";

// After Ruling N (Wave B1), no <button> in this app ever carries the
// `disabled` attribute — the library buttons render aria-disabled="true",
// and raw buttons that disable themselves in flight carry it by hand — so
// jest-dom's toBeDisabled()/toBeEnabled() (which read only the attribute)
// pass unconditionally on every button, whatever the component actually
// does. Both matchers now fail on a button target and point at the
// re-expression; every other element (raw precondition-disabled inputs,
// selects, fieldsets, options) keeps the native matcher.
const buttonMessage =
  'a <button> never carries `disabled` after Ruling N (Wave B1), so this assertion cannot fail — assert aria-disabled instead: toHaveAttribute("aria-disabled", "true") or not.toHaveAttribute("aria-disabled")';
expect.extend({
  toBeDisabled(received: HTMLElement) {
    if (received instanceof HTMLElement && received.tagName === "BUTTON") {
      return { pass: false, message: () => buttonMessage };
    }
    return rawToBeDisabled.call(this, received);
  },
  toBeEnabled(received: HTMLElement) {
    if (received instanceof HTMLElement && received.tagName === "BUTTON") {
      return { pass: false, message: () => buttonMessage };
    }
    return rawToBeEnabled.call(this, received);
  },
});

// The focus guard (Wave B1): in a real browser a focused control that gains
// `disabled` drops focus to <body>, and .focus() on a disabled element is a
// no-op — jsdom applies no focus fix-up, so this class of defect is invisible
// to every assertion below. The guard (src/test/focusGuard.ts) records the
// hits at the moment of mutation; afterEach fails the test carrying them.
// No allowlist: every guard hit is a real focus loss in a real browser.
afterEach(() => {
  const hits = takeFocusViolations();
  if (hits.length > 0) {
    const lines = hits.map((h) => `  - ${h.description} (in "${h.test}")`).join("\n");
    throw new Error(
      `the focus guard caught ${hits.length === 1 ? "a focus loss" : `${hits.length} focus losses`} ` +
        `(a focused element gained disabled, or .focus() was called on a disabled element) ` +
        `— in a real browser focus lands on <body> or does not move at all:\n${lines}`,
    );
  }
});

// jsdom implements no matchMedia, and the shell reads it for the desktop
// breakpoint (§4.4; App.tsx's DESKTOP query). "No match at any width" — the
// phone shell — is the right default: every screen task inherits the phone
// shell, and the desktop shell's mounting is pinned where real viewports
// decide it, in e2e (desktop.spec.ts). A test that wants the desktop shell
// stubs matchMedia itself (App.test.tsx, Task 5).
window.matchMedia = ((query: string) => ({
  matches: false,
  media: query,
  onchange: null,
  addEventListener: () => {},
  removeEventListener: () => {},
  addListener: () => {},
  removeListener: () => {},
  dispatchEvent: () => false,
})) as unknown as typeof window.matchMedia;

// jsdom implements no layout, so scrollIntoView does not exist — but the
// shell calls it on every navigation (App.tsx's scrollToHash, finding:
// a hash destination never scrolled). A no-op here keeps every shell
// render alive; whether a scroll HAPPENS is decided in a real browser and
// pinned in e2e (shell.spec.ts), which is the only place a scroll can be
// observed at all.
Element.prototype.scrollIntoView = () => {};

// jsdom implements no EventSource either, and every test that renders the
// app (the shell or a screen) opens the SSE feed through openStream(). That
// used to make the binding's presence a per-test concern: App.test's
// "above the breakpoint" test stubbed EventSource and restored all globals
// in its finally, so any stream effect flushing after that unstub — a race
// the scheduler loses under load — threw "ReferenceError: EventSource is
// not defined" (observed once in B3's gate run; driven on demand by wave
// C's probe). A file-lifetime no-op default closes the class: the binding
// ALWAYS exists, vi.unstubAllGlobals() restores to this stub rather than to
// nothing, and a test that needs to CONTROL the stream (the FakeEventSource
// files) stubs over it exactly as before — its unstub now lands back on the
// default, never on undefined.
window.EventSource = class {
  addEventListener() {}
  close() {}
} as unknown as typeof window.EventSource;

// React reports two defect classes ONLY as console lines, which no
// assertion reads and no gate saw — a <p> inside a <p> (validateDOMNesting;
// React 19's wording is "In HTML, <x> cannot be a child of <y>") and a
// state update outside act(). Both fail the test that owns them now.
//
// The interception point took three driven attempts to get right (probe
// logs 17): a setup-level property patch, a beforeEach patch and even a
// property accessor are ALL defeated, because vitest swaps the console
// OBJECT per test for its own log capture — the patch kept landing on an
// orphaned object. Defending the BINDING is what holds: a global getter
// hands every reader — React included — the guarding console, whoever
// assigns `console` last. Other methods forward to whatever console is
// current, so vitest's own reporting is untouched.
//
// R-C-5: a guard must never fail the wrong test. The hit's test name is
// captured at EMIT time; afterEach charges a hit only to the test that is
// ending and whose recorded name matches; anything else — no current test,
// or a name belonging to a test that has already ended (a late flush
// landing between tests) — is NOT charged to a stranger: afterAll reports
// it against the file, naming the recorded origin, and the failure message
// says which of the two classes of charge it was.
type GuardedHit = { test: string | null; message: string; charged: boolean };
const guardedConsoleFails: GuardedHit[] = [];
const currentConsole = console;
const guardedError = (...args: unknown[]) => {
  const message = args.map((a) => (typeof a === "string" ? a : "")).join(" ");
  // React 19 dropped the "validateDOMNesting:" prefix; its nesting warning
  // now reads "In HTML, <x> cannot be a child of <y>" — both phrasings and
  // the act warning are matched here.
  if (/validateDOMNesting|not wrapped in act\(\.\.\.\)|In HTML, .* cannot be a (?:child|descendant) of </.test(message)) {
    guardedConsoleFails.push({ test: expect.getState().currentTestName ?? null, message: message.split("\n")[0], charged: false });
  }
  currentConsole.error(...args);
};
const guardedConsole = new Proxy(currentConsole, {
  get(target, prop) {
    if (prop === "error") return guardedError;
    const value = Reflect.get(target, prop, target);
    return typeof value === "function" ? value.bind(target) : value;
  },
});
Object.defineProperty(globalThis, "console", {
  configurable: true,
  get: () => guardedConsole,
  set: () => {},
});

beforeEach(() => {
  // Hits accumulate for the whole file on purpose: a warning that lands
  // between tests belongs to no one currently running, and only afterAll
  // can say so. Per-test charging below consumes exactly what it fails on.
});

afterEach(() => {
  const ending = expect.getState().currentTestName ?? null;
  const own = guardedConsoleFails.filter((h) => !h.charged && h.test !== null && h.test === ending);
  own.forEach((h) => { h.charged = true; });
  if (own.length > 0) {
    throw new Error(
      `React reported ${own.length === 1 ? "a console error" : `${own.length} console errors`} ` +
      `in THIS test's own output (charged to the test that is ending):\n` +
      own.map((h) => `  - ${h.message}`).join("\n"),
    );
  }
});

afterAll(() => {
  const orphans = guardedConsoleFails.filter((h) => !h.charged);
  guardedConsoleFails.length = 0;
  if (orphans.length > 0) {
    throw new Error(
      `React reported ${orphans.length === 1 ? "a console error" : `${orphans.length} console errors`} ` +
      `OUTSIDE any test's own window — charged to this FILE (R-C-5: never to a stranger), ` +
      `each named by the test recorded as current when it was emitted:\n` +
      orphans.map((h) => `  - [origin: ${h.test ?? "no current test"}] ${h.message}`).join("\n"),
    );
  }
});