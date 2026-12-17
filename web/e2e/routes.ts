import { expect, type Page } from "@playwright/test";
import { mockAPI, mockTakeoverReview } from "./mocks";

// The one route list every whole-page check shares (Wave B2 §0). Wave A's
// every-route overflow check kept its own hand-kept list; the focus sweep
// (§3 of the B2 brief) needs the same routes, and Wave C will check this
// module against App.tsx's routes so a new route cannot silently escape
// either guard. `ready` is each route's data-derived signal: content that
// exists only once the screen's own first read has landed. Without it the
// measurement races the read — h1 renders from the shell immediately, and a
// check against a half-loaded page checks nothing.
//
// But one read is not the whole page: most routes make several (/devices/1
// reads the device, its lookups, usage, destinations and threats), and
// content from a LATER read is exactly what can widen the page or move a
// focus assertion. So every check calls `settle` after `ready` (and after
// any act): no /api request in flight, two animation frames, then 150 ms
// without a DOM mutation, capped at 3 s.
export type RouteDef = {
  route: string;
  label: string;
  loggedIn?: boolean;
  ready: (p: Page) => Promise<void>;
  mock?: (p: Page) => Promise<void>;
  act?: (p: Page) => Promise<void>;
};

export const routes: RouteDef[] = [
  { route: "/dashboard", label: "Dashboard", ready: (p) => p.getByText("Router health").waitFor() },
  { route: "/devices", label: "Devices", ready: (p) => p.getByText("Ajay's laptop").waitFor() },
  { route: "/devices/1", label: "Device detail", ready: (p) => p.getByRole("heading", { name: "Same device, different address?" }).waitFor() },
  { route: "/protect", label: "Protect", ready: (p) => p.getByRole("button", { name: /Allow this name/ }).first().waitFor() },
  { route: "/rules", label: "Rules", ready: (p) => p.getByText("Minecraft at homework time").waitFor() },
  { route: "/network", label: "Network", ready: (p) => p.getByRole("button", { name: "Share MyHome-Guest" }).waitFor() },
  { route: "/alerts", label: "Alerts", ready: (p) => p.getByText("laptop").waitFor() },
  // The fingerprints are the fixture's real 64-hex values: this is the
  // route the review measured at +236 / +196 / +166 px, every visit.
  { route: "/router", label: "Router", ready: (p) => p.getByText(/Signed in as/).waitFor() },
  { route: "/vpn", label: "Remote access", ready: (p) => p.getByText("Ada's phone").waitFor() },
  { route: "/settings", label: "Settings", ready: (p) => p.getByText("My phone").first().waitFor() },
  { route: "/login", label: "Sign-in", loggedIn: false, ready: (p) => p.getByRole("button", { name: "Sign in" }).waitFor() },
  {
    route: "/maintain",
    label: "Maintain",
    ready: (p) => p.getByRole("button", { name: "Show what Amberwall tells your router" }).waitFor(),
    act: async (page) => {
      // Both command blocks render only on demand; a bare visit would
      // check nothing but the cards. The pending-change card's Diff adds
      // its own collapsed disclosure as soon as /draft/preview lands —
      // which the caller's settle after act guarantees — so the page is
      // measured with EVERY details opened, and the old `main pre` count
      // (2) is gone: it could only pass while the preview was still in
      // flight, i.e. against a page no household ever saw (Wave B1's
      // finding).
      await page.getByRole("button", { name: "Show what Amberwall tells your router" }).click();
      await page.getByRole("button", { name: "Show the router's own configuration" }).click();
    },
  },
  {
    route: "/takeover",
    label: "Take-over review",
    ready: (p) => p.getByRole("button", { name: "Continue" }).waitFor(),
    mock: mockTakeoverReview,
    act: async (page) => {
      // The household's own path onto the review step: Continue on the
      // network step, then open the script disclosure whose long lines
      // the review measured at +1,085 px.
      await page.getByRole("button", { name: "Continue" }).click();
      await page.getByText("Ready to set up your router").waitFor();
      await page.getByText("What Amberwall will send to your router").click();
      await page.locator("details pre").first().waitFor({ state: "visible" });
    },
  },
];

// installSettle instruments the page before it boots: a fetch counter for
// /api/v1 calls (the /stream EventSource is excluded — it is open for the
// page's whole life and would never quiesce) and a document-wide mutation
// timestamp. Together they are what `settle` reads.
export async function installSettle(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const w = window as unknown as { __awPending?: number; __awLastMutation?: number };
    w.__awPending = 0;
    w.__awLastMutation = Date.now();
    const orig = window.fetch.bind(window);
    window.fetch = async (...args: Parameters<typeof fetch>) => {
      const first = args[0];
      const url = typeof first === "string" ? first : first instanceof Request ? first.url : String(first);
      const tracked = url.includes("/api/v1/") && !url.includes("/api/v1/stream");
      if (tracked) w.__awPending = (w.__awPending ?? 0) + 1;
      try {
        return await orig(...args);
      } finally {
        if (tracked) w.__awPending = Math.max(0, (w.__awPending ?? 1) - 1);
      }
    };
    const stamp = () => {
      w.__awLastMutation = Date.now();
    };
    // The DOCUMENT, not documentElement: at document-start there is no
    // <html> yet, and a microtask retry loop would starve the parser that
    // was supposed to create it (measured: the page never loads). Observing
    // the document covers everything, including the root once parsed.
    new MutationObserver(stamp).observe(document, {
      subtree: true,
      childList: true,
      characterData: true,
      attributes: true,
    });
  });
}

// settle waits for the page to stop moving: no /api request in flight, two
// animation frames, then 150 ms without a DOM mutation. The 3 s cap is a
// bound, not an assertion: a page that will not settle still gets measured
// once, at whatever state it reached — the check after settle is the
// assertion, and this helper must never turn a slow page into a red test
// of its own.
export async function settle(page: Page): Promise<void> {
  await page
    .waitForFunction(() => (window as unknown as { __awPending?: number }).__awPending === 0, undefined, { timeout: 3000 })
    .catch(() => {});
  await page.evaluate(async () => {
    const { promise, resolve } = Promise.withResolvers<void>();
    requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
    await promise;
    const w = window as unknown as { __awPending?: number; __awLastMutation?: number };
    const deadline = Date.now() + 3000;
    while (Date.now() < deadline) {
      const last = w.__awLastMutation;
      await new Promise((r) => setTimeout(r, 150));
      if (w.__awLastMutation === last && (w.__awPending ?? 0) === 0) return;
    }
  });
}

// openRoute is the one way a whole-page check arrives at a route: viewport,
// settle instrumentation, mocks, navigation, the shell's h1, the route's
// own ready signal, the route's act, and a settle — in that order. The
// overflow check and the focus sweep share it, so both measure the same
// settled page.
export async function openRoute(
  page: Page,
  def: RouteDef,
  opts: {
    viewport?: { width: number; height: number };
    afterSettle?: (p: Page) => Promise<void>;
    /** layered write mocks (registered after mockAPI, so their routes win) */
    mocks?: ((p: Page) => Promise<void>)[];
  } = {},
): Promise<void> {
  if (opts.viewport) await page.setViewportSize(opts.viewport);
  await installSettle(page);
  await mockAPI(page, { loggedIn: def.loggedIn ?? true });
  for (const m of [...(def.mock ? [def.mock] : []), ...(opts.mocks ?? [])]) await m(page);
  await page.goto(def.route);
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await def.ready(page);
  await settle(page);
  if (def.act) {
    await def.act(page);
    await settle(page);
  }
  if (opts.afterSettle) {
    await opts.afterSettle(page);
    await settle(page);
  }
}

// openDetails is what a whole-page check does about collapsed disclosures:
// everything they hide is part of the page a household can reach, so every
// <details> in the main content is opened before the page is measured.
export async function openDetails(page: Page): Promise<void> {
  await page.evaluate(() => {
    document.querySelectorAll("main details").forEach((d) => {
      (d as HTMLDetailsElement).open = true;
    });
  });
}
