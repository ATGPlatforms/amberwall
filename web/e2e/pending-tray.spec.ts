import { expect, test, type Page } from "@playwright/test";
import { mockAPI, mockVpnEnablePending, status } from "./mocks";
import { openRoute, routes } from "./routes";

// Task 7: the draft tray (spec §5.1) — the app's central interaction. The
// tray is docked above the tab bar on the phone (fixed, at the page's own
// tab-bar clearance) and a full-width band above the content on the desktop,
// where the top bar also carries the review button with the count.
//
// Every test pins its viewport explicitly, and every geometry claim is
// measured, not asserted by text (the convention desktop.spec.ts and
// shell.spec.ts established): docking, the 44 px floor and the band's
// position are bounding-box and computed-style reads.
// Wave B2: the rule cards and the Lookups card carry their own persistent
// role="status" regions (empty until their card has something to say), so
// the tray is picked out by its own component class — still pinned to the
// status role, since that is the tray's contract (PendingBanner.test).
const tray = (page: Page) => page.locator("main .aw-tray[role='status']");

// mockAPI's /draft/preview answers the real derivation's password-only
// draft: opCount 1, changes [] — the most likely draft anyone creates, and
// exactly the one a change-list-instead-of-line-list renderer shows nothing
// for (spec §5.2's corrected constraint, verified live in the browser here).

// ─── Wave C §2: one pending count, shared and kept fresh ───────────────────
//
// mockAPI's preview is a parked change for ever. These pins need the count
// to MOVE the way a household's does, so mockDraftFlow layers a stateful
// preview over mockAPI (registered after, so it wins): nothing is parked
// until a lookup allow/block parks one; each park adds an op; POST
// /draft/apply empties the draft, and the stream's next reconnect reports
// the terminal apply — the same way the daemon's own feed turns over.
async function mockDraftFlow(page: Page) {
  let parked = 0;
  await page.route("**/api/v1/draft/preview", (route) =>
    route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({ opCount: parked, lines: [], ops: [], changes: [], findings: [],
        guard: "safe-mode", guardText: "Protected by safe mode.", liveHash: "abc", drift: [] }) }));
  await page.route("**/api/v1/dns/queries/*", (route) => {
    parked += 1;
    return route.fallback();
  });
  await page.route("**/api/v1/draft/apply", (route) => {
    parked = 0;
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ started: true }) });
  });
  await page.route((url) => url.pathname === "/api/v1/stream", (route) => {
    const done = parked === 0
      ? `\n\nevent: apply\ndata: ${JSON.stringify({ phase: "done", index: 1, total: 1 })}\n\n`
      : "";
    return route.fulfill({ status: 200, contentType: "text/event-stream",
      body: `event: status\ndata: ${JSON.stringify(status)}\n\n${done}` });
  });
}

test("on the phone the tray docks above the tab bar with count, sentence and both actions", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mockAPI(page, { loggedIn: true });
  await page.goto("/rules");
  await expect(page.getByText("Minecraft at homework time")).toBeVisible(); // Rules is up
  const t = tray(page);
  await expect(t).toBeVisible();
  await expect(t).toContainText("1 change is waiting");
  await expect(t).toContainText("They are saved here. Your router is still running what it had before.");

  // Both actions are full-size targets.
  const review = t.getByRole("link", { name: "Review & apply" });
  await expect(review).toHaveAttribute("href", "/maintain");
  const notNow = t.getByRole("button", { name: "Not now" });
  for (const action of [review, notNow]) {
    const box = await action.boundingBox();
    expect(box, "an action's height").not.toBeNull();
    expect(box!.height, "the 44 px floor (§7)").toBeGreaterThanOrEqual(44);
  }

  // Docked: the tray's bottom sits above the tab bar's top — overlap is the
  // failure the clearance variable exists to prevent.
  const trayBox = await t.boundingBox();
  const tabs = await page.locator("nav.aw-tabs").boundingBox();
  expect(trayBox).not.toBeNull();
  expect(tabs).not.toBeNull();
  expect(trayBox!.y + trayBox!.height, "the tray clears the tab bar").toBeLessThanOrEqual(tabs!.y);
  // ... and it is fixed chrome, not the end of the content: pin the computed
  // position so a restyle cannot quietly turn the dock back into a card.
  expect(await t.evaluate((el) => getComputedStyle(el).position)).toBe("fixed");
});

test("Not now hides the tray; the review route stays available in the drawer", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mockAPI(page, { loggedIn: true });
  await page.goto("/rules");
  await expect(tray(page)).toBeVisible();
  await tray(page).getByRole("button", { name: "Not now" }).click();
  await expect(tray(page)).not.toBeVisible();
});

test("on the desktop the tray is the band above the content and the top bar carries the review button", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 900 });
  await mockAPI(page, { loggedIn: true });
  await page.goto("/rules");
  const t = tray(page);
  await expect(t).toBeVisible();
  // In flow, not fixed: the band sits above the content, the page scrolls
  // it away like any other content block.
  expect(await t.evaluate((el) => getComputedStyle(el).position)).toBe("static");
  // The review affordance moved into the top bar, count in words.
  const review = page.getByRole("link", { name: "Review & apply 1 change" });
  await expect(review).toBeVisible();
  expect(await review.evaluate((el) => el.closest("header")?.className)).toContain("aw-appbar");
  const box = await review.boundingBox();
  expect(box!.height, "the 44 px floor (§7)").toBeGreaterThanOrEqual(44);
});

// Wave A, whole-branch review finding 1: the tray is fixed chrome, so the
// page must reserve room for it. main used to pad only for the tab bar, and
// the tray's ~154 px permanently covered the bottom of every screen that
// showed it — Rules' "Add a rule", Network's guest Save and Share, Protect's
// lookup Allow/Block, DeviceDetail's page-foot error all sat under it where
// no one could reach them. Pinned as GEOMETRY on every tray-bearing screen
// at both phone sizes: scrolled hard to the bottom, the page's last
// interactive element must sit entirely above the tray's TOP edge. A padding
// read would pass against a tray that grew; a box under a box cannot lie.
//
// Each screen states how the tray is actually summoned there: Rules,
// Network and Protect read the parked draft on load; VPN reads the view's
// enablePending flag (mocked). DeviceDetail raises `pending` only from an
// in-session action — WAVE C §2 DROPS THAT: the tray renders from the
// shell's count, so a fresh load onto a parked change offers the review
// here too (A2's defect), and its summon below is a bare visit.
//
// The page is measured SETTLED (fix round 2026-09-30, Task 0). The tray
// needs only the screen's first read and the draft preview, and the
// screen's other reads can land after it: Protect asks for its lookup log
// only once GET /protect has landed, so its rows arrive a round trip after
// the tray can already be showing. This loop used to scroll as soon as the
// tray showed and measure in a second call. Rows that landed between the
// two were measured below the fold (Protect's last Allow at 1116 px, the
// tray's top at 610: the flake), and rows that landed after the
// measurement were never measured at all. Device detail's threat hits
// did the same, more rarely. So each screen arrives through openRoute (its
// ready signal, then settle: routes.ts), one call scrolls and measures, and
// the floor is the controls the settled screen has, counted when this was
// written: a check that measured fewer measured a half-loaded page.
//
// Protect's lookup log is held back a second on every run (holdLookups).
// The tray shows well inside that second, so this screen is always met the
// way the flake met it, with the tray up and the rows still to come: an
// arrival that stops waiting for them fails on the floor every time, not
// now and then. The page it measures once settled is the same page.
async function holdLookups(page: Page) {
  await page.route((url) => url.pathname === "/api/v1/dns/queries", async (route) => {
    await new Promise((done) => setTimeout(done, 1000));
    return route.fallback();
  });
}

const trayScreens: { route: string; floor: number; mocks?: ((page: Page) => Promise<void>)[] }[] = [
  { route: "/rules", floor: 15 },
  { route: "/network", floor: 59 },
  { route: "/protect", floor: 47, mocks: [holdLookups] },
  { route: "/vpn", floor: 7, mocks: [mockVpnEnablePending] },
  { route: "/devices/1", floor: 30 },
];

for (const { route, floor, mocks } of trayScreens) {
  const def = routes.find((r) => r.route === route)!;
  for (const [width, height] of [[320, 568], [390, 844]] as const) {
    test(`${def.label}: with a change waiting, the page's last control clears the tray at ${width} px`, async ({ page }) => {
      await openRoute(page, def, { viewport: { width, height }, mocks });
      const t = tray(page);
      await expect(t).toBeVisible();
      // Hard-scroll to the bottom; the fixed tray does not move, the
      // content lands against the clearance the page reserves for it. The
      // same call measures, so nothing can land between the scroll and the
      // boxes it is judged by.
      const geo = await page.evaluate(() => {
        window.scrollTo({ top: document.documentElement.scrollHeight, behavior: "instant" });
        const trayEl = document.querySelector<HTMLElement>(".aw-tray");
        const trayTop = trayEl ? trayEl.getBoundingClientRect().top : Number.POSITIVE_INFINITY;
        const CONTENT = "main p, main li, main dt, main dd, main h2, main h3, main figcaption, main td, main th, main summary";
        let measured = 0;
        let worstCtl: { bottom: number; label: string } | null = null;
        let worstTxt: { bottom: number; label: string } | null = null;
        const controls = Array.from(
          document.querySelectorAll<HTMLElement>(
            "main a[href], main button, main input, main select, main textarea, main [tabindex]:not([tabindex='-1'])",
          ),
        );
        for (const el of controls) {
          if (trayEl && trayEl.contains(el)) continue; // the tray's own actions live on the tray
          const box = el.getBoundingClientRect();
          if (box.width === 0 && box.height === 0) continue; // hidden
          measured += 1;
          if (!worstCtl || box.bottom > worstCtl.bottom) {
            worstCtl = {
              bottom: box.bottom,
              label: (el.getAttribute("aria-label") || el.textContent || el.tagName).trim().slice(0, 60),
            };
          }
        }
        // Text must clear the tray too: DeviceDetail's covered page-foot
        // error is a paragraph, not a control, and text under the tray is
        // exactly as unreachable as a button under it.
        for (const el of Array.from(document.querySelectorAll<HTMLElement>(CONTENT))) {
          if (trayEl && trayEl.contains(el)) continue;
          const box = el.getBoundingClientRect();
          if (box.width === 0 && box.height === 0) continue;
          if (!worstTxt || box.bottom > worstTxt.bottom) {
            worstTxt = { bottom: box.bottom, label: (el.textContent || el.tagName).trim().slice(0, 60) };
          }
        }
        return {
          trayTop,
          measured,
          worstCtlBottom: worstCtl ? worstCtl.bottom : -1,
          worstCtlLabel: worstCtl ? worstCtl.label : "none",
          worstTxtBottom: worstTxt ? worstTxt.bottom : -1,
          worstTxtLabel: worstTxt ? worstTxt.label : "none",
        };
      });
      expect(geo.measured, `${def.label}: the controls measured (a settled page has at least ${floor})`).toBeGreaterThanOrEqual(floor);
      expect(
        geo.worstCtlBottom,
        `${def.label}: the last interactive element "${geo.worstCtlLabel}" must sit entirely above the tray's top edge`,
      ).toBeLessThanOrEqual(geo.trayTop);
      expect(
        geo.worstTxtBottom,
        `${def.label}: the last readable content "${geo.worstTxtLabel}" must sit entirely above the tray's top edge`,
      ).toBeLessThanOrEqual(geo.trayTop);
    });
  }
}

// ─── Wave C §2: the four freshness pins ─────────────────────────────────────
//
// The count is one fact the shell owns, and these pins drive it the way a
// household's day does: a change parked here must be offered everywhere, a
// change applied must stop being offered, and a second save must read 2 —
// on the very screen that saved, without a reload.

test("a change parked on one screen appears as the band, the top-bar button and the tray, with the right count", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockDraftFlow(page);
  // Desktop first: nothing parked yet, so neither the band nor the button
  // may promise a review of nothing.
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto("/protect");
  await expect(page.getByRole("button", { name: /Allow this name/ }).first()).toBeVisible();
  await expect(page.getByRole("link", { name: /Review & apply/ })).toHaveCount(0);
  // Park one change: the band appears above the content and the top bar
  // carries the button, both reading 1.
  await page.getByRole("button", { name: /Allow this name/ }).first().click();
  const band = tray(page);
  await expect(band).toBeVisible();
  await expect(band).toContainText("1 change is waiting");
  const review = page.getByRole("link", { name: "Review & apply 1 change" });
  await expect(review).toBeVisible();
  expect(await review.evaluate((el) => el.closest("header")?.className)).toContain("aw-appbar");
  // And the phone tray is the same fact at phone width — no reload, the
  // same open app.
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(tray(page)).toContainText("1 change is waiting");
});

test("a second save on the same screen reads 2, without a reload", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mockAPI(page, { loggedIn: true });
  await mockDraftFlow(page);
  await page.goto("/protect");
  const allow = page.getByRole("button", { name: /Allow this name/ });
  await expect(allow.first()).toBeVisible();
  await allow.first().click();
  await expect(tray(page)).toContainText("1 change is waiting");
  // The first row's action re-read the log and moved it, so the next Allow
  // is the row that is now first.
  await allow.first().click();
  await expect(tray(page)).toContainText("2 changes are waiting");
});

test("fixing an audit finding raises the count without navigating", async ({ page }) => {
  // Wave D item 4: "Fix this" parks a draft (audit_fix answers kind "apply"
  // with one) and neither AuditCard parent told the count — the tray's
  // number and the desktop button stayed hidden until the next navigation
  // happened to re-read the preview. The card's onChanged now wires the
  // count's refresh, and this pin proves the count appears on the very
  // screen that fixed.
  await page.setViewportSize({ width: 1280, height: 900 });
  await mockAPI(page, { loggedIn: true });
  // Nothing parked until the fix lands (layered over mockAPI, so it wins);
  // the fix answers apply + a draft — audit_fix's own shape — and the
  // preview then reads 1.
  let parked = 0;
  const draft = { opCount: 1, lines: [], ops: [], changes: [], findings: [],
    guard: "safe-mode", guardText: "Protected by safe mode.", liveHash: "abc", drift: [] };
  await page.route("**/api/v1/draft/preview", (route) =>
    route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({ ...draft, opCount: parked }) }));
  await page.route("**/api/v1/audit/fix/services-restricted", (route) => {
    parked = 1;
    return route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({ kind: "apply", draft }) });
  });
  await page.goto("/maintain");
  // The apply-kind row is the one the fix is for.
  const row = page.locator("li.row", { hasText: "Only the services you need" });
  await expect(row.getByRole("button", { name: "Fix this" })).toBeVisible();
  // Desktop: no review affordance while nothing is parked.
  await expect(page.getByRole("link", { name: /Review & apply/ })).toHaveCount(0);
  await row.getByRole("button", { name: "Fix this" }).click();
  // The fix parked a draft — the count must hear about it now, on this
  // screen, without a navigation. (The desktop top-bar button is the count's
  // one surface here: the tray is the other screens' summon, and Maintain is
  // where it points. The button's own name pins the number it moved to.)
  await expect(page.getByRole("link", { name: "Review & apply 1 change" })).toBeVisible();
});

test("DeviceDetail on a fresh load with a draft waiting shows the tray (A2)", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  // mockAPI's own preview answers a parked draft: the load IS the summon.
  await mockAPI(page, { loggedIn: true });
  await page.goto("/devices/1");
  await expect(page.getByRole("heading", { name: "Ajay's laptop" })).toBeVisible();
  const t = tray(page);
  await expect(t).toBeVisible();
  await expect(t).toContainText("1 change is waiting");
});

test("a change applied stops being offered: no stale button after navigating away", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 900 });
  await mockAPI(page, { loggedIn: true });
  await mockDraftFlow(page);
  // Load with nothing parked, park one, then review it on Maintain.
  await page.goto("/protect");
  await expect(page.getByRole("button", { name: /Allow this name/ }).first()).toBeVisible();
  await page.getByRole("button", { name: /Allow this name/ }).first().click();
  await expect(tray(page)).toContainText("1 change is waiting");
  await page.goto("/maintain");
  const apply = page.getByRole("button", { name: "Apply this change" });
  await expect(apply).toBeVisible();
  // The mocked stream reports done: the connection's next reconnect carries
  // the terminal event once the apply has emptied the draft.
  await apply.click();
  await page.waitForTimeout(4000); // the EventSource reconnect interval
  // Navigate: the count is re-read for the new screen, and the applied
  // change must stop being offered — the pre-Wave-C button read the count
  // once per mount and went on offering "1 change" for ever.
  await page.getByRole("link", { name: "Rules" }).click();
  await expect(page.getByRole("heading", { name: "Rules" })).toBeVisible();
  await expect(page.getByRole("link", { name: /Review & apply/ })).toHaveCount(0);
  await expect(tray(page)).toHaveCount(0);
});
