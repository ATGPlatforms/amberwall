import { expect, test, type Page } from "@playwright/test";
import { openRoute, routes } from "./routes";

// W1 (M5c spec §5.6): on a phone the tab bar is fixed over the bottom of
// the page, and while a change waits the docked tray is fixed above it. When
// Tab moves focus to a control below the fold, the browser scrolls it only
// just into view — flush with the bottom of the viewport, under that chrome,
// where no one can see what has focus. The root's scroll-padding-bottom is
// the chrome's height, so the browser stops short of it.
//
// Every route in the shared list is walked at 320 × 844, the narrowest phone
// width, with Tab from wherever the page left focus until focus comes back
// round to a stop it has already visited: every stop is visited once. Each
// stop outside the chrome must end above the chrome's top edge. jsdom lays
// nothing out, so this can only be measured here.

const PHONE = { width: 320, height: 844 };

// Each route's content stops, as counted when this spec was written: a walk
// that reaches fewer has stopped checking what it claims to check.
const FLOORS: Record<string, number> = {
  "/dashboard": 4,
  "/devices": 8,
  "/devices/1": 6,
  "/protect": 43,
  "/rules": 15,
  "/network": 57,
  "/alerts": 6,
  "/router": 3,
  "/vpn": 8,
  "/settings": 39,
  "/login": 3,
  "/maintain": 22,
  "/takeover": 4,
};

type Stop = { what: string; bottom: number; edge: number };

// One Tab at a time; each stop is measured straight after its own Tab has
// scrolled it into view. `edge` is the top of the fixed chrome at that
// moment: the tab bar's, or the tray's while it is docked above the bar.
async function contentStops(page: Page): Promise<Stop[]> {
  await page.evaluate(() => {
    (window as unknown as { __awSeen: Set<Element> }).__awSeen = new Set();
  });
  const stops: Stop[] = [];
  for (let i = 0; i < 250; i++) {
    await page.keyboard.press("Tab");
    const seen = await page.evaluate(() => {
      const w = window as unknown as { __awSeen: Set<Element> };
      const el = document.activeElement;
      // Past the last stop focus leaves the document for a moment.
      if (!el || el === document.body) return { kind: "outside" as const };
      if (w.__awSeen.has(el)) return { kind: "repeat" as const };
      w.__awSeen.add(el);
      if (el.closest(".aw-tabs, .aw-tray, .aw-appbar")) return { kind: "chrome" as const };
      const tabs = document.querySelector(".aw-tabs");
      const tray = document.querySelector(".aw-tray");
      let edge = tabs ? tabs.getBoundingClientRect().top : window.innerHeight;
      if (tray && getComputedStyle(tray).position === "fixed") edge = Math.min(edge, tray.getBoundingClientRect().top);
      const name = el.getAttribute("aria-label") ?? (el.textContent ?? "").trim().slice(0, 40);
      return { kind: "content" as const, what: `${el.tagName.toLowerCase()} "${name}"`, bottom: el.getBoundingClientRect().bottom, edge };
    });
    if (seen.kind === "repeat") break;
    if (seen.kind === "content") stops.push({ what: seen.what, bottom: seen.bottom, edge: seen.edge });
  }
  return stops;
}

for (const def of routes) {
  test(`${def.route}: Tab never leaves a focused control under the tab bar or the tray`, async ({ page }) => {
    await openRoute(page, def, { viewport: PHONE });
    const stops = await contentStops(page);
    expect(stops.length, `${def.route}: content stops reached`).toBeGreaterThanOrEqual(FLOORS[def.route] ?? 1);
    const under = stops
      .filter((s) => s.bottom > s.edge + 0.5)
      .map((s) => `  ${s.what}: ends at ${s.bottom.toFixed(1)} px, the chrome starts at ${s.edge.toFixed(1)} px`);
    expect(under, `${def.route}: ${under.length} of ${stops.length} focused controls ended under the chrome`).toEqual([]);
  });
}

test("every route the walk visits has its floor", () => {
  expect(routes.map((r) => r.route).filter((r) => !(r in FLOORS))).toEqual([]);
});

// The padding is the chrome's height and exists only while the phone's
// chrome does: a phone page with the tray docked pads by the tab bar AND the
// tray, the desktop (a sidebar and an in-flow tray) pads nothing, and a gate
// screen, which renders without the shell, pads nothing.
test("the root's scroll padding is the phone chrome's height, and only while it is there", async ({ page }) => {
  const pad = () => page.evaluate(() => getComputedStyle(document.documentElement).scrollPaddingBottom);
  const network = routes.find((r) => r.route === "/network")!;
  await openRoute(page, network, { viewport: PHONE });
  const tray = await page.evaluate(() => document.documentElement.style.getPropertyValue("--aw-tray-clearance"));
  expect(tray, "the tray is docked on /network").toMatch(/^\d+px$/);
  expect(await pad()).toBe(`${80 + parseInt(tray, 10)}px`);

  await page.setViewportSize({ width: 1280, height: 800 });
  await expect(page.locator(".aw-sidebar")).toBeVisible();
  expect(await pad()).toBe("auto");

  const login = routes.find((r) => r.route === "/login")!;
  await openRoute(page, login, { viewport: PHONE });
  expect(await pad()).toBe("auto");
});
