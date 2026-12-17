import { expect, test } from "@playwright/test";
import { openDetails, openRoute, routes } from "./routes";

// F7, made structural (Wave A, whole-branch review finding 2). Page overflow
// escaped every earlier gate for two compounding reasons: only /vpn ever
// checked it, and the fixtures carried "aa11" where a real certificate
// fingerprint is 64 hex characters — a check that runs against short strings
// cannot catch long ones. Router scrolled sideways on EVERY real visit
// (+236 px at 320), Maintain's export by +1,187 px, the take-over script
// disclosure by +1,085 px, and no test could see it.
//
// So the check runs on EVERY route at 320 px — the binding width — and
// the fixtures behind it carry real lengths (mocks.ts: 64-hex fingerprints,
// real-shaped /export terse lines, the wizard's script). In the installed
// PWA there is no address bar: an overflowing page slides sideways whole
// and the tab bar detaches from the content, which is why the page itself
// may never scroll horizontally. The sheet's pre, code wrap rule
// (styles.css) is what holds it; the mutation proof for this spec removed
// that rule and failed Router immediately.
//
// Wave B2 §0: the route list, its ready locators and the settle helper live
// in routes.ts (the focus sweep shares them), and the measurement happens
// only on a settled page — no /api request in flight, two animation frames,
// 150 ms without a DOM mutation. Wave A's Maintain block asserted
// `main pre` toHaveCount(2); the settled page has 3 (the pending card's
// Diff carries a collapsed disclosure the moment /draft/preview lands), so
// it passed only while that request was still in flight and measured a page
// no household ever saw. The count is gone: every <details> is opened, then
// the settled page is measured — which also brings everything a disclosure
// hides into the measurement on every route, not just Maintain's.
//
// 390 px as well as 320 (bench 2026-09-27 finding 39): the width of the
// iPhone the bench used, where a long website name in a row widened the page
// and left it scrolling sideways after a pinch-zoom. The fixtures carry
// real-length names for it (mocks.ts: a 49-character lookup, a long blocked
// name, a long destination, a full IPv6 address, and a 52-character name on
// Protect's block list, in a row's "Remove <name>").
for (const viewport of [{ width: 320, height: 568 }, { width: 390, height: 844 }]) {
  for (const def of routes) {
    test(`${def.label} does not scroll the page sideways at ${viewport.width} px`, async ({ page }) => {
      await openRoute(page, def, {
        viewport,
        afterSettle: openDetails,
      });
      const { scrollWidth, clientWidth } = await page.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        clientWidth: document.documentElement.clientWidth,
      }));
      expect(
        scrollWidth,
        `${def.label}: the page must not scroll sideways (content ${scrollWidth}px in a ${clientWidth}px viewport)`,
      ).toBeLessThanOrEqual(clientWidth);
    });
  }
}
