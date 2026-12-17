import { expect, test, type Page } from "@playwright/test";
import { openRoute, routes } from "./routes";

// F4, made structural (Wave B3 §1). The polish brief found the UA focus ring
// invisible in Safari on a blue button; the library answered with its own
// ring per component — which left every element OUTSIDE the library (the
// links, the form fields, the summaries, the chips) on that same invisible
// default. One global :focus-visible rule (styles.css) is the single source
// now, and this check walks the class, not instances: on every route in the
// shared route module, in real Chromium at 390 px, Tab through every stop
// and assert the computed ring is there — outline-style solid and
// outline-width at least 2 px. A ring drawn some other way (a box-shadow, a
// border, a UA `auto`) fails until it is converted; the tab bar's inset is
// the one named exception and it still passes, because its difference is the
// OFFSET, never the style or the width.
//
// The walk presses real Tab keys — :focus-visible only matches keyboard
// focus, so element.focus() calls would measure nothing. It stops when a
// stop repeats (the browser wrapped) or after 200 presses, and every stop
// that fails is named, with its computed style, in the failure.

type Stop = { key: number; describe: string; style: string; width: string; colour: string };

async function readStop(page: Page): Promise<Stop | null> {
  return page.evaluate(() => {
    const el = document.activeElement as HTMLElement | null;
    if (!el || el === document.body) return null;
    const cs = getComputedStyle(el);
    const name =
      el.getAttribute("aria-label") ??
      (el.textContent ?? "").trim().replace(/\s+/g, " ").slice(0, 40) ??
      el.tagName;
    return {
      key: Array.prototype.indexOf.call(document.querySelectorAll("*"), el),
      describe: `${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ""} "${name}"`,
      style: cs.outlineStyle,
      width: cs.outlineWidth,
      colour: cs.outlineColor,
    };
  });
}

// Wave D gate 3: per-route floors. A walker that finds nothing must fail —
// if the Tab walk ever enumerates zero stops on a route whose floor is
// above zero, the walker is blind, and that must be red, not a quiet pass.
// Floors are measured on the settled pages; a route added to the shared
// module must state its floor here.
const MIN_STOPS: Record<string, number> = {
  "/dashboard": 10,
  "/devices": 14,
  "/devices/1": 10,
  "/protect": 51,
  "/rules": 23,
  "/network": 65,
  "/alerts": 12,
  "/router": 9,
  "/vpn": 16,
  "/settings": 42,
  "/maintain": 5,
  "/takeover": 7,
  "/login": 3,
};

for (const def of routes) {
  test(`${def.label}: every Tab stop carries the focus ring at 390 px`, async ({ page }) => {
    test.slow();
    await openRoute(page, def, { viewport: { width: 390, height: 844 } });
    // Ruling R-D-2 (Wave D): the ring takes the --text token — on the amber
    // tray the old --warn ring sat beside the tray's amber actions at the
    // most consequential moment there is (the review measured that surface
    // at 7.08:1, the weakest the ring had). The colour assertion is per
    // stop, against the body's own resolved --text, so the token cannot
    // drift again silently.
    const wantColour = await page.evaluate(() => getComputedStyle(document.body).color);
    const missing: string[] = [];
    const seen = new Set<number>();
    await page.keyboard.press("Tab");
    for (let i = 0; i < 200; i += 1) {
      const stop = await readStop(page);
      if (!stop) break; // focus fell off the page — nothing here to measure
      if (seen.has(stop.key)) break; // wrapped to the first stop — walk done
      seen.add(stop.key);
      const width = Number.parseFloat(stop.width);
      if (stop.style !== "solid" || !Number.isFinite(width) || width < 2 || stop.colour !== wantColour) {
        missing.push(
          `${stop.describe} — outline-style ${stop.style}, outline-width ${stop.width}, outline-color ${stop.colour} (want ${wantColour})`,
        );
      }
      await page.keyboard.press("Tab");
    }
    expect(missing, `${def.label}: Tab stops without the ring:\n${missing.join("\n")}`).toEqual([]);
    const floor = MIN_STOPS[def.route];
    if (floor === undefined) throw new Error(`no focus-ring stop floor for ${def.route} — add it to MIN_STOPS`);
    console.log(`[ring-floor] ${def.route}: found ${seen.size}, floor ${floor}`);
    expect(seen.size, `${def.label}: the walk measured ${seen.size} Tab stop(s), below its floor ${floor} — the walker may be blind`).toBeGreaterThanOrEqual(floor);
    // The linked Row's ring, by name (review round 1, minor 5): the walk
    // asserts every stop it passes; this names one, so the claim that a
    // linked Card/Row shows the ring is made explicitly somewhere.
    if (def.route === "/devices") {
      const rowLink = page.getByRole("link", { name: "Ajay's laptop" });
      await expect(rowLink).toBeVisible();
      // The walk just moved focus by keyboard, so script focus here keeps
      // :focus-visible matched — the same state a keyboard user gets.
      await rowLink.focus();
      const ring = await rowLink.evaluate((el) => {
        const cs = getComputedStyle(el);
        return { style: cs.outlineStyle, width: Number.parseFloat(cs.outlineWidth) };
      });
      expect(ring.style, "the Devices row link's outline-style").toBe("solid");
      expect(ring.width, "the Devices row link's outline-width").toBeGreaterThanOrEqual(2);
    }
  });
}
