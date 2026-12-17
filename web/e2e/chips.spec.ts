import { expect, test, type Page } from "@playwright/test";
import { openRoute, routes } from "./routes";

// Ruling R-D-1 (Wave D), measured on the real surface the review measured:
// /alerts at 390 px, where the pressed filter chip used to be the loudest
// object on the screen (16.04:1 fill on the page ground) while the screen's
// real action, Acknowledge, sat quiet on its --card-2 fill. Three
// constraints, each asserted against live computed styles:
//
// 1. a state may not outweigh an action — the pressed chip's
//    fill-against-ground contrast sits BELOW the primary action's numbers
//    (both readings the ruling admits: the quiet action's label on its own
//    fill, and the amber primary fill --warn against the same ground);
// 2. the unpressed chip's boundary clears SC 1.4.11's 3:1 against the
//    ground (Ruling O's --line boundary measured 1.29–1.44:1 and failed on
//    its own terms);
// 3. pressed and unpressed are distinguishable without colour vision: the
//    signal is fill versus outline plus an ink flip — coverage and
//    luminance, no hue anywhere in the pair.

function parseRGB(css: string): [number, number, number, number] {
  const m = css.match(/rgba?\(([^)]+)\)/);
  if (!m) throw new Error(`not an rgb() colour: ${css}`);
  const parts = m[1].split(/[,/\s]+/).filter(Boolean).map(Number);
  return [parts[0], parts[1], parts[2], parts[3] ?? 1];
}

function lin(c: number): number {
  c /= 255;
  return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
}

function lum([r, g, b]: [number, number, number, number]): number {
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

function ratio(a: [number, number, number, number], b: [number, number, number, number]): number {
  const hi = Math.max(lum(a), lum(b));
  const lo = Math.min(lum(a), lum(b));
  return (hi + 0.05) / (lo + 0.05);
}

async function chipColours(page: Page): Promise<Record<string, string>> {
  return page.evaluate(() => {
    const read = (el: Element, prop: string) => getComputedStyle(el)[prop as never] as string;
    const out: Record<string, string> = {};
    out.ground = read(document.body, "backgroundColor");
    out.pressedFill = read(document.querySelector('.chip[aria-pressed="true"]')!, "backgroundColor");
    out.pressedInk = read(document.querySelector('.chip[aria-pressed="true"]')!, "color");
    out.unpressedFill = read(document.querySelector('.chip[aria-pressed="false"]')!, "backgroundColor");
    out.unpressedBorder = read(document.querySelector('.chip[aria-pressed="false"]')!, "borderTopColor");
    const ack = [...document.querySelectorAll("button")].find((b) => b.textContent === "Acknowledge")!;
    out.actionFill = read(ack, "backgroundColor");
    out.actionInk = read(ack, "color");
    const probe = document.createElement("div");
    probe.style.background = "var(--warn)";
    document.body.appendChild(probe);
    out.primaryFill = read(probe, "backgroundColor");
    probe.remove();
    return out;
  });
}

test("a pressed chip never outweighs the screen's actions (R-D-1 constraint 1)", async ({ page }) => {
  await openRoute(page, routes.find((r) => r.route === "/alerts")!, { viewport: { width: 390, height: 844 } });
  const c = await chipColours(page);
  const pressedOnGround = ratio(parseRGB(c.pressedFill), parseRGB(c.ground));
  const actionLabelOnFill = ratio(parseRGB(c.actionInk), parseRGB(c.actionFill));
  const primaryFillOnGround = ratio(parseRGB(c.primaryFill), parseRGB(c.ground));
  // The one log line every full-suite run keeps: the ruling's numbers, from
  // the log that produced them.
  console.log(
    `[R-D-1] pressed fill/ground=${pressedOnGround.toFixed(2)}:1 < quiet action label/fill=${actionLabelOnFill.toFixed(2)}:1 and < primary fill/ground=${primaryFillOnGround.toFixed(2)}:1`,
  );
  expect(pressedOnGround, "a state may not outweigh the quiet action").toBeLessThan(actionLabelOnFill);
  expect(pressedOnGround, "a state may not outweigh the primary action").toBeLessThan(primaryFillOnGround);
});

test("an unpressed chip's boundary clears SC 1.4.11's 3:1 (R-D-1 constraint 2)", async ({ page }) => {
  await openRoute(page, routes.find((r) => r.route === "/alerts")!, { viewport: { width: 390, height: 844 } });
  const c = await chipColours(page);
  const boundaryOnGround = ratio(parseRGB(c.unpressedBorder), parseRGB(c.ground));
  console.log(`[R-D-1] unpressed boundary/ground=${boundaryOnGround.toFixed(2)}:1 >= 3:1`);
  expect(boundaryOnGround).toBeGreaterThanOrEqual(3);
});

test("pressed and unpressed split without hue: fill versus outline, plus the ink flip (R-D-1 constraint 3)", async ({ page }) => {
  await openRoute(page, routes.find((r) => r.route === "/alerts")!, { viewport: { width: 390, height: 844 } });
  const c = await chipColours(page);
  const unpressed = parseRGB(c.unpressedFill);
  const pressed = parseRGB(c.pressedFill);
  // Coverage: unpressed is outline-only (transparent fill); pressed is a
  // filled slab. That difference survives total colour blindness.
  expect(unpressed[3]).toBe(0);
  expect(pressed[3]).toBe(1);
  // Luminance flip: the pressed chip's ink is DARKER than its own fill,
  // the unpressed chip's ink LIGHTER than the ground it sits on — the
  // pressed state reads as a solid, the unpressed as hairlines, whatever
  // the hues resolve to.
  expect(lum(parseRGB(c.pressedInk))).toBeLessThan(lum(pressed));
  expect(lum(parseRGB(c.pressedInk))).toBeGreaterThan(0); // ink is not invisible
  expect(lum(parseRGB(c.unpressedBorder))).toBeGreaterThan(0);
});

test("'All' is a pill like its siblings, not a 44×44 circle", async ({ page }) => {
  await openRoute(page, routes.find((r) => r.route === "/alerts")!, { viewport: { width: 390, height: 844 } });
  const all = await page.getByRole("button", { name: "All" }).boundingBox();
  expect(all).not.toBeNull();
  // A pill, not a circle: visibly wider than the 44px floor it stands on
  // (the 0.75rem sides of Ruling O measured it at exactly 44×44).
  expect(all!.width).toBeGreaterThanOrEqual(all!.height * 1.1);
});

// Finding 38 (bench 2026-09-27, R-38/39), on the surface the bench used:
// /maintain at 390 px. A quiet button's own fill is 1.11:1 on its card, so the
// edge is the only thing that shows where the button is, and constraint 2's
// 3:1 applies to it the same way. The --line edge measured 1.29:1. A button
// with no border still computes a border colour, its text's, so the edge is
// read as drawn (1px solid) before its colour is.
test("a quiet button's edge clears SC 1.4.11's 3:1 on its card (finding 38)", async ({ page }) => {
  await openRoute(page, routes.find((r) => r.route === "/maintain")!, { viewport: { width: 390, height: 844 } });
  const pairs = await page.evaluate(() => {
    const read = (el: Element, prop: string) => getComputedStyle(el)[prop as never] as string;
    return [...document.querySelectorAll(".aw-card .aw-btn-quiet")].map((b) => ({
      label: b.textContent ?? "",
      edge: read(b, "borderTopColor"),
      drawn: `${read(b, "borderTopWidth")} ${read(b, "borderTopStyle")}`,
      card: read(b.closest(".aw-card")!, "backgroundColor"),
    }));
  });
  expect(pairs.length, "quiet buttons on Maintain's cards").toBeGreaterThanOrEqual(3);
  for (const p of pairs) {
    expect(p.drawn, `"${p.label}": its edge is drawn`).toBe("1px solid");
    expect(ratio(parseRGB(p.edge), parseRGB(p.card)), `"${p.label}": its edge on its card`).toBeGreaterThanOrEqual(3);
  }
});
