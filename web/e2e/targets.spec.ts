import { expect, test, type Page } from "@playwright/test";
import { openDetails, openRoute, routes } from "./routes";

// §3's form-control row, measured as a class (Wave B3 §4): iOS Safari zooms
// the whole page when a field under 16 px takes focus, and the installed PWA
// has no address bar to recover with. The check walks every text-entry
// input, select and textarea on every route in the shared route module —
// settled page, every <details> opened — and asserts the COMPUTED size, so
// the guarantee survives whatever stylesheet work lands above it.
//
// The defect it exists for is subtle: the legacy controls rule says
// `font: inherit`, so a field wrapped in a label inherited the LABEL's
// 13.6px — the zoom trigger, invisible in any desktop screenshot.

type Field = { describe: string; size: string };

const TEXT_ENTRY =
  "main input:not([type='checkbox']):not([type='radio']):not([type='hidden']):not([type='submit']):not([type='button']), main select, main textarea";

async function readFields(page: Page): Promise<Field[]> {
  return page.evaluate((selector) => {
    const describe = (el: Element): string => {
      const name =
        el.getAttribute("aria-label") ??
        el.getAttribute("placeholder") ??
        (el.textContent ?? "").trim().replace(/\s+/g, " ").slice(0, 40) ??
        el.tagName;
      const id = el.id ? `#${el.id}` : "";
      return `${el.tagName.toLowerCase()}${id} "${name}"`;
    };
    return Array.from(document.querySelectorAll(selector)).map((el) => ({
      describe: describe(el),
      size: getComputedStyle(el).fontSize,
    }));
  }, TEXT_ENTRY);
}

// Wave D gate 3: a walker that finds nothing must FAIL, not report success
// — five of the routes measure zero text-entry fields (true there: those
// screens have none), but a rotted selector would read that same zero on
// every route and every run would stay green. Each route carries its own
// floor, measured on the settled page; a route added to the shared module
// must state its floor here, exactly as route-list.test pins its route
// entry.
const MIN_FIELDS: Record<string, number> = {
  "/dashboard": 0, // no text entry on the tiles
  "/devices": 2,
  "/devices/1": 8,
  "/protect": 8,
  "/rules": 2,
  "/network": 27,
  "/alerts": 0, // no text entry on the alarms list
  "/router": 0, // no text entry on the connect card
  "/vpn": 0, // the peer form's fields are revealed, never at arrival
  "/settings": 27,
  "/maintain": 0, // checkboxes only
  "/takeover": 1,
  "/login": 2,
};

for (const def of routes) {
  test(`${def.label}: every text-entry control computes at least 16 px`, async ({ page }) => {
    test.slow();
    await openRoute(page, def, { viewport: { width: 390, height: 844 }, afterSettle: openDetails });
    const fields = await readFields(page);
    const floor = MIN_FIELDS[def.route];
    if (floor === undefined) throw new Error(`no 16 px field floor for ${def.route} — add it to MIN_FIELDS`);
    console.log(`[16px-floor] ${def.route}: found ${fields.length}, floor ${floor}`);
    expect(fields.length, `${def.label}: the sweep found ${fields.length} text-entry field(s), below its floor ${floor} — the walker may be blind`).toBeGreaterThanOrEqual(floor);
    const small = fields.filter((f) => Number.parseFloat(f.size) < 16);
    expect(
      small.map((f) => `${f.describe} — font-size ${f.size}`),
      `${def.label}: fields under 16 px (iOS Safari zooms the page on focus, and the installed PWA has no address bar)`,
    ).toEqual([]);
  });
}

// §7's floor, measured as a class (Wave B3 §5, M1): the floor was pinned per
// instance only — which is how two 19 px summaries survived on the take-over
// wizard. Every visible interactive element on every route, at 320 and at
// 1280, with every <details> opened so what they hide is measured too, must
// be at least 44 px tall AND wide. A label-wrapped or for-labelled checkbox
// or radio is measured by its LABEL's box, which is what a finger hits. The
// one exemption is M6's, verbatim: an <a> whose computed display is inline
// inside running text — its parent carries text outside the link. Anything
// else under 44 px is a defect to fix, never an exemption to add.

type Box = { describe: string; w: number; h: number };

const INTERACTIVE =
  "main button, main a[href], main input, main select, main textarea, main summary, main [role='button'], main [tabindex='0']";

async function readBoxes(page: Page): Promise<Box[]> {
  return page.evaluate((selector) => {
    const describe = (el: Element): string => {
      const name =
        el.getAttribute("aria-label") ??
        (el.textContent ?? "").trim().replace(/\s+/g, " ").slice(0, 40) ??
        el.tagName;
      const id = el.id ? `#${el.id}` : "";
      return `${el.tagName.toLowerCase()}${id} "${name}"`;
    };
    const parentCarriesTextOutside = (el: Element): boolean => {
      const parent = el.parentElement;
      if (!parent) return false;
      for (const node of parent.childNodes) {
        if (node === el) continue;
        if (node.nodeType === Node.TEXT_NODE && (node.textContent ?? "").trim() !== "") return true;
        if (node.nodeType === Node.ELEMENT_NODE && !node.contains(el) && (node.textContent ?? "").trim() !== "") return true;
      }
      return false;
    };
    const out: Box[] = [];
    for (const el of Array.from(document.querySelectorAll(selector))) {
      const cs = getComputedStyle(el);
      if (cs.display === "none" || cs.visibility === "hidden") continue;
      // M6's one exemption, verbatim: an inline link inside running text.
      if (el.tagName === "A" && cs.display === "inline" && parentCarriesTextOutside(el)) continue;
      let target: Element = el;
      if (el instanceof HTMLInputElement && (el.type === "checkbox" || el.type === "radio")) {
        const label = el.closest("label") ?? (el.id !== "" ? document.querySelector(`label[for='${CSS.escape(el.id)}']`) : null);
        if (label) target = label;
      }
      const r = target.getBoundingClientRect();
      if (r.width === 0 && r.height === 0) continue;
      out.push({ describe: describe(el), w: r.width, h: r.height });
    }
    return out;
  }, INTERACTIVE);
}

const VIEWPORTS = [
  { name: "320", width: 320, height: 568 },
  { name: "1280", width: 1280, height: 720 },
];

for (const def of routes) {
  for (const vp of VIEWPORTS) {
    test(`${def.label}: every visible interactive element clears the 44 px floor at ${vp.name} px`, async ({ page }) => {
      test.slow();
      await openRoute(page, def, { viewport: { width: vp.width, height: vp.height }, afterSettle: openDetails });
      const boxes = await readBoxes(page);
      expect(boxes.length, `${def.label}: the route carries interactive elements to measure`).toBeGreaterThan(0);
      const small = boxes.filter((b) => b.w < 44 - 0.01 || b.h < 44 - 0.01);
      expect(
        small.map((b) => `${b.describe} — ${b.w.toFixed(1)}×${b.h.toFixed(1)}px`),
        `${def.label}: interactive elements under 44 px (spec §7's floor; fix the element, never widen the exemption)`,
      ).toEqual([]);
    });
  }
}

// Wave D (item 6), measured: the retention card's rows are a label and a
// number field sharing one .row line. The 16 px rule (iOS's zoom floor)
// meets .row's wrap there — the UA gave a number input ~87 px it never
// needs, and at 320 px "Usage by the minute" (125 px) plus its field
// (118 px) exceeded the row's 250 px by ONE pixel, dropping the field
// below its label while five siblings held their line. The sheet caps a
// row's number input to the digits it holds; this pin holds every row to
// its line at the narrowest width, where the arithmetic binds.
test("the retention rows hold label and field on one line at 320 px", async ({ page }) => {
  await openRoute(page, { route: "/settings", label: "Settings", ready: (p) => p.getByText("My phone").first().waitFor() },
    { viewport: { width: 320, height: 844 } });
  const wrapped = await page.evaluate(() => {
    const out: string[] = [];
    for (const li of document.querySelectorAll("ul.plain li.row")) {
      const label = li.querySelector("label");
      const field = li.querySelector("span.muted");
      if (!label || !field) continue;
      if (label.getBoundingClientRect().width + field.getBoundingClientRect().width > li.clientWidth) {
        out.push(label.textContent ?? "unlabelled row");
      }
    }
    return out;
  });
  expect(wrapped, "rows whose label and field no longer share the line").toEqual([]);
});
