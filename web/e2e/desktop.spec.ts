import { expect, test, type Locator, type Page } from "@playwright/test";
import { mockAPI } from "./mocks";

// Task 5: the desktop layout (spec §4.4, Q4) — the app's first, and
// re-measured twice by Task 5's fix rounds; spec §6's table is the
// authority and the thresholds below are its figures. One-up through
// phones AND the narrow tablet band — the legacy 40rem cap on main ends
// at 600, so one-up full-width cards from there; two-up begins at 760,
// the first width whose two-up card is at least the phone's full-width
// card (the review's 322 px floor); ≥ 1024 px the drawer becomes a
// permanent sidebar, the tab bar and the hamburger are gone; three-up
// begins at 1197, the first width where both hero rows ride with ≥ 24 px
// of spare content width.
//
// Every test pins its viewport explicitly — a layout test that never sets
// one measures Playwright's 1280 default, which is the desktop shell and
// not what it thinks it is testing. "Fits" is measured, not asserted by
// text: scrollWidth > clientWidth is clipping, and a label that fits by
// luck and one that fits by design look identical to a text assertion
// (the convention Task 4's shell.spec.ts established; same helper on
// purpose — every call site must detect clipping the same way).
const clips = (locator: Locator) => locator.evaluate((el) => el.scrollWidth - el.clientWidth);

// The grid's live column count: grid-template-columns computes to one
// length per track ("293.5px 293.5px"), so a split count is the layout,
// not the sheet text.
const columns = (page: Page) =>
  page.locator("main.aw-grid").evaluate((el) => getComputedStyle(el).gridTemplateColumns.split(" ").length);

// The grid's thresholds, measured against the content they hold (fix
// rounds 1–3):
//   THREE_UP = 1197 — the first width where both heroes ride with ≥24 px of
//     spare content width (the widest common scrollbar plus rounding).
//   TWO_UP = 760 — the first width where two-up is not strictly worse than
//     one-up on a smaller screen: its card is at least the phone's
//     full-width card (322 px floor) AND its hero text block is no narrower
//     than a 390 px phone's (139 px on the binding "Router health" hero).
//     Below it the tablet band stays one-up on full-width cards — the 40rem
//     cap is lifted at 600, because a two-up grid inside 640 px was the
//     band's whole problem (a 768 px iPad showed a narrower hero card than
//     a 390 px phone). Change the spec, these constants and the sheet
//     together.
const THREE_UP = 1197;
const TWO_UP = 760;

test("the grid is one-up below 760, two-up through the tablet band, three-up from 1197", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  // TWO_UP−1/TWO_UP and THREE_UP−1/THREE_UP are the grid's two measured
  // boundaries; 599/600 is where main's cap lifts (not a column boundary —
  // the band between 600 and two-up is one-up on full-width cards);
  // 1023/1024 is the sidebar's arrival.
  for (const width of [599, 600, TWO_UP - 1, TWO_UP, 1023, 1024, THREE_UP - 1, THREE_UP, 1320] as const) {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/dashboard");
    await expect(page.getByText("5 of 12 online")).toBeVisible();
    const expected = width < TWO_UP ? 1 : width < THREE_UP ? 2 : 3;
    expect(await columns(page), `column count at ${width} px`).toBe(expected);
    // The cap lifts at 600 (the phone's 40rem ends there); the value is
    // the desktop content max. Asserted on the computed value, not the
    // laid-out width, so a scrollbar cannot flake it.
    const maxWidth = await page.locator("main.aw-grid").evaluate((el) => getComputedStyle(el).maxWidth);
    expect(maxWidth, `main's cap at ${width} px`).toBe(width < 600 ? "640px" : "1320px");
    // The measured card width, for spec §6's table (logged, not asserted:
    // it follows from the viewport arithmetic the counts above pin).
    const card = await page.locator("main.aw-grid > .aw-card").first().boundingBox();
    console.log(`[layout] grid ${width} px: ${expected} column(s), card ${card ? card.width.toFixed(1) : "?"} px`);
  }
  await page.setViewportSize({ width: 600, height: 844 });
  await page.goto("/dashboard");
  await page.screenshot({ path: "/tmp/aw-desk-600.png", fullPage: true });
  await page.setViewportSize({ width: 1023, height: 844 });
  await page.goto("/dashboard");
  await page.screenshot({ path: "/tmp/aw-desk-1023.png", fullPage: true });
  await page.setViewportSize({ width: 1024, height: 844 });
  await page.goto("/dashboard");
  await page.screenshot({ path: "/tmp/aw-desk-1024.png", fullPage: true });
  await page.setViewportSize({ width: 1320, height: 844 });
  await page.goto("/dashboard");
  await page.screenshot({ path: "/tmp/aw-desk-1320.png", fullPage: true });
});

test("above 1024 px the drawer is unmounted, not hidden", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await page.setViewportSize({ width: 1023, height: 844 });
  await page.goto("/dashboard");
  await page.getByRole("button", { name: "Menu" }).click();
  await expect(page.locator('[role="dialog"]')).toHaveCount(1);
  // The resize crosses the breakpoint with the drawer open — the exact
  // moment a CSS-hidden drawer betrays a keyboard user: the hamburger
  // disappears but the dialog survives in the document, and its focus trap
  // holds them inside a panel that is no longer visible. Asserted on
  // attachment (locator count), not role visibility, because the failure
  // mode is precisely a dialog that is IN the document but display:none.
  await page.setViewportSize({ width: 1024, height: 844 });
  await expect(page.locator('[role="dialog"]')).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Menu" })).toHaveCount(0);
  // And crossing back must not resurrect it: the shell closes the drawer
  // when the desktop arrives, so the tablet shell it returns to opens
  // closed, like every page load.
  await page.setViewportSize({ width: 1023, height: 844 });
  await expect(page.locator('[role="dialog"]')).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Menu" })).toBeVisible();
});

test("the sidebar replaces the tab bar and carries all twelve destinations", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  for (const width of [1024, 1320] as const) {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/dashboard");
    await expect(page.getByText("5 of 12 online")).toBeVisible();
    // The phone navigation is gone — every piece of it.
    await expect(page.locator(".aw-tabs")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Menu" })).toHaveCount(0);
    await expect(page.locator('[role="dialog"]')).toHaveCount(0);
    // The bell is NOT gone (§4.1/Q1 by way of §4.4): it is the live count,
    // and Alerts moving into the sidebar does not make it redundant.
    await expect(page.getByRole("button", { name: "Alerts, 1 new" })).toBeVisible();
    // The sidebar is the Main nav now: brand block, the four tabs plus
    // Alerts, then the drawer's three groups — twelve destinations.
    const sidebar = page.getByRole("navigation", { name: "Main" });
    const rows = sidebar.getByRole("link");
    await expect(rows).toHaveCount(12);
    await expect(rows).toHaveText([
      "Home", "Devices", "Protect", "Rules", "Alerts",
      "Network", "Router", "Remote access",
      "Manage configuration", "Set up a router",
      "People", "Settings",
    ]);
    // aria-current rides the active row alone; /dashboard is the page.
    await expect(rows.nth(0)).toHaveAttribute("aria-current", "page");
    for (const i of [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]) await expect(rows.nth(i)).not.toHaveAttribute("aria-current");
    // The active row is the active tab's construction, not a lookalike:
    // --warn label on plain --card (7.41:1) and the 22% amber tint on the
    // glyph's well. An earlier cut tinted the whole row, where --warn over
    // the tint composites to 4.85:1 — a pass with a thinner margin than
    // any comparable pairing in the sheet (fix round 3).
    const active = rows.nth(0);
    await expect(active).toHaveCSS("color", "rgb(230, 159, 0)"); // --warn #E69F00
    expect(
      await active.evaluate((el) => getComputedStyle(el).backgroundColor),
      "no tint behind the active row's label",
    ).toBe("rgba(0, 0, 0, 0)");
    expect(
      await active.locator(".aw-drawer-link-icon").evaluate((el) => getComputedStyle(el).backgroundColor),
      "the tint sits on the glyph's well",
    ).toBe("color(srgb 0.901961 0.623529 0 / 0.22)"); // --warn at 22%, computed
    // §7's floor and the sheet's row contract, measured: 44 px, uncut —
    // "Manage configuration" is the longest label and 1024 px is where the
    // sidebar is narrowest relative to what it carries.
    for (const r of await rows.all()) {
      const box = await r.boundingBox();
      expect(box, `every sidebar row clears the 44 px floor at ${width} px`).not.toBeNull();
      expect(box!.height).toBeGreaterThanOrEqual(44);
      expect(await clips(r), `no sidebar label clipped at ${width} px`).toBeLessThanOrEqual(0);
    }
    // One destination clicked through for real, the way shell.spec does.
    await rows.filter({ hasText: "Remote access" }).click();
    await expect(page).toHaveURL(/\/vpn$/);
  }
});

test("the tablet band keeps the phone shell: tabs, hamburger, and a drawer that still traps focus", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  for (const width of [600, 1023] as const) {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/dashboard");
    await expect(page.getByText("5 of 12 online")).toBeVisible();
    // Navigation unchanged from the phone: four tabs and the hamburger.
    const nav = page.getByRole("navigation", { name: "Main" });
    await expect(nav.getByRole("link")).toHaveCount(4);
    await expect(page.getByRole("button", { name: "Menu" })).toBeVisible();
    await expect(page.locator(".aw-sidebar")).toHaveCount(0);
    // The drawer still opens and still traps: Tab from the panel reaches
    // the first row, Shift+Tab from the first wraps to the last, and focus
    // never leaves the dialog.
    await page.getByRole("button", { name: "Menu" }).click();
    const panel = page.getByRole("dialog", { name: "Menu" });
    await expect(panel).toBeVisible();
    // Tab from the freshly focused panel reaches the first row; Shift+Tab
    // from that first row wraps to the last; the trap never lets focus out.
    // Both containment probes read document.activeElement's membership in
    // the dialog element directly.
    await page.keyboard.press("Tab");
    expect(await page.evaluate(() => document.querySelector('[role="dialog"]')?.contains(document.activeElement))).toBe(true);
    expect(await page.evaluate(() => (document.activeElement as HTMLElement).textContent)).toBe("Network");
    await page.keyboard.press("Shift+Tab");
    expect(await page.evaluate(() => document.querySelector('[role="dialog"]')?.contains(document.activeElement))).toBe(true);
    expect(await page.evaluate(() => (document.activeElement as HTMLElement).textContent)).toBe("Settings");
    await page.keyboard.press("Escape");
    await expect(page.locator('[role="dialog"]')).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Menu" })).toBeFocused();
  }
});

test("a hero card's text block is no narrower than a 390 px phone's, from 600 px up", async ({ page }) => {
  // The tablet band's headroom pin (fix round 3), and the property the
  // measured TWO_UP threshold exists to protect: going two-up to produce a
  // card narrower than one-up on a smaller screen is strictly worse than
  // not going two-up at all. Measured LIVE at both widths in the same run
  // rather than pinned as a number, so the assertion is relational and
  // survives any environment that shifts both widths together; the
  // binding hero is "Router health" (the wider pill). Two legs:
  //
  //   600    — the band's floor. Correct CSS is one-up here (the cap has
  //            lifted, the card is full-width) and the text block dwarfs
  //            the reference; if the two-up threshold ever drops back to
  //            600, two-up inside the band collapses the text block below
  //            the reference and THIS leg fails (the round's required
  //            mutation proof).
  //   TWO_UP — the threshold itself: two-up begins exactly where the
  //            halves still match a 390 px phone's text block.
  //
  // Plus the review's floor: a two-up card at the threshold is at least
  // the phone's full-width card (322 px).
  await mockAPI(page, { loggedIn: true });
  const textBlocks = () =>
    page.evaluate(() => {
      const heroes = Array.from(document.querySelectorAll("main .aw-row")).filter((r) => r.querySelector(".aw-pill"));
      return Object.fromEntries(
        heroes.map((h) => [h.querySelector(".aw-row-title")!.textContent!, h.querySelector(".aw-row-text")!.getBoundingClientRect().width]),
      );
    });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/dashboard");
  await expect(page.getByText("5 of 12 online")).toBeVisible();
  const at390 = await textBlocks();
  for (const width of [600, TWO_UP] as const) {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/dashboard");
    await expect(page.getByText("5 of 12 online")).toBeVisible();
    const card = await page.locator("main.aw-grid > .aw-card").first().boundingBox();
    console.log(`[layout] card at ${width} px: ${card ? card.width.toFixed(1) : "?"} px`);
    if (width === TWO_UP) {
      expect(card && card.width, `a two-up card clears the phone's full-width 322 px floor`).toBeGreaterThanOrEqual(322);
    }
    const tw = await textBlocks();
    for (const [name, ref] of Object.entries(at390)) {
      console.log(`[layout] ${name} text block: ${tw[name]!.toFixed(1)} px at ${width} px vs ${ref.toFixed(1)} px at 390 px`);
      expect(tw[name], `${name}'s text block at ${width} px is no narrower than a 390 px phone's`).toBeGreaterThanOrEqual(ref - 0.01);
    }
  }
});

test("a hero card's pill rides its title at every width where the grid is three-up", async ({ page }) => {
  // Two properties, three widths:
  //
  // RIDING — the pill's centre on the title's line (offset ≤3 px):
  //   1024  — two-up here, so the tile is wide and the pill rides; if the
  //           threshold ever drops back to 1024 the tile goes three-up-
  //           narrow, the pill wraps, and THIS assertion fails (the
  //           fix-round mutation proof).
  //   1197  — the binding measured case: the tightest three-up tile.
  //   1320  — the spec's content maximum, where the tile caps at 338 px.
  // Tile width is monotonic in the viewport between the threshold and the
  // cap, so riding at the tightest tile carries the whole range.
  //
  // SPARE — and at 1197, ≥24 px of spare content width per hero: the
  // riding assertion alone passed right up until the day it broke, because
  // at the first riding width (1125) the line fit with zero margin and a
  // real household's 15–17 px scrollbar — which this environment does not
  // draw — ate exactly that. The spare is measured on the laid-out row
  // (a riding main absorbs all the line's leftover, so spare = main width
  // − its 7rem basis), so gaps, pill width and rounding are all inside the
  // measurement. A change that eats the headroom fails this while the pill
  // is still technically riding. Both heroes assert: "responding" is the
  // wider pill and the binding one.
  await mockAPI(page, { loggedIn: true });
  for (const width of [1024, THREE_UP, 1320] as const) {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/dashboard");
    await expect(page.getByText("5 of 12 online")).toBeVisible();
    for (const name of ["Internet", "Router health"]) {
      const hero = page.locator(".aw-row").filter({ hasText: name });
      const main = await hero.locator(".aw-row-main").boundingBox();
      const pill = await hero.locator(".aw-pill").boundingBox();
      if (!main || !pill) throw new Error(`${name} hero not laid out`);
      const off = Math.abs(main.y + main.height / 2 - (pill.y + pill.height / 2));
      console.log(`[layout] ${name} pill at ${width} px: ${off.toFixed(1)} px off the title's line`);
      expect(off, `${name}'s pill rides the title's line at ${width} px`).toBeLessThanOrEqual(3);
      if (width === THREE_UP) {
        const spare = main.width - 112;
        console.log(`[layout] ${name} spare content width at ${width} px: ${spare.toFixed(2)} px`);
        expect(spare, `${name} keeps ≥24 px of spare content width at the threshold`).toBeGreaterThanOrEqual(24);
      }
    }
  }
});

test("a linked card inside a section is a block surface, never an inline box over its own label", async ({ page }) => {
  // Card's anchor form must be a surface (spec §6: "a surface and nothing
  // else"), but nothing in the sheet ever set display on it — and an <a> is
  // inline. A linked card that is a grid or stack child gets blockified by
  // the container and got away with it; the Dashboard's Recent-alerts tile
  // is the first linked card INSIDE a Section (a plain div), where the
  // inline box fragments around its block children and paints its band of
  // background and border straight over the section label's line — the
  // label reads as sliced through. Measured on the Task 5 screenshot at
  // 1024 and 1320 px; pinned at a phone width too, where the same markup
  // carries the same latent overlap.
  await mockAPI(page, { loggedIn: true });
  for (const width of [320, 1024, 1320] as const) {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/dashboard");
    await expect(page.getByText("5 of 12 online")).toBeVisible();
    const section = page.locator(".aw-section").filter({ hasText: "Recent alerts" });
    const label = section.locator(".aw-section-label");
    const card = section.locator('a[href="/alerts"]');
    const display = await card.evaluate((el) => getComputedStyle(el).display);
    expect(display, `the linked card is a block surface at ${width} px`).toBe("block");
    const lb = await label.boundingBox();
    const cb = await card.boundingBox();
    if (!lb || !cb) throw new Error("section not laid out");
    // The overlap the inline form produced: the card's top edge rode up
    // into the label's line box. A block surface starts below it.
    expect(cb.y, `card clears its label at ${width} px`).toBeGreaterThanOrEqual(lb.y + lb.height);
  }
});

test("the grid composes: a span is rendered width, not a class", async ({ page }) => {
  // The composition vocabulary (Card/Section `span`) pinned as geometry at
  // all three column counts, because a span that silently does nothing
  // looks identical to one that works until someone reads the screenshot:
  //
  //   599  (one-up)   — every span collapses to the single full-width
  //                     track: Talking and the full-width blocked tile are
  //                     exactly as wide as the plain hero card, and the
  //                     grid still has ONE track (no implicit column a
  //                     span-2 could conjure into a half-empty row).
  //   760  (two-up)   — the span-2 section takes the whole row: exactly
  //                     two one-column cards plus the gap, no wider, no
  //                     narrower; the full-width tile matches it.
  //   1197+ (three-up)— the span-2 section is genuinely wider than the
  //                     span-1 section in the same row — two tracks plus
  //                     the gap against one — and sits LEFT of it, the
  //                     mockup's reading. The full-width tile spans all
  //                     three: three tracks plus two gaps.
  await mockAPI(page, { loggedIn: true });
  const box = async (loc: Locator) => {
    const b = await loc.boundingBox();
    if (!b) throw new Error("composition item not laid out");
    return b;
  };
  for (const width of [599, 760, 1197, 1320] as const) {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/dashboard");
    await expect(page.getByText("5 of 12 online")).toBeVisible();
    const talking = await box(page.locator("main.aw-grid > .aw-span-2"));
    const recent = await box(page.locator("main.aw-grid > .aw-section").filter({ hasText: "Recent alerts" }));
    const blocked = await box(page.locator('main.aw-grid > a[href="/protect"]'));
    const hero = await box(page.locator("main.aw-grid > .aw-card").first());
    console.log(
      `[layout] compose ${width} px: talking ${talking.width.toFixed(1)}, recent ${recent.width.toFixed(1)}, ` +
        `blocked ${blocked.width.toFixed(1)}, hero ${hero.width.toFixed(1)}`,
    );
    if (width === 599) {
      expect(await columns(page), "one-up stays one track under spans").toBe(1);
      expect(Math.abs(talking.width - hero.width)).toBeLessThanOrEqual(1);
      expect(Math.abs(blocked.width - hero.width)).toBeLessThanOrEqual(1);
    } else if (width === 760) {
      expect(Math.abs(talking.width - (2 * hero.width + 12))).toBeLessThanOrEqual(2);
      expect(Math.abs(blocked.width - talking.width)).toBeLessThanOrEqual(1);
    } else {
      expect(Math.abs(talking.width - (2 * recent.width + 12)), `span-2 is two tracks plus the gap at ${width} px`).toBeLessThanOrEqual(2);
      expect(talking.x, `Talking now sits left of Recent alerts at ${width} px`).toBeLessThan(recent.x);
      expect(Math.abs(blocked.width - (3 * recent.width + 24))).toBeLessThanOrEqual(3);
    }
  }
});

test("the single h1 holds at every width", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  for (const width of [320, 600, 1023, 1024, 1320] as const) {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/dashboard");
    await expect(page.getByText("5 of 12 online")).toBeVisible();
    const h1 = page.locator("h1");
    await expect(h1).toHaveCount(1);
    await expect(h1).toHaveText("Home");
  }
});
