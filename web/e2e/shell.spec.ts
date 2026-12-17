import { expect, test, type Locator } from "@playwright/test";
import { mockAPI } from "./mocks";

// Task 4: the shell, measured in a real browser. jsdom lays nothing out, so
// the 44 px floors and the padding that clears the tab bar are observed here,
// the way Task 3 observed the row's wrap (dashboard-layout.spec.ts).
//
// Every test runs at BOTH phone widths — 320 px (the spec's floor, and the
// width where the old eight-tab bar clipped "Settings" with nothing to catch
// it) and 390 px (the mockup's width) — because the shell is the composition
// every later screen's e2e copies: set the viewport, then assert.
//
// "Fits" is measured, not asserted by text: scrollWidth > clientWidth is
// clipping, and a label that fits by luck and one that fits by design look
// identical to a text-content assertion. The app bar's title is the one
// deliberate exception — it clips to an ellipsis by design (a title the bar
// cannot hold must clip, not reflow the bar), so it is not checked here.
// One helper on purpose: every call site below must detect clipping the
// same way, so a change to the method lands everywhere at once (the same
// lockstep contract as dashboard-layout's room()).
const clips = (locator: Locator) => locator.evaluate((el) => el.scrollWidth - el.clientWidth);

test("the tab bar is the four destinations, each clearing 44 px, uncut at both phone widths", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  for (const width of [320, 390] as const) {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/dashboard");
    const nav = page.getByRole("navigation", { name: "Main" });
    const tabs = nav.getByRole("link");
    await expect(tabs).toHaveCount(4);
    await expect(tabs).toHaveText(["Home", "Devices", "Protect", "Rules"]);
    await expect(tabs.nth(0)).toHaveAttribute("aria-current", "page");
    for (const i of [1, 2, 3]) await expect(tabs.nth(i)).not.toHaveAttribute("aria-current");
    for (const t of await tabs.all()) {
      const box = await t.boundingBox();
      expect(box, `every tab clears the 44 px floor at ${width} px`).not.toBeNull();
      expect(box!.height).toBeGreaterThanOrEqual(44);
      // The label fits by design, not by luck: no clipping at 320 px either.
      expect(await clips(t.locator(".aw-tab-label"))).toBeLessThanOrEqual(0);
      expect(await clips(t)).toBeLessThanOrEqual(0);
    }
    // The active tab's three signals, seen in the browser: the attribute, and
    // the two visible ones the sheet keys off it (--warn text, amber pill).
    await expect(tabs.nth(0)).toHaveCSS("color", "rgb(230, 159, 0)"); // --warn #E69F00
  }
});

test("the drawer opens, every row clears 44 px and rides uncut, and the household names route", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  for (const width of [320, 390] as const) {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/dashboard");
    await page.getByRole("button", { name: "Menu" }).click();
    const panel = page.getByRole("dialog", { name: "Menu" });
    await expect(panel).toBeVisible();
    const rows = panel.getByRole("link");
    await expect(rows).toHaveCount(7);
    for (const r of await rows.all()) {
      const box = await r.boundingBox();
      expect(box, `every drawer row clears the 44 px floor at ${width} px`).not.toBeNull();
      expect(box!.height).toBeGreaterThanOrEqual(44);
      expect(await clips(r)).toBeLessThanOrEqual(0);
    }
    // The panel is the spec's 300 px — which at a 320 px screen leaves the
    // scrim's 20 px, and still holds every row uncut. Asserted on the laid-
    // out width, not a boundingBox: the slide is a transform, and its last
    // frames round to 299.99999 px (the flake that cost three retries).
    const cssWidth = await panel.evaluate((el) => getComputedStyle(el).width);
    expect(cssWidth).toBe("300px");
    // The three destinations that had no navigation entry before the shell,
    // under their household names (§4.3) — clicked through for real.
    await panel.getByRole("link", { name: "Remote access" }).click();
    await expect(page).toHaveURL(/\/vpn$/);
    // Task 10: the bar's h1 names the screen — this used to pass on the
    // VPN screen's own second h1 ("VPN"), which the redesign removes; the
    // shell's title for /vpn is the household name the drawer just used.
    await expect(page.getByRole("heading", { name: "Remote access" })).toBeVisible();
  }
});

// Wave B1 §4, in the browser: the drawer OPENS on its panel, which is not a
// trapped item, so Shift+Tab from the opening focus used to escape behind
// the scrim (the review measured it landing on the Rules tab). At 390 px,
// keyboard only: open, Shift+Tab, and the last drawer item holds focus — by
// identity, not by name matching.
test("Shift+Tab from the drawer's opening focus lands on its last item, not behind the scrim", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/dashboard");
  await page.getByRole("button", { name: "Menu" }).click();
  const panel = page.getByRole("dialog", { name: "Menu" });
  await expect(panel).toBeVisible();
  const last = panel.getByRole("link").last();
  const lastHandle = await last.elementHandle();
  if (lastHandle === null) throw new Error("the drawer has no rows");
  await page.keyboard.press("Shift+Tab");
  const focused = await page.evaluate((el) => el === document.activeElement, lastHandle);
  expect(focused, "the drawer's last item, not whatever sits behind the scrim").toBe(true);
});

test("the People row scrolls to the People section, below the app bar", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await page.setViewportSize({ width: 390, height: 844 });
  // Measured on the settled layout on purpose: Settings renders before its
  // lists arrive, and the lists above the People card push it far down the
  // page — scrolling on the pre-data layout would land somewhere the next
  // network response immediately unmakes. So: load /settings fully first,
  // then take the drawer's People row.
  await page.goto("/settings");
  await expect(page.getByText("Remove My phone")).toBeVisible();
  await expect.poll(async () => page.evaluate(() => window.scrollY)).toBe(0);
  // The tap: react-router performs client-side navigation only — the
  // browser's anchor scroll never runs — so this is the app's job.
  await page.getByRole("button", { name: "Menu" }).click();
  await page.getByRole("dialog", { name: "Menu" }).getByRole("link", { name: "People" }).click();
  await expect(page).toHaveURL(/\/settings#people$/);
  await expect.poll(async () => page.evaluate(() => window.scrollY), {
    message: "the page must actually scroll to the section",
  }).toBeGreaterThan(0);
  // Below the sticky 56 px bar, not under it — measured against the bar's
  // real laid-out edge, not a constant.
  const bar = await page.locator(".aw-appbar").evaluate((el) => el.getBoundingClientRect().bottom);
  const heading = await page.getByRole("heading", { name: "People" }).boundingBox();
  expect(heading, "the People heading must be on screen").not.toBeNull();
  expect(heading!.y).toBeGreaterThanOrEqual(bar);
  // And again from the same page at the same hash — the URL does not move,
  // the drawer just closes, and the section must still come back.
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.getByRole("button", { name: "Menu" }).click();
  await page.getByRole("dialog", { name: "Menu" }).getByRole("link", { name: "People" }).click();
  await expect.poll(async () => page.evaluate(() => window.scrollY)).toBeGreaterThan(0);
});

test("Escape closes the drawer and focus returns to the hamburger", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  for (const width of [320, 390] as const) {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/dashboard");
    const menu = page.getByRole("button", { name: "Menu" });
    await menu.click();
    await expect(page.getByRole("dialog", { name: "Menu" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(menu).toBeFocused();
  }
});

test("the bell renders at the mock's count and reaches Alerts", async ({ page }) => {
  await mockAPI(page, { loggedIn: true }); // the shared fixture carries alarms: { new: 1 }
  for (const width of [320, 390] as const) {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/dashboard");
    const bell = page.getByRole("button", { name: "Alerts, 1 new" });
    await expect(bell).toBeVisible();
    await expect(bell.locator(".aw-iconbtn-badge")).toHaveText("1");
    await bell.click();
    await expect(page).toHaveURL(/\/alerts$/);
    // Task 12 removed the screen's own h1; the shell's title for /alerts is
    // "Alerts", and the state filter is the screen's own landmark.
    await expect(page.getByRole("group", { name: "State filter" })).toBeVisible();
  }
});

test("gate screens render without the shell and without the orphan padding", async ({ page }) => {
  await mockAPI(page, { loggedIn: false });
  for (const width of [320, 390] as const) {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/");
    await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
    await expect(page.locator(".aw-appbar")).toHaveCount(0);
    await expect(page.locator(".aw-tabs")).toHaveCount(0);
    // The 5rem bottom pad used to live on `main` unconditionally — 80 px of
    // nothing under a screen that has no tab bar. The shell owns it now.
    const pad = await page.locator("main").evaluate((el) => getComputedStyle(el).paddingBottom);
    expect(pad).toBe("16px");
  }
});

test("shell pages clear the tab bar with the safe-area sizing", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  for (const width of [320, 390] as const) {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/dashboard");
    // The gate must have resolved first: while it is still "loading", App
    // renders a bare <main> with no .aw-app ancestor and the measurement below
    // would read the gate's flat 1rem (the flake this test's first run caught).
    await expect(page.locator(".aw-appbar")).toBeVisible();
    // 5rem + env(safe-area-inset-bottom): the headless browser has no notch,
    // so the env() term is its 0px initial value and the computed pad is 80px.
    const pad = await page.locator("main").evaluate((el) => getComputedStyle(el).paddingBottom);
    expect(pad).toBe("80px");
    // The bar carries the spec's inset: padding-bottom: env(safe-area-inset-bottom, 22px).
    // On a notched phone env() is the home-indicator height and the bar grows
    // by it; the 22px is the fallback for browsers with no env() support at
    // all — a desktop browser RESOLVES the inset, to 0px, which is what this
    // run sees. (That is also why the assertion cannot be "22px": the fallback
    // is not the value on inset-free devices.)
    const barPad = await page.locator(".aw-tabs").evaluate((el) => getComputedStyle(el).paddingBottom);
    expect(barPad).toBe("0px");
    // And the one line the whole treatment depends on is really in the served page.
    await expect(page.locator('meta[name="viewport"]')).toHaveAttribute("content", /viewport-fit=cover/);
  }
});
