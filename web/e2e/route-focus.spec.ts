import { expect, test, type Locator, type Page } from "@playwright/test";
import { mockAPI } from "./mocks";
import { installSettle, settle } from "./routes";

// M5c (W4): a route change moves the focus to the page's name, the shell's
// h1, or to the heading of the section the URL's hash names. A screen that
// takes the focus itself keeps it, and the drawer's restore-to-opener never
// wins. This runs in real Chromium because only a browser says what the
// drawer's close and the navigation do to the focus when BrowserRouter
// commits them separately (the navigation is a transition).
//
// Keyboard only, at 390 px (the phone shell, with the tab bar and the
// drawer): Tab to the control, then Enter, never click(). The destination's
// own content is awaited, then settle, then the focus is asserted ONCE, by
// identity. Never expect.poll: a poll can pass on a focus that moves again a
// moment later.

// Tab from where the focus is until the target holds it (focus.spec.ts's
// walk): identity against a captured handle, not a name heuristic.
async function tabTo(page: Page, target: Locator, maxSteps = 80): Promise<void> {
  const handle = await target.elementHandle();
  if (handle === null) throw new Error("tabTo: target not found");
  for (let i = 0; i < maxSteps; i++) {
    if (await page.evaluate((el) => el === document.activeElement, handle)) return;
    await page.keyboard.press("Tab");
  }
  throw new Error("tabTo: focus never reached the target");
}

// A red run names where the focus is instead.
async function expectFocused(page: Page, target: Locator, what: string): Promise<void> {
  const handle = await target.elementHandle();
  if (handle === null) throw new Error(`expectFocused: ${what}: target not found`);
  const [focused, where] = await page.evaluate((el) => {
    const a = document.activeElement as HTMLElement | null;
    const name = a === null || a === document.body ? "<body>"
      : `<${a.tagName.toLowerCase()}> "${(a.getAttribute("aria-label") ?? a.textContent ?? "").trim().slice(0, 40)}"`;
    return [el === a, name] as const;
  }, handle);
  expect(focused, `${what}; the focus is on ${where}`).toBe(true);
}

const pageName = (page: Page) => page.locator("h1.aw-appbar-title");

async function arrive(page: Page, path: string, ready: Locator): Promise<void> {
  await page.goto(path);
  await ready.waitFor();
  await settle(page);
}

// Opens the drawer from the hamburger and takes one of its rows, by keyboard.
async function takeDrawerRow(page: Page, row: string): Promise<void> {
  await tabTo(page, page.getByRole("button", { name: "Menu" }));
  await page.keyboard.press("Enter");
  await tabTo(page, page.getByRole("dialog", { name: "Menu" }).getByRole("link", { name: row, exact: true }), 20);
  await page.keyboard.press("Enter");
}

test.beforeEach(async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await installSettle(page);
  await mockAPI(page, { loggedIn: true });
});

test("a tab lands the focus on the page's name", async ({ page }) => {
  await arrive(page, "/dashboard", page.getByText("Router health"));
  await tabTo(page, page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Devices" }));
  await page.keyboard.press("Enter");
  await page.getByText("Ajay's laptop").waitFor();
  await settle(page);
  await expect(pageName(page)).toHaveText("Devices");
  await expectFocused(page, pageName(page), "the Devices tab changed the page");
});

test("a Devices row lands the focus on the page's name, never on <body>", async ({ page }) => {
  await arrive(page, "/devices", page.getByText("Ajay's laptop"));
  await tabTo(page, page.locator("main a[href='/devices/1']").first());
  await page.keyboard.press("Enter");
  await page.getByRole("heading", { name: "Same device, different address?" }).waitFor();
  await settle(page);
  await expectFocused(page, pageName(page), "the row unmounted with the page it was on");
});

test("a drawer row lands the focus on the page's name, not back on Menu", async ({ page }) => {
  await arrive(page, "/dashboard", page.getByText("Router health"));
  await takeDrawerRow(page, "Network");
  await page.getByRole("button", { name: "Share MyHome-Guest" }).waitFor();
  await settle(page);
  await expect(pageName(page)).toHaveText("Network");
  await expectFocused(page, pageName(page), "the drawer closed as the page changed");
});

test("the People row lands the focus on the People heading, below the app bar", async ({ page }) => {
  // The settled page first (shell.spec.ts's reason): the lists above the
  // People card push it down as they arrive.
  await arrive(page, "/settings", page.getByText("Remove My phone"));
  await takeDrawerRow(page, "People");
  await expect(page).toHaveURL(/\/settings#people$/);
  await settle(page);
  const people = page.getByRole("heading", { name: "People" });
  await expectFocused(page, people, "the hash names the People section");
  // The focus did not move the page: the heading is where the scroll put it.
  const bar = await page.locator(".aw-appbar").evaluate((el) => el.getBoundingClientRect().bottom);
  const box = await people.boundingBox();
  expect(box, "the People heading must be on screen").not.toBeNull();
  expect(box!.y).toBeGreaterThanOrEqual(bar);
  expect(box!.y + box!.height).toBeLessThanOrEqual(844);
});

test("the People row from another page lands on the People heading too", async ({ page }) => {
  await arrive(page, "/dashboard", page.getByText("Router health"));
  await takeDrawerRow(page, "People");
  await page.getByText("Remove My phone").waitFor();
  await settle(page);
  await expectFocused(page, page.getByRole("heading", { name: "People" }), "the hash names the People section");
});

test("Set up a router keeps the focus its own step heading takes", async ({ page }) => {
  await arrive(page, "/dashboard", page.getByText("Router health"));
  await takeDrawerRow(page, "Set up a router");
  const step = page.getByRole("heading", { name: "What we found" });
  await step.waitFor();
  await settle(page);
  // The claim lands after the route change's own focus. Long enough for a
  // focus that waited to land on top of it: it must not have waited.
  await page.waitForTimeout(500);
  await expectFocused(page, step, "the wizard's step heading claims the focus once its first read lands");
});

// Rules and Remote access hand the focus on from an opener to the form it
// opens. Those hand-offs follow the household's own press, never a route
// change, so the route's landing must leave them alone.
test("after a route change, Rules' Add a rule still hands the focus to the rule's first field", async ({ page }) => {
  await arrive(page, "/dashboard", page.getByText("Router health"));
  await tabTo(page, page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Rules" }));
  await page.keyboard.press("Enter");
  await page.getByText("Minecraft at homework time").waitFor();
  await settle(page);
  await expectFocused(page, pageName(page), "the Rules tab changed the page");
  await tabTo(page, page.getByRole("button", { name: "Add a rule" }));
  await page.keyboard.press("Enter");
  await settle(page);
  await expectFocused(page, page.locator("#new-name"), "Add a rule opened its form");
});

test("after a route change, Remote access's Add a device still hands the focus to Name", async ({ page }) => {
  await arrive(page, "/dashboard", page.getByText("Router health"));
  await takeDrawerRow(page, "Remote access");
  await page.getByText("Ada's phone").waitFor();
  await settle(page);
  await expectFocused(page, pageName(page), "the drawer row changed the page");
  await tabTo(page, page.getByRole("button", { name: "Add a device" }));
  await page.keyboard.press("Enter");
  await settle(page);
  await expectFocused(page, page.getByRole("textbox", { name: "Name" }), "Add a device opened its form");
});
