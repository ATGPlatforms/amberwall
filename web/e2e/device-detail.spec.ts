import { expect, test } from "@playwright/test";
import { mockAPI } from "./mocks";

// F1, measured (Wave C §4): Pause is the most-used action in the product,
// and the reason it moves to second on the device page is that a parent at
// dinner reaches it without scrolling. So the claim is pinned as geometry,
// not as order: on a fresh load at 390×844 (the phone the redesign is drawn
// for), the Pause card's first control is entirely inside the viewport with
// the page at its natural scroll position. A fresh load is part of the pin —
// the household arrives here from the Devices row, not pre-scrolled.
test("on a fresh load at 390×844 the Pause card's first control is in the viewport", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mockAPI(page, { loggedIn: true });
  await page.goto("/devices/1");
  const pauseCard = page.locator("section", { has: page.getByRole("heading", { name: "Pause" }) });
  const firstControl = pauseCard.getByRole("button", { name: "30 minutes" });
  await expect(firstControl).toBeVisible();
  expect(await page.evaluate(() => window.scrollY)).toBe(0);
  const box = await firstControl.boundingBox();
  expect(box, "the control has a box").not.toBeNull();
  const viewport = page.viewportSize()!;
  expect(box!.y, "the control starts inside the viewport").toBeGreaterThanOrEqual(0);
  expect(box!.y + box!.height, "the control ends inside the viewport").toBeLessThanOrEqual(viewport.height);
});
