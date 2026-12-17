import { expect, test } from "@playwright/test";
import { mockAPI } from "./mocks";

// Wave D item 3: Ruling N removed the native disabled from the raw controls
// whose write is in flight (aria-disabled="true", still focusable) and the
// sheet kept an unavailable LOOK for buttons only — `button[aria-disabled]`.
// Every checkbox that carries the attribute (Protect's lists/protection/
// threats/lookups boxes, Rules' per-rule On, Maintain's force box) kept its
// fully-available look: a household taps a protection toggle, sees no
// change in the control, and taps again. The sheet's rule now covers every
// control that can carry the attribute; this pin proves the visible
// behaviour in the live renderer: with a write in flight, the checkbox's
// computed style differs from its available state — and recovers when the
// write lands.

test("a protection checkbox whose save is in flight reads unavailable, and recovers", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mockAPI(page, { loggedIn: true });
  // Hold the save in flight until the pin has measured the control both
  // ways: the PATCH answers only when the pin releases it.
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/api/v1/protect", (route) => {
    if (route.request().method() !== "PATCH") return route.fallback();
    return held.then(() => route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({ opCount: 1, lines: [], ops: [], changes: [], findings: [],
        guard: "safe-mode", guardText: "Protected by safe mode.", liveHash: "abc", drift: [] }),
    }));
  });
  await page.goto("/protect");
  const box = page.getByRole("checkbox", { name: "Safe search" });
  await expect(box).toBeVisible();
  const opacity = () => box.evaluate((el) => getComputedStyle(el).opacity);
  // Available: fully opaque.
  expect(await opacity()).toBe("1");
  await box.click();
  // In flight: Ruling N's attribute, and a look that says so.
  await expect(box).toHaveAttribute("aria-disabled", "true");
  expect(await opacity(), "the in-flight control must read unavailable").not.toBe("1");
  // The write lands: the attribute and the look recover together.
  release();
  await expect(box).not.toHaveAttribute("aria-disabled");
  expect(await opacity()).toBe("1");
});
