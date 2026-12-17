import { expect, test, type Locator, type Page } from "@playwright/test";
import { mockAPI, mockDevicesPauseFlow, mockDifferentRouter, mockNetworkSsidWrite, mockProtectLogSave, mockSettingsGroup, mockTakeoverUnchosen } from "./mocks";

// Wave B1 §5: the real-browser focus pins. jsdom applies no focus fix-up, so
// the defect class this wave fixes — a focused control that becomes disabled
// drops focus to <body>, and .focus() on a disabled element does nothing — is
// invisible to every unit test; the guard (src/test/focusGuard.ts) catches
// the mutations, and these pins prove the visible behaviour a keyboard user
// gets: a control that survives its own action keeps the focus.
//
// Keyboard only, at 390 px: Tab to the control, Enter or Space — never
// click(), whose synthetic focus behaviour could pass where a keyboard user
// fails. The result is awaited ON SCREEN first, then document.activeElement
// is asserted BY IDENTITY against the element the pin reached.

// Tab from the page's top until the target element holds focus. The identity
// check against a captured handle is what makes "Tab to the control" exact —
// no screenshot or name heuristic stands in for activeElement.
async function tabTo(page: Page, target: Locator, maxSteps = 80): Promise<void> {
  const handle = await target.elementHandle();
  if (handle === null) throw new Error("tabTo: target not found");
  for (let i = 0; i < maxSteps; i++) {
    if (await page.evaluate((el) => el === document.activeElement, handle)) return;
    await page.keyboard.press("Tab");
  }
  throw new Error("tabTo: focus never reached the target");
}

test("a row's Pause keeps the focus while it works and reads Resume when it lands", async ({ page }) => {
  test.setTimeout(30_000);
  await page.setViewportSize({ width: 390, height: 844 });
  await mockAPI(page, { loggedIn: true });
  await mockDevicesPauseFlow(page);
  await page.goto("/devices");
  const pause = page.getByRole("button", { name: "Pause Ajay's laptop" });
  await expect(pause).toBeVisible();
  await tabTo(page, pause);
  const control = await pause.elementHandle();
  await page.keyboard.press("Enter");

  // In flight, the pressed control is unavailable — aria-disabled, never the
  // attribute (Ruling N) — and the window is long here: the apply arrives on
  // the stream's next push.
  await expect(page.getByRole("button", { name: "Pause Ajay's laptop" }))
    .toHaveAttribute("aria-disabled", "true");

  // The result on screen: the row's control is named "Resume …" only once the
  // re-read has the paused state.
  const resume = page.getByRole("button", { name: "Resume Ajay's laptop" });
  await expect(resume).toBeVisible({ timeout: 15_000 });
  await expect(resume).not.toHaveAttribute("aria-disabled");
  // By identity: focus never left the control that ran — it is on the very
  // element that now says Resume, not on <body>.
  const focused = await page.evaluate((el) => el === document.activeElement, control);
  expect(focused, "the row's control keeps the focus through its own action").toBe(true);
});

test("switching the lookups log off: the box keeps the focus through dialog and save", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mockAPI(page, { loggedIn: true });
  await mockProtectLogSave(page);
  await page.goto("/protect");
  const box = page.getByRole("checkbox", { name: "Keep a log of lookups per device" });
  await expect(box).toBeVisible();
  await expect(box).toBeChecked();
  await tabTo(page, box);
  const control = await box.elementHandle();

  // OFF passes through the house confirm (spec §9's corrected F5): Space
  // opens the dialog, and Enter lands on the destructive answer only after
  // Tab reaches it.
  await page.keyboard.press("Space");
  const confirm = page.getByRole("button", { name: "Turn off and delete" });
  await expect(confirm).toBeVisible();
  await tabTo(page, confirm);
  await page.keyboard.press("Enter");

  // The result on screen: the save landed and the card re-read — the log's
  // own card says the keeping has stopped, and the box reads unchecked.
  await expect(page.getByText("Amberwall is not keeping a log of lookups.")).toBeVisible();
  await expect(box).not.toBeChecked();
  await expect(box).not.toHaveAttribute("aria-disabled");
  // By identity: through the dialog's opener-restore and the in-flight save,
  // focus settled back on the very box that was switched.
  const focused = await page.evaluate((el) => el === document.activeElement, control);
  expect(focused, "the checkbox keeps the focus through its own confirm and save").toBe(true);
});

test("saving the main Wi-Fi name: Save reads unavailable after the save and still holds the focus", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mockAPI(page, { loggedIn: true });
  await mockNetworkSsidWrite(page);
  await page.goto("/network");
  // The form's stable per-SSID ids (SSIDForm keeps them from M2a so tests
  // carry over) pick the HOME card: two SSID cards label their fields alike.
  const name = page.locator("#n-home");
  await expect(name).toBeVisible();
  await tabTo(page, name);
  await page.keyboard.press("ControlOrMeta+a");
  await page.keyboard.type("MyHome Renamed");
  // Tab to its Save — the home card's, the first Save after its own fields.
  const save = page.locator("form", { has: page.locator("#n-home") }).getByRole("button", { name: "Save" });
  await tabTo(page, save);
  const control = await save.elementHandle();
  await page.keyboard.press("Enter");

  // The result on screen: the card's heading is the written name — the save
  // landed and the screen re-read it.
  const heading = page.getByRole("heading", { name: "MyHome Renamed" });
  await expect(heading).toBeVisible();
  // Not dirty any more, Save reads unavailable — aria-disabled, never the
  // attribute (Ruling N; the post-save !dirty case is the one that used to
  // drop focus on every settings form).
  await expect(save).toHaveAttribute("aria-disabled", "true");
  await expect(save).not.toHaveAttribute("disabled");
  // By identity: Save ran, went unavailable, and kept the focus.
  const focused = await page.evaluate((el) => el === document.activeElement, control);
  expect(focused, "Save keeps the focus across its own save").toBe(true);
});

// The take-over's suggestions (launch-safety spec T9): a suggestion goes once
// its select holds a place, so pressing it hands the focus to that select
// rather than dropping it on <body> with the button. The browser is in
// London, the one place both of the mock's lists have, so both show.
test.describe("the take-over's country and time zone", () => {
  test.use({ locale: "en-GB", timezoneId: "Europe/London" });

  test("a suggestion pressed by keyboard hands the focus to its select, which holds the place", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await mockAPI(page, { loggedIn: true });
    await mockTakeoverUnchosen(page);
    await page.goto("/takeover");
    for (const [name, label, place] of [
      ["Use United Kingdom (this browser's region)", "Country", "United Kingdom"],
      ["Use Europe/London (this browser's time zone)", "Time zone", "Europe/London"],
    ]) {
      const use = page.getByRole("button", { name });
      await expect(use).toBeVisible();
      await tabTo(page, use);
      await page.keyboard.press("Enter");
      // The result on screen: the select holds the place, and the
      // suggestion has gone.
      const select = page.getByLabel(label);
      await expect(select).toHaveValue(place);
      await expect(use).toHaveCount(0);
      // By identity: the focus is on the select, not on <body>.
      const focused = await select.evaluate((el) => el === document.activeElement);
      expect(focused, `the ${label} suggestion hands the focus to its select`).toBe(true);
    }
  });
});

// ── Wave B2 §2: the yank is dead — outcomes land in their own cards ────────

// Task 15's regression, pinned in the browser: "Send test" used to move the
// household 0 → 2,302 px, because the sentence rendered at the page foot in
// a slot that always took the focus. Now the button keeps the focus, the
// window does not move, and the sentence is the Notifications card's own.
test("Send test by keyboard: the page does not move and the focus stays put", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mockAPI(page, { loggedIn: true });
  await page.goto("/settings");
  const send = page.getByRole("button", { name: "Send test" });
  await expect(send).toBeVisible();
  await tabTo(page, send);
  const control = await send.elementHandle();
  const before = await page.evaluate(() => window.scrollY);
  await page.keyboard.press("Enter");

  const sentence = page.getByText("Test sent — check your phone.");
  await expect(sentence).toBeVisible();
  // The sentence is INSIDE the Notifications card.
  const inCard = await sentence.evaluate((el) => !!el.closest("section"));
  expect(inCard, "the sentence is inside the Notifications card").toBe(true);
  // The window did not move (±4 px for sub-pixel layout jitter).
  const after = await page.evaluate(() => window.scrollY);
  expect(Math.abs(after - before), "the page must not scroll for an outcome in the card the household acted in").toBeLessThanOrEqual(4);
  // By identity: the focus is still on the control that ran.
  const focused = await page.evaluate((el) => el === document.activeElement, control);
  expect(focused, "Send test keeps the focus through its own action").toBe(true);
});

// Launch-safety spec O1, by keyboard: Discard is a frozen change's one action.
// The dialog opens on its safe answer; confirmed, the change goes with its
// card, and the sentence that says so takes the focus where the card was.
test("discarding a frozen change by keyboard leaves the focus on the sentence that says so", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mockAPI(page, { loggedIn: true });
  await mockDifferentRouter(page);
  await page.goto("/maintain");
  const discard = page.getByRole("button", { name: "Discard this change" });
  await expect(discard).toBeVisible();
  await tabTo(page, discard);
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("alertdialog", { name: "Discard this change?" });
  await expect(dialog.getByRole("button", { name: "Keep it" })).toBeFocused();
  await tabTo(page, dialog.getByRole("button", { name: "Discard it" }));
  await page.keyboard.press("Enter");
  const sentence = page.getByText("The change was discarded. Nothing was sent to your router.");
  await expect(sentence).toBeVisible();
  const handle = await sentence.elementHandle();
  await page.waitForFunction((el) => el === document.activeElement, handle);
});

// One (c) outcome, also in the browser: the confirmed group delete unmounts
// the row (and the Remove button the dialog restored focus to), so the keyed
// sentence takes the focus INSIDE the Groups card — and inside the viewport.
test("a confirmed group delete lands its sentence in the Groups card, in the viewport", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mockAPI(page, { loggedIn: true });
  await mockSettingsGroup(page);
  await page.goto("/settings");
  // By keyboard, both asks: the activation's modality is what makes
  // :focus-visible match on the sentence the focus claim focuses, which the
  // ring assertion below reads (review round 1, minor 4 — the Tab walk never
  // reaches a tabIndex=-1 node, so this flow is where the claimed ring is
  // proven).
  const remove = page.getByRole("button", { name: "Remove Living room" });
  await tabTo(page, remove);
  await page.keyboard.press("Enter");
  const confirm = page.getByRole("alertdialog").getByRole("button", { name: "Remove Living room" });
  await tabTo(page, confirm);
  await page.keyboard.press("Enter");
  const sentence = page.getByText("The Living room group is gone — its devices are still here.");
  await expect(sentence).toBeVisible();
  // Inside the Groups card.
  const inCard = await sentence.evaluate((el) => !!el.closest("section"));
  expect(inCard, "the sentence is inside the Groups card").toBe(true);
  // Focused, by identity.
  const handle = await sentence.elementHandle();
  await page.waitForFunction((el) => el === document.activeElement, handle);
  // And within the viewport at 390 px.
  const box = await sentence.boundingBox();
  expect(box).not.toBeNull();
  expect(box!.y).toBeGreaterThanOrEqual(0);
  expect(box!.y + box!.height).toBeLessThanOrEqual(844);
  // And it shows the ring while it holds the focus — the same computed
  // check the every-stop walk makes, on a stop that walk can never reach.
  const ring = await sentence.evaluate((el) => {
    const cs = getComputedStyle(el);
    return { style: cs.outlineStyle, width: Number.parseFloat(cs.outlineWidth) };
  });
  expect(ring.style, "the claimed sentence's outline-style").toBe("solid");
  expect(ring.width, "the claimed sentence's outline-width").toBeGreaterThanOrEqual(2);
});
