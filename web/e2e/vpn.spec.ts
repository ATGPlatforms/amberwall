import { expect, test, type Page } from "@playwright/test";
import { mockAPI, mockTakeoverDone, mockVpnBehindARouter, mockVpnPeerWrite } from "./mocks";

// Task 10: the one-time configuration panel in a real browser — the surface
// whose three facts jsdom cannot measure:
// - the only-time warning precedes the code in document order (F6: it must
//   be read before the moment it describes);
// - the config's text wraps inside its own box, so the page never scrolls
//   sideways at 320 px (F6's measured term: scrollWidth vs clientWidth);
// - after a confirmed Replace, focus lands on the new panel's HEADING — the
//   shown-once hand-off, announced without being made modal.
test("the one-time config: warning above the code, no sideways scroll, focus announces", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockVpnPeerWrite(page);
  await page.setViewportSize({ width: 320, height: 720 });
  await page.goto("/vpn");
  await expect(page.getByRole("button", { name: "Replace Ada's phone" })).toBeVisible();

  // Fix round 1: the 44 px floor is a browser measurement, not a sheet
  // claim — jsdom lays nothing out, and the sheet's old 34 px row-action
  // exception made every row action a sub-floor target that no code review
  // could see. shell.spec's boundingBox pattern, applied to both actions
  // of all three peers.
  for (const b of await page.getByRole("button", { name: /^(Remove|Replace) / }).all()) {
    const box = await b.boundingBox();
    const label = await b.getAttribute("aria-label");
    expect(box, `${label} is laid out`).not.toBeNull();
    expect(box!.height, `${label} clears the 44 px floor`).toBeGreaterThanOrEqual(44);
  }

  await page.getByRole("button", { name: "Replace Ada's phone" }).click();
  await page.getByRole("button", { name: "Replace the code" }).click();
  const heading = page.getByRole("heading", { name: "Scan this with the WireGuard app" });
  await expect(heading).toBeVisible();

  // Wave B2 §0: the QR is drawn asynchronously (QRCode.toDataURL resolves
  // after the panel renders), so the order-and-measure step below waited on
  // nothing and could evaluate while the img was still absent — the race
  // B1's worker flagged. The code is on screen before anything about it is
  // asserted or measured.
  await expect(page.getByAltText("WireGuard configuration QR code")).toBeVisible();

  // The warning precedes the code in document order — scoped to the panel,
  // because the screen's NAT messages are their own role="alert"s.
  const warningFirst = await page.evaluate(() => {
    const img = document.querySelector("img[alt='WireGuard configuration QR code']");
    const warning = img?.closest("section")?.querySelector("p[role='alert']");
    if (!img || !warning) return false;
    return !!(warning.compareDocumentPosition(img) & Node.DOCUMENT_POSITION_FOLLOWING);
  });
  expect(warningFirst).toBe(true);

  // No horizontal page scroll at 320 px: the wrapped config keeps the page
  // as wide as the viewport, headless scrollbars included.
  const { scrollWidth, clientWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(scrollWidth).toBeLessThanOrEqual(clientWidth);

  // The hand-off: focus is on the heading — inert, announced, and unable to
  // dismiss or regenerate the code it names.
  await expect(heading).toBeFocused();
});

// Launch-safety spec O6: the two NAT messages, each word for word, on the
// endpoint card and beside the never-connected tablet, at 320 px with no
// sideways scroll. The private one carries the router's internet address and
// the WireGuard port inside a long sentence, and jsdom lays nothing out.
// mockAPI's own view is carrier-grade NAT; mockVpnBehindARouter layers a
// private address over it.
const natMessages: { kind: string; layer: (page: Page) => Promise<void>; message: string }[] = [
  {
    kind: "carrier-grade NAT",
    layer: async () => {},
    message: "Your internet provider shares one public address among several customers (carrier-grade NAT), so devices outside your home can't reach this router. Remote access won't work until your provider gives you your own public address. Many providers will, if you ask.",
  },
  {
    kind: "private-address",
    layer: mockVpnBehindARouter,
    message: "This router reaches the internet through another router or modem: its internet address, 10.73.31.114, is a private one. For remote access from outside, that box must pass UDP port 13231 on to this router (a port forward), or be put in bridge mode. If it's your provider's box and you can't change it, ask them. If your provider gives this router a private address directly, remote access won't work until they give you a public one.",
  },
];
for (const c of natMessages) {
  test(`the ${c.kind} message reads in full at 320 px, with no sideways scroll`, async ({ page }) => {
    await mockAPI(page, { loggedIn: true });
    await c.layer(page);
    await page.setViewportSize({ width: 320, height: 720 });
    await page.goto("/vpn");
    await expect(page.getByText(c.message)).toHaveCount(2);
    await expect(page.getByText(c.message).first()).toBeVisible();
    const { scrollWidth, clientWidth } = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    expect(scrollWidth).toBeLessThanOrEqual(clientWidth);
  });
}

// ─── Wave C §5: every QR is drawn to be scanned ────────────────────────────

// F6 item 3, measured in the browser: the panel's QR is generated at
// 512 px (qr-codes.test.ts pins the generation) and sized by the sheet
// (.aw-qr) — so at 320 px the raster the phone scans is fluid to the card,
// and the img carries no fixed pixel dimensions that could squeeze it.
// The scan-relevant claim is the rendered size: at 320 px the code is
// wider than the old fixed 220 px and never a smeared non-integer
// downscale of a default-scale draw.
test("the one-time panel's QR is fluid at 320 px and rendered at the sheet's size", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockVpnPeerWrite(page);
  await page.setViewportSize({ width: 320, height: 720 });
  await page.goto("/vpn");
  await page.getByRole("button", { name: "Replace Ada's phone" }).click();
  await page.getByRole("button", { name: "Replace the code" }).click();
  const img = page.getByAltText("WireGuard configuration QR code");
  await expect(img).toBeVisible();
  // No fixed dimensions: the sheet owns the size.
  expect(await img.getAttribute("width")).toBeNull();
  expect(await img.getAttribute("height")).toBeNull();
  expect(await img.evaluate((el) => el.className)).toContain("aw-qr");
  // Fluid: the rendered width is the sheet's own formula, evaluated —
  // min(16rem, the card's content width), never a fixed 220 or 180.
  const box = await img.boundingBox();
  const contentWidth = await img.evaluate((el) => {
    const parent = el.parentElement!;
    const cs = getComputedStyle(parent);
    return parent.getBoundingClientRect().width
      - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight)
      - parseFloat(cs.borderLeftWidth) - parseFloat(cs.borderRightWidth);
  });
  expect(box).not.toBeNull();
  const expected = Math.min(256, contentWidth);
  expect(
    Math.abs(box!.width - expected),
    `the code renders at min(16rem, ${contentWidth}px) — the sheet's own formula`,
  ).toBeLessThan(1);
});

// M4, confirmed rather than assumed: the take-over done step's Wi-Fi codes
// used to sit in a figure.row with their caption squeezed beside them at
// 320 px. Wave A's .row wrap is the fix this pin verifies — the caption
// sits ABOVE its code (it reads first), never beside it, and the code
// never leaves the card.
test("the take-over done step's Wi-Fi caption sits above its code at 320 px (M4)", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverDone(page);
  await page.setViewportSize({ width: 320, height: 720 });
  await page.goto("/takeover");
  // The done step's own heading, and a drawn code under its caption.
  await expect(page.getByRole("heading", { name: "Your router is ready" })).toBeVisible();
  const figure = page.locator("figure", { has: page.locator("img.aw-qr") }).first();
  await expect(figure.locator("img.aw-qr")).toBeVisible();
  const stacked = await figure.evaluate((el) => {
    const caption = el.querySelector("figcaption")!;
    const img = el.querySelector("img")!;
    const c = caption.getBoundingClientRect();
    const i = img.getBoundingClientRect();
    // Stacked means vertical separation: the caption's bottom edge is at
    // or above the image's top edge — no shared line, no side-by-side.
    return c.bottom <= i.top + 0.5;
  });
  expect(stacked, "the caption and its code do not share a line at 320 px").toBe(true);
});
