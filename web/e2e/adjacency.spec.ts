import { expect, test, type Locator } from "@playwright/test";
import { openRoute, settle } from "./routes";

// §7's F13, made structural (Wave B3 §3): opposite actions — one undoes,
// removes or opposes the other — are never adjacent across a bare whitespace
// node or touching. Each named pair rides in the sheet's .aw-row-actions
// group, and this pin measures the real boxes in real Chromium: the gap
// between the two boxes, horizontal or vertical (whichever separates them),
// is at least the sheet's 12 px rhythm, at 320 and at 1280.
//
// LookupRows' Allow/Block is measured too — Wave A moved it into the group;
// this verifies the 12 px landed, it does not re-fix.

type Box = { x: number; y: number; width: number; height: number };

function separation(a: Box, b: Box): number {
  const verticalOverlap = Math.min(a.y + a.height, b.y + b.height) - Math.max(a.y, b.y);
  if (verticalOverlap > 0) {
    return Math.max(b.x - (a.x + a.width), a.x - (b.x + b.width));
  }
  return Math.max(b.y - (a.y + a.height), a.y - (b.y + b.height));
}

async function gap(first: Locator, second: Locator): Promise<number> {
  const a = await first.boundingBox();
  const b = await second.boundingBox();
  expect(a, "the first action is visible").not.toBeNull();
  expect(b, "the second action is visible").not.toBeNull();
  return separation(a!, b!);
}

const VIEWPORTS = [
  { width: 320, height: 568 },
  { width: 1280, height: 720 },
];

for (const vp of VIEWPORTS) {
  test(`Maintain: Apply and Discard sit at least 12 px apart at ${vp.width} px`, async ({ page }) => {
    test.slow();
    await openRoute(page, { route: "/maintain", label: "Maintain", ready: (p) => p.getByRole("button", { name: "Show what Amberwall tells your router" }).waitFor() }, { viewport: vp });
    const g = await gap(
      page.getByRole("button", { name: "Apply this change" }),
      page.getByRole("button", { name: "Discard this change" }),
    );
    await settle(page);
    expect(g, `Apply/Discard separation is ${g}px`).toBeGreaterThanOrEqual(12);
  });

  test(`Rules: Edit and Remove sit at least 12 px apart at ${vp.width} px`, async ({ page }) => {
    test.slow();
    await openRoute(page, { route: "/rules", label: "Rules", ready: (p) => p.getByText("Minecraft at homework time").waitFor() }, { viewport: vp });
    const card = page.locator(".aw-card", { hasText: "Minecraft at homework time" });
    const g = await gap(
      card.getByRole("button", { name: "Edit" }),
      card.getByRole("button", { name: "Remove" }),
    );
    await settle(page);
    expect(g, `Edit/Remove separation is ${g}px`).toBeGreaterThanOrEqual(12);
  });

  test(`Protect: Allow and Block sit at least 12 px apart at ${vp.width} px`, async ({ page }) => {
    test.slow();
    await openRoute(page, { route: "/protect", label: "Protect", ready: (p) => p.getByRole("button", { name: /Allow this name/ }).first().waitFor() }, { viewport: vp });
    const row = page
      .locator(".aw-row")
      .filter({ has: page.getByRole("button", { name: /Allow this name/ }) })
      .first();
    const g = await gap(
      row.getByRole("button", { name: /Allow this name/ }),
      row.getByRole("button", { name: /Block this name/ }),
    );
    await settle(page);
    expect(g, `Allow/Block separation is ${g}px`).toBeGreaterThanOrEqual(12);
  });
}
