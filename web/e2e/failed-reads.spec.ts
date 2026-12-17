import { expect, test, type Page } from "@playwright/test";
import { mockAPI } from "./mocks";
import { routes } from "./routes";

// F11, made structural in the browser (Wave C §1): with every GET /api/*
// answering 500, a failed read must never read as emptiness — every screen
// says so, with a role="alert" carrying the server's own sentence, before
// any empty state could stand in for it. The unit suite pins each screen's
// slot; this pin runs the whole route module so a future screen that boots
// into a silent empty state on a dead API fails here too.
//
// The route list is the shared module (Wave B2 §0): a route added to App.tsx
// and the module is measured here automatically; the module-vs-App check
// (src/route-list.test.ts) is what fails when only one of the two knows it.
//
// Only GETs fail: POST /draft/preview is the tray's read and it must stay
// quiet by design (a count that cannot be read renders nothing), and the
// gate's auth/me must succeed so the shell opens at all. The stream is
// excluded — an EventSource that answers 500 just retries for ever.

const FAIL_BODY = JSON.stringify({ error: "the router could not be reached" });

async function failReads(page: Page): Promise<void> {
  await page.route("**/api/v1/**", (route) => {
    const req = route.request();
    const url = req.url();
    if (req.method() === "GET" && !url.includes("/auth/me") && !url.includes("/stream")) {
      return route.fulfill({ status: 500, contentType: "application/json", body: FAIL_BODY });
    }
    return route.fallback();
  });
}

for (const def of routes) {
  // The sign-in screen makes no claim about data — its only reads are the
  // gate's, whose failure the gate answers with the safe default (App.tsx's
  // own comment) — so it is the one route with no failure to announce.
  const exempt = def.route === "/login";
  test(`${def.label}: with every read failing, a role="alert" is visible${exempt ? " (exempt)" : ""}`, async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await mockAPI(page, { loggedIn: def.loggedIn ?? true });
    await failReads(page);
    await page.goto(def.route);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    if (exempt) {
      // No alert anywhere: the form claims nothing that could be false.
      expect(await page.getByRole("alert").count()).toBe(0);
      return;
    }
    // Wave D gate 4: not just AN alert — the RIGHT one, the role="alert"
    // carrying the server's own sentence. Any visible alert would pass on
    // an unrelated card's warning while the failed read itself sat silent.
    await expect(
      page.getByRole("alert").filter({ hasText: "the router could not be reached" }).first(),
    ).toBeVisible();
  });
}
