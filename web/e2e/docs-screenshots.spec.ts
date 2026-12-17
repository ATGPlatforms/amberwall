// The guide's six take-over screenshots (docs spec §3). Each test lands the
// wizard on one step from the screenshots' own clean fixture, waits for the
// step's heading by role and name AND for a data-derived settled signal (the
// step's own reads back — a screenshot taken mid-render is a different
// picture every run), and — only with AW_DOCS_SCREENSHOTS=1, which
// `make screenshots` sets — saves an element screenshot of the wizard's
// content into docs/images/. Every other run, CI's e2e job included, still
// renders each step (a broken step fails the suite) and then checks the SET
// of names it would write against the PNGs in docs/images: none missing,
// none extra. Pixels are never compared, which would be flaky across
// machines; the CONTRIBUTING line and review keep the pictures true.
import { expect, test, type Page } from "@playwright/test";
import { mkdirSync, readdirSync } from "node:fs";
import path from "node:path";
import { mockAPI } from "./mocks";
import { docsDone, docsFound, docsNetwork, docsReview, docsRunning, docsSignIn, mockDocsTakeover } from "./docs-fixtures";

const SHOOTING = process.env.AW_DOCS_SCREENSHOTS === "1";
// Playwright always runs from web/ (npm --prefix web run e2e), so the
// repo's docs/images is one level up.
const DOCS_IMAGES = path.resolve(process.cwd(), "..", "docs", "images");

// Spec §3.1's table, verbatim: the names follow the wizard's phases. Each
// step's settled signal is something only its own data can render, so the
// screenshot runs after the reads the step makes have answered.
const STEPS: Array<{ name: string; file: string; heading: string; answer: unknown; settled: (page: Page) => Promise<void> }> = [
  {
    name: "sign in", file: "takeover-1-sign-in.png", heading: "Set up a router from scratch", answer: docsSignIn,
    settled: async (page) => {
      await expect(page.getByRole("button", { name: "Look at my router" })).toBeAttached();
    },
  },
  {
    name: "found", file: "takeover-2-found.png", heading: "What we found", answer: docsFound,
    settled: async (page) => {
      await expect(page.getByRole("button", { name: "Continue" })).toBeAttached();
      await expect(page.getByText("hAP ax^3")).toBeAttached();
    },
  },
  {
    name: "network", file: "takeover-3-network.png", heading: "Your network", answer: docsNetwork,
    settled: async (page) => {
      // The country list is the step's own read (GET /intent/choices); its
      // options existing is the signal that read has answered.
      await expect(page.getByRole("option", { name: "United Kingdom" })).toBeAttached();
      await expect(page.getByRole("button", { name: "Use United Kingdom (this browser's region)" })).toBeAttached();
      await expect(page.getByRole("button", { name: "Use Europe/London (this browser's time zone)" })).toBeAttached();
    },
  },
  {
    name: "review", file: "takeover-4-review.png", heading: "Ready to set up your router", answer: docsReview,
    settled: async (page) => {
      await expect(page.getByLabel('Type "take over" to confirm')).toBeAttached();
    },
  },
  {
    name: "running", file: "takeover-5-running.png", heading: "Setting up your router", answer: docsRunning,
    settled: async (page) => {
      // The stage list renders from the job's messages; "Working" on the
      // waiting stage is the fixture's own last write.
      await expect(page.getByText("Working")).toBeAttached();
    },
  },
  {
    name: "done", file: "takeover-6-done.png", heading: "Your router is ready", answer: docsDone,
    settled: async (page) => {
      // The audit card is the step's own read (GET /audit).
      await expect(page.getByText("Is my router secure?")).toBeAttached();
    },
  },
];

// §3.2's capture settings: a 1280×900 viewport, scale 1 (⚑2), the clock
// frozen, animations off and the caret hidden, only the wizard's content (the
// screen's own <main>, no app bar, no footer, so no version string goes stale)
// and the bundled Figtree. colorScheme is pinned so a machine's preference
// cannot vary the pictures; Amberwall is dark-only, so they are dark.
// The browser's locale and time zone are a UK household's. The network step
// offers "Use <country> (this browser's region)" and "Use <zone> (this
// browser's time zone)" when the browser's own are on the router's lists,
// and the guide describes both buttons, so every machine renders the same
// picture 3 (R-F1, superseding C-3).
test.use({ viewport: { width: 1280, height: 900 }, colorScheme: "light", deviceScaleFactor: 1, locale: "en-GB", timezoneId: "Europe/London" });

for (const step of STEPS) {
  test(`docs screenshot: ${step.name}`, async ({ page }) => {
    // install fakes the timers; setFixedTime then pins Date.now and new Date()
    // to one instant, and the Z makes it the same instant on any machine.
    await page.clock.install();
    await page.clock.setFixedTime(new Date("2026-10-10T12:00:00Z"));
    await mockAPI(page, { loggedIn: true });
    await mockDocsTakeover(page, step.answer);
    await page.goto("/takeover");
    await expect(page.getByRole("heading", { name: step.heading })).toBeVisible();
    await step.settled(page);
    // Animations and the caret are motion a PNG cannot carry, and a
    // half-played one is a different picture every run. The app bar is
    // sticky and would ride over a step taller than the viewport (the done
    // step is), and the focus ring a heading takes on mount is not part of
    // the picture either.
    await page.addStyleTag({
      content: "*, *::before, *::after { animation: none !important; transition: none !important; caret-color: transparent !important; } .aw-appbar { position: static !important; } *:focus-visible { outline: none !important; }",
    });
    await page.evaluate(() => document.fonts.ready);
    if (SHOOTING) {
      mkdirSync(DOCS_IMAGES, { recursive: true });
      await page.getByRole("main").screenshot({ path: path.join(DOCS_IMAGES, step.file) });
    }
  });
}

test("the guide's image set is exactly the wizard's steps", () => {
  // The set check (§3.2), in every run: the names this suite would write
  // equal the PNGs in docs/images — none missing, none extra. The six
  // expected names are a floor on both sides first, so an empty directory
  // and an empty suite cannot pass by agreeing on nothing.
  const written = readdirSync(DOCS_IMAGES).filter((f) => f.endsWith(".png")).sort();
  const expected = STEPS.map((s) => s.file).sort();
  // Spec §3.1's six names, verbatim, before any comparison: a mistyped name
  // in STEPS cannot pass by agreeing with an equally mistyped file.
  expect(expected).toEqual([
    "takeover-1-sign-in.png",
    "takeover-2-found.png",
    "takeover-3-network.png",
    "takeover-4-review.png",
    "takeover-5-running.png",
    "takeover-6-done.png",
  ]);
  expect(written).toEqual(expected);
  expect(written.length).toBeGreaterThanOrEqual(6);
});
