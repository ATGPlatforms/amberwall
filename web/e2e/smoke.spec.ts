import { expect, test } from "@playwright/test";
import { mockAPI } from "./mocks";

test("login → dashboard → device detail", async ({ page }) => {
  await mockAPI(page, { loggedIn: false });
  await page.goto("/");
  await page.getByLabel("Username").fill("ajay");
  await page.getByLabel("Password").fill("a-long-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  // exact: the Talking-now footer says "… on the internet link" (Task 13), and
  // Playwright matches text by substring unless told otherwise.
  await expect(page.getByText("Internet", { exact: true })).toBeVisible();
  await expect(page.getByText("5 of 12 online")).toBeVisible();
  // Decisions 9 and 6 (2026-09-08) in a real browser: the window is the
  // rolling day, and the one device the mock gives a blocked lookup to is a
  // device rather than "1 devices".
  await expect(page.getByText("4 lookups blocked in the last day across 1 device")).toBeVisible();
  // exact: the dashboard's lookups tile links to /protect with a sentence
  // that says "across N devices" whenever N is not one, and Playwright
  // matches an accessible name by substring unless told otherwise. This
  // click means the navigation.
  await page.getByRole("link", { name: "Devices", exact: true }).click();
  await page.getByText("Ajay's laptop").click();
  await expect(page.getByText("Apple, Inc.", { exact: false })).toBeVisible();
});
