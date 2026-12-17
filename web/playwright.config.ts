import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "e2e",
  // CI hygiene: one retry absorbs runner timing flakes without hiding real
  // failures; forbidOnly stops a stray test.only from shrinking the suite.
  retries: process.env.CI ? 1 : 0,
  forbidOnly: !!process.env.CI,
  use: { baseURL: "http://127.0.0.1:4173" },
  webServer: {
    command: "npm run build && npm run preview",
    url: "http://127.0.0.1:4173",
    // Wave D gate 7: unconditionally false. `!process.env.CI` meant two
    // concurrent LOCAL runs silently shared one build on this fixed port —
    // each run saw whatever the other's preview served, which is the
    // reviewer's best explanation for an unreproducible `114 passed` first
    // run against `176 passed` every time after. A few seconds of start-up
    // is worth never wondering again.
    reuseExistingServer: false,
    timeout: 180_000,
  },
});
