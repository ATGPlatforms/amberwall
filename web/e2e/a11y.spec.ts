import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { mockAPI, mockDeviceDetailExtras, mockDevicePaused, mockDifferentRouter, mockLoginRefused, mockProtectLogOff, mockRouterExperimental, mockRouterUnconfirmed, mockRouterVersionWarning, mockRulesWebsiteAllow, mockTakeoverDone, mockTakeoverGateInternetNotEthernet, mockTakeoverGateInternetVlan, mockTakeoverGateNotEnoughMemory, mockTakeoverGateNothingForHome, mockTakeoverGateOldWifi, mockTakeoverInternetUnknown, mockTakeoverNoRadios, mockTakeoverNoRadiosDone, mockTakeoverNotes, mockTakeoverOffer, mockTakeoverOutOfDate, mockTakeoverRenumber, mockTakeoverRestoreLeft, mockTakeoverReviewExpired, mockTakeoverSignInRefused, mockTakeoverUnchecked, mockTakeoverUnchosen, mockTakeoverUntested, mockTakeoverWanMoved, mockTakeoverWanRefused, mockTakeoverWifiConfirm, mockTakeoverWifiUnreachable, mockVpnBehindARouter, mockVpnOff, mockVpnPeerWrite } from "./mocks";
import { openRoute, routes } from "./routes";

// W2 (M5c spec §5.6): the loop walks the SHARED route module, as the h1
// guard below, the overflow check and the focus sweep do, so a route known
// to them cannot escape the scan (src/route-list.test.ts pins the loop's
// shape). openRoute arrives at each route's settled, populated page: its
// `ready` is the data-derived signal the old readyText map was — an empty or
// fallback-state DOM is itself axe-clean, so the scan must never run against
// one — and its `act` opens what the route's household path opens.
//
// The extras open or assert what even that page never shows, keyed by
// route; the guard after them fails an extra whose route the module lacks,
// which would otherwise never run.
const AXE_EXTRAS: Record<string, (page: Page) => Promise<void>> = {
  "/protect": async (page) => {
    // The Threats card only renders once the view's threats object has
    // loaded; an empty card is trivially axe-clean.
    await expect(page.getByText("4,649 of 60,000 addresses")).toBeVisible();
    // Launch-safety spec T10: the plain choice to Quad9, and the line above
    // the encrypted choices.
    await expect(page.getByRole("radio", { name: "Plain, to Quad9" })).toBeVisible();
    await expect(page.getByText("Encrypted lookups may not work on every router.")).toBeVisible();
  },
  "/network": async (page) => {
    // Launch-safety spec T10: the mock's internet connection has IPv6 on, so
    // the warning under "Use IPv6" is on the page the scan reads.
    await expect(page.getByText(/^Some of Amberwall's controls work on IPv4 only/)).toBeVisible();
  },
  "/dashboard": async (page) => {
    // The Talking-now card only renders its rows once the status has
    // loaded; an empty card is trivially axe-clean.
    await expect(page.getByText("↓ 3.1 GB · ↑ 640 MB today — the router counted ↓ 3.6 GB · ↑ 700 MB on the internet link")).toBeVisible();
  },
  "/router": async (page) => {
    await expect(page.getByText("Usage: 312 connections every 10 s")).toBeVisible();
  },
  "/settings": async (page) => {
    await expect(page.getByLabel("Usage by the hour")).toBeVisible();
  },
  "/takeover": async (page) => {
    // P12's confirmation only renders after a click, so the scan below would
    // otherwise never see its question or its two buttons.
    await page.getByRole("button", { name: "Stop this set-up" }).click();
    await expect(page.getByText("Stop this set-up? Nothing has been changed on the router yet.")).toBeVisible();
  },
  "/rules": async (page) => {
    // The create form is behind its own button, so the scan would
    // otherwise never see a single one of its nine controls (spec §10:
    // the axe scan covers the Rules screen with a rule present AND its
    // create form open).
    await page.getByRole("button", { name: "Add a rule" }).click();
    await expect(page.getByLabel("What to block or allow")).toBeVisible();
    // The day and time fields are behind the "when" select, and are the
    // one fieldset on the screen.
    await page.getByLabel("When it applies").selectOption("times");
    await expect(page.getByRole("group", { name: "Days and times" })).toBeVisible();
  },
};

test("every axe extra belongs to a route in the shared module", () => {
  const known = new Set(routes.map((r) => r.route));
  expect(Object.keys(AXE_EXTRAS).filter((route) => !known.has(route))).toEqual([]);
});

for (const def of routes) {
  test(`axe: ${def.route}`, async ({ page }) => {
    await openRoute(page, def);
    await AXE_EXTRAS[def.route]?.(page);
    // wcag22aa is in this list on purpose, though spec §7 does not name it:
    // in axe-core 4.13 the target-size rule is tagged wcag22aa ONLY, so the
    // spec's five tags turn on heading-order, region and
    // page-has-heading-one but silently leave target-size off — the one rule
    // the spec says the widening exists to run. Checked against
    // axe-core.getRules() before widening (Task 15).
    const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
    expect(results.violations).toEqual([]);
  });
}

// O5 of the launch-safety spec: a website allow's form asks neither who the
// rule is for nor when, and says why, and the card of one kept with times
// and for one group says under each that it isn't used. The form needs an
// action to reach, and the card a rule mockAPI's own rules never hold, so
// this scan has its own case, layered the way "axe: /protect with the log
// off" is; the loop's /rules visit scans the block's form.
test("axe: /rules with a website allow", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockRulesWebsiteAllow(page);
  await page.goto("/rules");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText("Who it's for isn't used: website allows apply to every device.")).toBeVisible();
  await expect(page.getByText("Times aren't used: website allows apply at all times.")).toBeVisible();
  await page.getByRole("button", { name: "Add a rule" }).click();
  await page.getByLabel("What this rule does").selectOption("allow");
  await expect(page.getByText("Website allows apply to every device, at all times: they let the name through Amberwall's blocklists.")).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// M5c (spec §2.5): the Maintain card of settings that need attention renders
// only once GET /intent/attention has answered with something to list, and
// "Pending change", the loop's signal for /maintain, does not wait for it: a
// typo'd mock route would leave the card out, and the scan above would pass
// without it. This scan waits for the card first.
test("axe: /maintain with settings that need attention", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await page.goto("/maintain");
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("heading", { name: "Some settings need attention" })).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// Launch-safety spec O1: Maintain on a router that isn't the one Amberwall set
// up, which the shared mock's never is: the pending change kept, frozen, with
// Discard and no Apply, and the adopt form, because that router isn't managed.
test("axe: /maintain on a different router", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockDifferentRouter(page);
  await page.goto("/maintain");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText(/^This change was made for the router Amberwall set up \(serial TESTSERIAL013\)\./)).toBeVisible();
  await expect(page.getByRole("button", { name: "Adopt this router" })).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// Launch-safety spec O4 (§6.5): the line under "Also remove anything that was
// added" renders only once the box is ticked, so this scan ticks it first.
test("axe: /maintain with Also remove anything that was added ticked", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await page.goto("/maintain");
  await page.waitForLoadState("networkidle");
  await page.getByLabel("Also remove anything that was added").check();
  await expect(page.getByText("This also removes things Amberwall didn't make. The review lists each one.")).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// Task 10 fix round 1: the VPN's off state — a fieldset of endpoint radios,
// a hostname input revealed only by one of them, and the carrier-NAT
// warning — is form markup the populated on-state scan above never sees,
// because mockAPI's own /vpn route only ever answers with the VPN on.
// Layered the way "axe: /protect with the log off" is: mockVpnOff registers
// after mockAPI, so its more specific route for exactly /api/v1/vpn wins.
test("axe: /vpn off", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockVpnOff(page);
  await page.goto("/vpn");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText("Reach your home network from anywhere")).toBeVisible();
  // The hostname input exists only under the owned-name option; the scan
  // covers it the way the /rules scan covers its create form.
  await page.getByRole("radio", { name: "Use a name I already own" }).click();
  await expect(page.getByLabel("Your hostname")).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// Launch-safety spec O6: the private-address message, with the address and
// the WireGuard port in it, on the endpoint card and beside the
// never-connected tablet. The loop's /vpn visit scans the carrier message,
// mockAPI's own; this one needs mockVpnBehindARouter's answer, so it has its
// own case, layered the way "axe: /vpn off" is.
test("axe: /vpn behind another router", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockVpnBehindARouter(page);
  await page.goto("/vpn");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText("This router reaches the internet through another router or modem: its internet address, 10.73.31.114, is a private one.")).toHaveCount(2);
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// Device detail is scanned separately from the list above: its populated
// state needs a group, a merge candidate and presence history layered on
// top of the shared mock (mockDeviceDetailExtras) so the group select,
// merge-into dropdown and presence list all render real rows — the
// "name and group the new device" interaction this screen exists for.
// Titled "populated": the loop above now scans /devices/1 on the shared
// mock too, as "axe: /devices/1".
test("axe: /devices/1 populated", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockDeviceDetailExtras(page);
  await page.goto("/devices/1");
  await page.waitForLoadState("networkidle");
  // Vendor text alone would also render from mockAPI's base response even if
  // mockDeviceDetailExtras' route layering silently broke, so assert on the
  // merge candidate specifically — it only exists once that layer's own
  // route has actually won over mockAPI's catch-all.
  await expect(page.getByRole("option", { name: "Aadith's iPad (randomized private address)" })).toBeAttached();
  // The device now has a Lookups section that only renders with a summary
  // behind it — scanned here too, not just in the /protect loop above.
  await expect(page.getByText("4 blocked and 5 allowed in the last day")).toBeVisible();
  // And a Threats section under it, for the same reason (Task 17).
  await expect(page.getByText("4 threats blocked and 2 encrypted-DNS attempts stopped in the last day")).toBeVisible();
  // And the Usage and Destinations sections (M3c), for the same reason.
  await expect(page.getByText("Today ↓ 3.1 GB · ↑ 640 MB. This week ↓ 22 GB · ↑ 4.1 GB. This month ↓ 88 GB · ↑ 15 GB.")).toBeVisible();
  await expect(page.getByText("video.example")).toBeVisible();
  // M4a: the two new cards, asserted before the scan so it cannot pass on a
  // page where neither rendered — an axe scan reports nothing about a card
  // that is not there. These two lines alone do NOT check the mock, though:
  // "Until tomorrow" shows whenever `paused` is falsy (an absent one
  // included) and the Bedtime line is unconditional, so both pass against a
  // body that lost the device's new fields.
  await expect(page.getByRole("button", { name: "Until tomorrow" })).toBeVisible();
  await expect(page.getByText("Outside these hours this device cannot reach the internet.")).toBeVisible();
  // The Bedtime card's SEEDED state is what checks the mock: one row on and
  // one off, from the schedule field above. A row with no window falls back
  // to the same 07:00-20:00 hours, so only the checkboxes tell a seeded card
  // from an unseeded one.
  await expect(page.getByLabel("Bedtime on weekdays (Mon–Fri)")).toBeChecked();
  await expect(page.getByLabel("Bedtime on weekends (Sat–Sun)")).not.toBeChecked();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// The Pause card's OTHER state: a paused device shows "Paused until …" and a
// Resume button instead of the four durations, which the scan above never
// sees. Same layering mockProtectLogOff uses.
test("axe: /devices/1 paused", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockDeviceDetailExtras(page);
  await mockDevicePaused(page);
  await page.goto("/devices/1");
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("button", { name: "Resume" })).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// An M3a gap: the log-off state — its own sentence, and the
// filters/rows it hides — was never scanned; every test in the loop above
// only ever sees mockAPI's log-on fixture.
test("axe: /protect with the log off", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockProtectLogOff(page);
  await page.goto("/protect");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText("Your router will set aside about 23 MB of memory for these lists after the next apply.")).toBeVisible();
  await expect(page.getByText("Amberwall is not keeping a log of lookups.")).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// The take-over's first step, "What we found", with its Stop question open —
// what the old loop scanned at /takeover. The loop's /takeover visit now
// walks the household's path to the review step (routes.ts), so this step
// keeps a scan of its own. mockAPI's own /takeover answers "preflight".
test("axe: /takeover found step", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText("What we found")).toBeVisible();
  await page.getByRole("button", { name: "Stop this set-up" }).click();
  await expect(page.getByText("Stop this set-up? Nothing has been changed on the router yet.")).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// The take-over's states for a router whose network is not 192.168.88.x
// (launch-safety spec T1): the found card's notes and warnings, the renumber
// warning on the network step and again on the review step, and the failure
// step's "Finish setting up". Each state is asserted on screen before its
// scan, which the page without it would pass.
test("axe: /takeover found step, with the server's notes and warnings", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverNotes(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText("Amberwall chose 10.20.0.0/24 for the guest network, because 192.168.20.0/24 is already in use.")).toBeVisible();
  await expect(page.getByText(/^The computer running Amberwall is connected to this router over Wi-Fi/)).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// Any MikroTik spec D3: the found card for a model Amberwall has not been
// tested on — the server's warning in the warning style, and the tick every
// way on waits for, unticked and then ticked. Ticking alone changes nothing
// on the server; Continue posts the acceptance (POST /takeover/accept-untested),
// and the answer it brings back has the tick's fact set, so the network step
// that follows carries no tick. Each state is asserted on screen before its
// scan, which the page without it would pass.
test("axe: /takeover, an untested router", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverUntested(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText("Amberwall hasn't been tested on the hEX SQ. If setting it up fails, Amberwall offers to put back the settings the router has now. If that fails too, the router's reset button returns it to MikroTik's own settings.")).toBeVisible();
  const tick = page.getByRole("checkbox", { name: "I understand. Set this router up anyway." });
  await expect(tick).not.toBeChecked();
  let results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
  await tick.check();
  const go = page.getByRole("button", { name: "Continue" });
  await expect(go).not.toHaveAttribute("aria-disabled");
  await go.click();
  await expect(page.getByText("This router has no Wi-Fi radio, so it connects over its network ports instead: ether2, ether3, ether4, ether5.")).toBeVisible();
  await expect(tick).toHaveCount(0);
  results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// The new gates (Any MikroTik spec D3): each found card says the server's
// own sentence in the alert style, with Check again under it and no way
// on. Each state is asserted on screen before its scan, which the page
// without it would pass.
test("axe: /takeover, a router without enough memory", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverGateNotEnoughMemory(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText("This router has 128 MiB of memory. Amberwall needs a router with 1 GB or more.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Check again" })).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

test("axe: /takeover, a router with the older Wi-Fi software", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverGateOldWifi(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText("This router's Wi-Fi uses MikroTik's older Wi-Fi software, which Amberwall can't set up. If MikroTik's newer Wi-Fi package (wifi-qcom or wifi-qcom-ac) supports this model, install it in place of the old one. If you don't use this router's Wi-Fi, uninstall the old 'wireless' package. Then check again.")).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

test("axe: /takeover, a router with nothing left for the home", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverGateNothingForHome(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText("This router has one Ethernet port and no Wi-Fi Amberwall can set up, so once the internet has that port, there's nothing left for your home.")).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

test("axe: /takeover, a router whose internet doesn't come in on an Ethernet port", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverGateInternetNotEthernet(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText("This router's internet comes in over lte1, which is mobile data. Amberwall needs it to come in on an Ethernet port.")).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

test("axe: /takeover, a router whose internet needs a VLAN", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverGateInternetVlan(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText("This router's internet comes in on a VLAN (vlan2, on ether1). Amberwall can't set up an internet connection that needs a VLAN yet.")).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// The finder's "couldn't tell" (Any MikroTik spec D2): the found card's
// Internet row says so, with the ports that have a cable in. The state is
// asserted on screen before its scan, which the page without it would pass.
test("axe: /takeover, a look that couldn't tell where the internet comes in", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverInternetUnknown(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText("Amberwall couldn't tell. Ports with a cable in: ether2, ether3.")).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

test("axe: /takeover, the renumber warning on the network and review steps", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverRenumber(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await page.getByText("More settings").click();
  await expect(page.getByLabel("Subnet")).toHaveAccessibleDescription(/^The computer running Amberwall is on this network now, at 10\.10\.0\.50\./);
  let results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "Ready to set up your router" })).toBeVisible();
  await expect(page.getByText(/^The computer running Amberwall is on this network now/)).toBeVisible();
  results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// The internet port's move warning (Any MikroTik spec D2), as a reload of a
// configured job whose stored settings moved the port: the server places the
// warning at wan.interface in every state, and the network step says it under
// the field. (Live, the server turns the page to review and repeats the
// warning above the phrase; this is the reload view of the same job.) The
// warning is asserted before the edit and after it, and the scan runs on the
// edited field's state.
test("axe: /takeover, the internet port's move warning", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverWanMoved(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  const move = page.getByText("Your internet cable is in ether1 now. When the router restarts, move it to ether2. Until you do, the router has no internet, and the set-up waits for it.");
  await expect(move).toBeVisible();
  await page.getByLabel("Internet port").selectOption("ether5");
  await expect(move).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// The internet port's refusal (Any MikroTik spec D2): picking the port the
// computer running Amberwall is plugged into, Continue answers the server's
// refusal, and the step says it beside the field, which goes aria-invalid.
// The state needs the edit and the Continue to reach, and each is asserted
// on screen before the scan.
test("axe: /takeover, the internet port's refusal", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverWanRefused(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await page.getByLabel("Internet port").selectOption("ether2");
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByText("The computer running Amberwall is plugged into ether2, so that can't be the internet port. Choose another, or plug the computer into another port first.")).toBeVisible();
  await expect(page.getByLabel("Internet port")).toHaveAttribute("aria-invalid", "true");
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// A router with no radios, at the settings step (Any MikroTik spec D4): the
// Wi-Fi fields are gone and the step says what the router connects over
// instead. The state is asserted on screen before its scan, which the page
// without it would pass.
test("axe: /takeover, a router with no radios, at the settings step", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverNoRadios(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText("This router has no Wi-Fi radio, so it connects over its network ports instead: ether2, ether3, ether4, ether5.")).toBeVisible();
  await expect(page.getByLabel("Internet port")).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// An out-of-date look (Any MikroTik spec D5): the sentence and its Check
// again stand above the found card, and every way on is refused server-side.
// The state is asserted on screen before its scan, which the page without it
// would pass.
test("axe: /takeover, an out-of-date look", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverOutOfDate(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText("Amberwall has been updated since it looked at this router, so it needs to look again. Sign in to the router once more.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Check again" })).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

test("axe: /takeover, set up but not checked yet", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverUnchecked(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("heading", { name: "Your router is set up, but Amberwall has not checked it yet" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Finish setting up" })).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// Amberwall's computer on the router's Wi-Fi (launch-safety spec T7): the
// confirm step's warning and tick box, unticked and ticked, and the failure
// step's sentence for a router that has not come back. The found card's
// Wi-Fi warning is scanned in "axe: /takeover found step, with the server's
// notes and warnings". Each state is asserted on screen before its scan.
test("axe: /takeover, the Wi-Fi tick on the confirm step", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverWifiConfirm(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("heading", { name: "Ready to set up your router" })).toBeVisible();
  await expect(page.getByText(/^The computer running Amberwall is connected to this router over Wi-Fi/)).toBeVisible();
  const tick = page.getByRole("checkbox", {
    name: "I'll reconnect the computer running Amberwall to the new Wi-Fi myself, then press Check again.",
  });
  await expect(tick).not.toBeChecked();
  let results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
  await tick.check();
  await page.getByLabel('Type "take over" to confirm').fill("take over");
  await expect(page.getByRole("button", { name: "Set up my router" })).not.toHaveAttribute("aria-disabled");
  results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

test("axe: /takeover, a Wi-Fi job's router that has not come back", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverWifiUnreachable(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("heading", { name: "The router has not come back" })).toBeVisible();
  await expect(page.getByRole("alert")).toContainText(
    'Connect the computer running Amberwall to your new Wi-Fi network, "Amberwall", with the password you chose, then press Check again.',
  );
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// A review nobody confirmed in half an hour (launch-safety spec T3): Set up my
// router answers 409 review-expired, and the confirm step says the server's
// sentence and offers Check it again where the phrase was. The state is
// asserted on screen before its scan, which the step without it would pass.
test("axe: /takeover, a review that expired", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverReviewExpired(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await page.getByLabel('Type "take over" to confirm').fill("take over");
  await page.getByRole("button", { name: "Set up my router" }).click();
  await expect(page.getByRole("alert")).toHaveText("This review has expired. Check it again.");
  await expect(page.getByRole("button", { name: "Check it again" })).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// A sign-in the router refused (launch-safety spec T8): the first step says
// the sentence, with the router's own words under Technical details, closed
// and then opened. Each state is asserted on screen before its scan, which
// the step without it would pass.
test("axe: /takeover, a sign-in the router refused, with its Technical details", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverSignInRefused(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await page.getByLabel("Router address").fill("192.168.88.1");
  await page.getByLabel("Router admin password").fill("a-mistyped-password");
  await page.getByRole("button", { name: "Look at my router" }).click();
  await expect(page.getByRole("alert")).toHaveText(
    "The router did not accept that user name and password. A router fresh from a reset uses the password on its label. Older routers have none.",
  );
  const detail = page.getByText("unable to authenticate", { exact: false });
  await expect(detail).toBeHidden();
  let results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
  await page.getByText("Technical details").click();
  await expect(detail).toBeVisible();
  results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// The country and the time zone, not chosen yet (launch-safety spec T9):
// both selects say "Not chosen yet", each with this browser's suggestion
// beside it, and Continue with neither chosen says the server's refusal
// beside each. The browser is in London, the one place both of the mock's
// lists have, so both suggestions show. Each state is asserted on screen
// before its scan, which the step without it would pass.
test.describe("the take-over's country and time zone", () => {
  test.use({ locale: "en-GB", timezoneId: "Europe/London" });

  test("axe: /takeover, the country and the time zone not chosen yet", async ({ page }) => {
    await mockAPI(page, { loggedIn: true });
    await mockTakeoverUnchosen(page);
    await page.goto("/takeover");
    await page.waitForLoadState("networkidle");
    await expect(page.getByRole("button", { name: "Use United Kingdom (this browser's region)" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Use Europe/London (this browser's time zone)" })).toBeVisible();
    let results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
    expect(results.violations).toEqual([]);
    await page.getByRole("button", { name: "Continue" }).click();
    await expect(page.getByLabel("Time zone")).toHaveAccessibleDescription("The router needs a time zone, like Europe/London.");
    await expect(page.getByLabel("Country")).toHaveAttribute("aria-invalid", "true");
    results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
    expect(results.violations).toEqual([]);
  });
});

// Task 22 (and Task 17's own review hand-off): the take-over wizard's done
// step — the Wi-Fi QR codes, the "If you ever lose Amberwall" card (T6), the
// before/after snapshot downloads, and now the security card — is scanned
// separately from the loop above for the same reason /devices/1 is: the
// shared /takeover mock never gets past "preflight", so nothing in that loop
// ever exercised this screen's populated done state.
test("axe: /takeover done", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverDone(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("heading", { name: "Your router is ready" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "If you ever lose Amberwall" })).toBeVisible();
  await expect(page.locator("pre code")).toHaveText("docker compose exec -T amberwall /amberwalld backup > amberwall-backup-$(date +%F-%H%M%S).tar");
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// The same done step for a router with no radios (Any MikroTik spec D4):
// no Wi-Fi dl, no QR figures — the step says what the router connects over
// instead. The state is asserted on screen before its scan, which the page
// without it would pass.
test("axe: /takeover done, a router with no radios", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverNoRadiosDone(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("heading", { name: "Your router is ready" })).toBeVisible();
  await expect(page.getByText("This router has no Wi-Fi, so it connects over its network ports.")).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// ---- Task 15: the states that had never been scanned --------------------
// Spec §7 named five states this sweep never covered — the three gate
// screens, the VPN add-device form and the PeerQR panel — and every scan
// above asserts a screen is POPULATED first, so no empty, loading or error
// state had ever been checked, and neither had either focus-trapping dialog
// with its scrim over the page.

// The gate screens render without the shell and keep their own h1 (Task
// 12's ruling) — page-has-heading-one now verifies it, and the guard below
// counts it. Login is what mockAPI's loggedIn:false already answers (401 on
// /auth/me, setupDone true on /auth/state).
test("axe: Login", async ({ page }) => {
  await mockAPI(page, { loggedIn: false });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Amberwall" })).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// Login's sentences (launch-safety spec S6c): a refused sign-in says the
// server's sentence in the alert, and the one asking for the authenticator
// code opens the code field too, so this scan covers both. The state needs a
// submit to reach, so it has its own case.
test("axe: Login, the code asked for", async ({ page }) => {
  await mockAPI(page, { loggedIn: false });
  await mockLoginRefused(page);
  await page.goto("/");
  await page.getByLabel("Username").fill("ajay");
  await page.getByLabel("Password").fill("a-long-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toHaveText("Enter the 6-digit code from your authenticator app.");
  await expect(page.getByLabel("Authenticator code")).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// Setup: the same 401, but /auth/state says no account exists yet.
test("axe: Setup", async ({ page }) => {
  await mockAPI(page, { loggedIn: false });
  await page.route("**/api/v1/auth/state", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ setupDone: false }) }));
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Welcome to Amberwall" })).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// Unreachable (D20's screen): /auth/me must fail at the NETWORK level — no
// HTTP status ever arrives — which is the exact condition the screen exists
// for. Aborting the route is that failure, and nothing else is.
test("axe: Unreachable", async ({ page }) => {
  await mockAPI(page, { loggedIn: false });
  await page.route("**/api/v1/auth/me", (route) => route.abort("connectionrefused"));
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Amberwall can't be reached from this browser" })).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// The VPN add-device form: shown only after "Add a device", so the
// populated on-state scans above never see its name input, its reach
// radios or its submit — the form a household fills right before the
// shown-once mint.
test("axe: /vpn add-device form", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await page.goto("/vpn");
  await page.waitForLoadState("networkidle");
  await page.getByRole("button", { name: "Add a device" }).click();
  await expect(page.getByRole("group", { name: "What the device may reach" })).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// The PeerQR panel: the shown-once hand-off (follow-up Z) — the QR, the
// warning above it, and the wrapped config. Reached here through the ADD
// path (vpn.spec.ts proves the Replace path's focus hand-off); the mock's
// write routes answer with a real config, so the panel renders fully.
test("axe: /vpn PeerQR panel", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockVpnPeerWrite(page);
  await page.goto("/vpn");
  await page.waitForLoadState("networkidle");
  await page.getByRole("button", { name: "Add a device" }).click();
  await page.getByLabel("Name").fill("Camera");
  await page.getByRole("radio", { name: "Reach my home network" }).click();
  await page.getByRole("button", { name: "Add this device" }).click();
  await expect(page.getByRole("heading", { name: "Scan this with the WireGuard app" })).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// The EMPTY state: an alert list with nothing in it — the New filter's
// empty sentence and the chips are all a household with no alarms ever
// sees, and it had never been scanned. (Wave D re-pointed this pin from
// "Nothing here." — the defective copy it used to hold up — onto the F11
// clause (b) sentence that replaced it.)
test("axe: /alerts empty", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await page.route("**/api/v1/alarms*", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: "[]" }));
  await page.goto("/alerts");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText("Nothing needs your attention.")).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// The LOADING state: the vpn read never answers, so the screen sits in its
// aria-busy loading gate. Deliberately NO networkidle wait — a pending
// request is what this state is. /vpn, not /devices: Devices has no loading
// gate at all (its first read fails silently into an empty list, which the
// empty-state scan is for), and the only "Loading…" on /devices belongs to
// the app's sign-in gate — a race to catch, not a state to scan (found the
// hard way: this test failed once on exactly that race).
test("axe: /vpn loading", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await page.route("**/api/v1/vpn", () => new Promise<void>(() => {}));
  await page.goto("/vpn");
  await expect(page.getByText("Loading…")).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// The LoadFailed state: the router read answers 500, and the screen must
// say so with its way out (LoadFailed's alert + Try again) — scanned here
// for the first time, on /router where Connect renders it.
test("axe: /router load failed", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await page.route("**/api/v1/router", (route) =>
    route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: "no" }) }));
  await page.goto("/router");
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// An open ConfirmDialog: scrim over the whole page, the safe answer
// focused, aria-modal — the destructives' one gate, scanned with its trap
// live for the first time (the /takeover scans see the Stop dialog on the
// found step and on the review step; this is the Router screen's).
test("axe: /router with the disconnect dialog open", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await page.goto("/router");
  await page.waitForLoadState("networkidle");
  await page.getByRole("button", { name: "Disconnect this router" }).click();
  await expect(page.getByRole("alertdialog", { name: "Disconnect this router?" })).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// M5c (spec §3.6, §3.9): the Router screen's unconfirmed card — the cause's
// sentence, the way out, Check again and Set up again — renders only while
// the router's identity is unconfirmed, which the shared mock never is; and
// Set up again's confirm is the page's second destructive dialog. The shared
// mock's router has had a confirmed change of certificate, so the scan waits
// for the Previously line too.
test("axe: /router with the identity unconfirmed", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockRouterUnconfirmed(page);
  await page.goto("/router");
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("heading", { name: "Amberwall couldn't confirm your router's identity" })).toBeVisible();
  await expect(page.getByText(/^Previously /)).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

test("axe: /router with the Set up again dialog open", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockRouterUnconfirmed(page);
  await page.goto("/router");
  await page.waitForLoadState("networkidle");
  await page.getByRole("button", { name: "Set up again" }).click();
  await expect(page.getByRole("alertdialog", { name: "Set up this router again?" })).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// Launch-safety spec O1: the Router screen's line for a router that isn't the
// one Amberwall set up, which the shared mock's never is. The line adds no
// control, so the state has no focus case.
test("axe: /router on a different router", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockDifferentRouter(page);
  await page.goto("/router");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText(/This is a different router from the one Amberwall set up\. Amberwall only reads from it\./)).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// Launch-safety spec T11: the Router screen's version warning, for a router
// newer than any Amberwall has been tested with, which the shared mock's
// never is. The line adds no control, so the state has no focus case.
test("axe: /router on a router newer than any tested", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockRouterVersionWarning(page);
  await page.goto("/router");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText(/Amberwall has been tested with versions up to 7\.24\.5\. Newer versions usually work\./)).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// Any MikroTik spec D3: the Router screen's lasting line for a board
// Amberwall has not been tested on — the engine's flag and its board, both
// on the wire. The line adds no control, so the state has no focus case.
test("axe: /router on an experimental router", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockRouterExperimental(page);
  await page.goto("/router");
  await page.waitForLoadState("networkidle");
  await expect(page.getByText("Experimental: Amberwall hasn't been tested on the hEX SQ.")).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// The open drawer: the phone's role="dialog" navigation, focus-trapped
// over a scrim, above 1024px never mounted at all — so no desktop-width
// scan above has ever seen it. Phone viewport, drawer open, scanned.
test("axe: the drawer open", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/dashboard");
  await page.waitForLoadState("networkidle");
  await page.getByRole("button", { name: "Menu" }).click();
  await expect(page.getByRole("dialog", { name: "Menu" })).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// ---- Task 15: the single-h1 guard ----------------------------------------
// page-has-heading-one checks only that AT LEAST ONE h1 exists, so it can
// never catch the duplicate — the exact failure fourteen screen tasks
// guarded by hand ("every screen task must remove its own h1", the
// follow-ups ledger). Counting is the structural guard: shell pages carry
// the app bar's h1 and nothing else; the gate screens keep their own.
test("exactly one h1 on every page", async ({ page }) => {
  // Wave C §7 (M5): the guard walks the SHARED route module — the same list
  // the overflow check, the focus sweep, the failed-read pin and the
  // route-vs-App check (src/route-list.test.ts) walk — so a route cannot be
  // known to one guard and unknown to the rest. openRoute arrives at the
  // settled page, so the count is taken on what a household sees.
  for (const def of routes) {
    await openRoute(page, def, { viewport: { width: 390, height: 844 } });
    const n = await page.locator("h1").count();
    expect(n, `${def.route} carries exactly one h1`).toBe(1);
  }
  // The gate screens render in place of the whole app; each keeps its own
  // h1 (Task 12's ruling).
  await mockAPI(page, { loggedIn: false });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Amberwall" })).toBeVisible();
  expect(await page.locator("h1").count(), "Login carries exactly one h1").toBe(1);

  await page.route("**/api/v1/auth/state", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ setupDone: false }) }));
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Welcome to Amberwall" })).toBeVisible();
  expect(await page.locator("h1").count(), "Setup carries exactly one h1").toBe(1);

  await page.route("**/api/v1/auth/me", (route) => route.abort("connectionrefused"));
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Amberwall can't be reached from this browser" })).toBeVisible();
  expect(await page.locator("h1").count(), "Unreachable carries exactly one h1").toBe(1);
});

// M5c spec §3.9: the take-over's first step offering the saved settings beside
// a fresh start. Both choices are asserted on screen before the scan, which
// the step without them would pass.
test("axe: /takeover offering saved settings", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverOffer(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("button", { name: "Restore your saved settings" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Start with new settings" })).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});

// The same offer with the restore's notes under it (Any MikroTik spec D3's
// fitSaved): one muted sentence per thing the restore leaves out, because no
// field on the settings screen could clear it. The state is asserted on
// screen before its scan, which the page without it would pass.
test("axe: /takeover, the restore offer's notes", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await mockTakeoverRestoreLeft(page);
  await page.goto("/takeover");
  await page.waitForLoadState("networkidle");
  // The saved date reads in this browser's own locale, so the line is
  // asserted by its fixed ends rather than by the day's spelling.
  await expect(page.getByText(/Amberwall kept your settings from .+, Wi-Fi passwords included\./)).toBeVisible();
  await expect(page.getByText("Amberwall Guest won't come back on 5 GHz: this router has no 5 GHz radio.")).toBeVisible();
  await expect(page.getByText("Port ether5 won't come back to Home: this router has no ether5.")).toBeVisible();
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  expect(results.violations).toEqual([]);
});
