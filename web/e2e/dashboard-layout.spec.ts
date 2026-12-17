import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Locator } from "@playwright/test";
import { device, mockAPI, syncedStatus } from "./mocks";

// Task 3's rendered wrap check — the one Task 2 explicitly deferred here:
// jsdom lays nothing out, so flex-wrap and the 14rem basis are pinned only
// as sheet text in vitest. This spec observes the real layout.
//
// Four configurations are measured and pinned, because they are genuinely
// different rows and the next task needs the right one. The numbers are
// spec §6's, and the assertions read the title element's RENDERED width —
// the room itself, not arithmetic on it — so a future change to Row that
// shifts the budget fails here instead of silently invalidating the spec.
//
//   bare row            no action, not a link, no chevron   192 / 262
//   link row            as="a", chevron, no action          192 / 230
//   link row + action   link strip + row-action button      160 / 230
//   icon-action row     link strip + icon-only 44×44 control  — / —
//   hero row + pill     the Dashboard's hero cards           74 / 144
//
// (320 px first, 390 px second. The link row's 320 figure equals the bare
// row's because the chevron wraps to its own line there; at 390 it rides
// beside and costs its 20 px + gap. The link+action row's figures are the
// full line minus avatar and chevron because a real labelled action never
// fits beside a row at phone widths — it wraps at both sizes. Task 8
// designs against the third row. The hero row is the fourth: its action is
// a wide status pill, so it carries its own 7rem basis and the pill rides
// the title's line at every phone width — see spec §6.)

// The figures spec §6 states. Change the spec and this table together.
const SPEC_ROOM = {
  bare: { 320: 192, 390: 262 },
  hero: { 320: 74, 390: 144 },
  link: { 320: 192, 390: 230 },
  linkWithAction: { 320: 160, 390: 230 },
  linkWithIconAction: { 320: 200, 390: 270 },
};

// The room itself: the title element's rendered width, not arithmetic on it.
const room = async (title: Locator) => {
  const box = await title.boundingBox();
  if (!box) throw new Error("title not laid out");
  return box.width;
};

// The built stylesheet, so the fixture page lays out exactly like the app.
const builtCss = () => {
  const dir = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "assets");
  const file = readdirSync(dir).find((f) => f.startsWith("index-") && f.endsWith(".css"));
  if (!file) throw new Error("build the web app first (make web) — dist/assets/index-*.css not found");
  return readFileSync(join(dir, file), "utf8");
};

test("bare row: title room matches spec §6 at both phone sizes", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  for (const width of [320, 390] as const) {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/dashboard");
    await expect(page.getByText(/lookups blocked in the last day/)).toBeVisible();
    // The blocked tile's inner Row: no action, not a link, no chevron.
    const title = page.locator('a[href="/protect"] .aw-row-title');
    const measured = await room(title);
    console.log(`[layout] bare row ${width} px: title room ${measured.toFixed(1)} px`);
    expect(Math.abs(measured - SPEC_ROOM.bare[width])).toBeLessThanOrEqual(2);
  }
  await page.setViewportSize({ width: 320, height: 844 });
  await page.screenshot({ path: "/tmp/aw-dash-320.png", fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: "/tmp/aw-dash-390.png", fullPage: true });
});

test("link row: title room matches spec §6 at both phone sizes", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  for (const width of [320, 390] as const) {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/dashboard");
    await expect(page.getByText("5 of 12 online")).toBeVisible();
    // The talking-now row anchor: whole-row link, chevron, no action.
    // (The e2e mock's talker is deviceId 1 — "Ajay's laptop".)
    const title = page.locator('a[href="/devices/1"] .aw-row-title');
    const measured = await room(title);
    console.log(`[layout] link row ${width} px: title room ${measured.toFixed(1)} px`);
    expect(Math.abs(measured - SPEC_ROOM.link[width])).toBeLessThanOrEqual(2);
  }
});

test("link row with a row-action: title room matches spec §6 (Task 8's configuration)", async ({ page }) => {
  // The composition Task 8 inherits: the row's strip is the link (F14b) and
  // the action rides OUTSIDE the anchor — a nested interactive inside an
  // anchor is invalid HTML. Composed from the sheet's own classes because
  // no screen renders this configuration yet; the DOM mirrors what
  // LinkAnchor, Avatar, Icon and Button render. If Task 8 adopts a
  // different composition, this test and spec §6 move together.
  //
  // What the measurement says: a REAL labelled Pause button (~90 px wide)
  // never fits beside a row at phone widths — it wraps below at both 320
  // and 390 px (F12 moving the whole slot) — so the title's room here is
  // the full line minus the avatar and the chevron riding inside the
  // strip: 160 px at 320, 230 px at 390. The ≈146 px this spec quoted
  // before was arithmetic that treated the action as 34 px of line width;
  // the real button is wider and wraps.
  //
  // Re-measured in fix round 1, when the sheet's 34 px row-action
  // exception was deleted and every .aw-btn returned to the 44 px floor
  // (padding 11 → 17 px per side): the wider button still wraps at both
  // sizes, and a wrapped slot's width never moves the strip's room, so
  // the pinned figures held — 160.0 / 230.0, unchanged.
  await page.setContent(`<!doctype html><html><head><style>${builtCss()}</style></head><body>
    <main><div class="aw-card"><ul class="aw-list"><li>
      <div class="aw-row">
        <a class="aw-row-main" href="/devices/1" aria-label="Ajay's laptop">
          <span class="aw-avatar" data-tone="neutral"><svg width="23" height="23"></svg></span>
          <div class="aw-row-text"><div class="aw-row-title">Ajay's laptop</div></div>
          <svg class="aw-row-chev" width="20" height="20"></svg>
        </a>
        <div class="aw-row-action"><button class="aw-btn aw-btn-quiet" type="button"><svg class="aw-btn-icon" width="16" height="16"></svg>Pause</button></div>
      </div>
    </li></ul></div></main></body></html>`);
  for (const width of [320, 390] as const) {
    await page.setViewportSize({ width, height: 844 });
    const title = page.locator(".aw-row-title");
    const measured = await room(title);
    console.log(`[layout] link+action row ${width} px: title room ${measured.toFixed(1)} px`);
    expect(Math.abs(measured - SPEC_ROOM.linkWithAction[width])).toBeLessThanOrEqual(2);
  }
});

test("hero row: the pill rides the title's line, and the title room matches spec §6", async ({ page }) => {
  // The fourth configuration (spec §6): the Dashboard's hero cards. The
  // action is a status pill (~106 px) — far wider than a list action — so
  // the hero form carries its own 7rem basis; at the list basis the line
  // was 224 + 12 + pill ≈ 342 px and the pill wrapped below the title at
  // every phone width, stranded under a dead gap (found on the Task 4
  // screenshot, measured, then fixed). The room below is the "connected"
  // pill's; a wider word narrows it by the difference, and the Router
  // health title wraps to two lines at 320 px.
  await mockAPI(page, { loggedIn: true });
  for (const width of [320, 390] as const) {
    await page.setViewportSize({ width, height: 844 });
    await page.goto("/dashboard");
    await expect(page.getByText("5 of 12 online")).toBeVisible();
    const hero = page.locator(".aw-row").filter({ hasText: "Internet" });
    const title = hero.locator(".aw-row-title");
    const pill = hero.locator(".aw-pill");
    const measured = await room(title);
    console.log(`[layout] hero row ${width} px: title room ${measured.toFixed(1)} px`);
    expect(Math.abs(measured - SPEC_ROOM.hero[width])).toBeLessThanOrEqual(2);
    // The stranding this configuration exists to prevent: the pill shares
    // the main block's flex line. align-items: center puts the pill's
    // centre on the MAIN block's centre (within a pixel) when they share a
    // line, and ~44 px below it when the pill has wrapped. The title's own
    // centre is not the reference — it sits at the top of the text block by
    // design, because the meta wraps underneath it.
    const main = await hero.locator(".aw-row-main").boundingBox();
    const pb = await pill.boundingBox();
    if (!main || !pb) throw new Error("hero not laid out");
    expect(Math.abs((main.y + main.height / 2) - (pb.y + pb.height / 2))).toBeLessThanOrEqual(3);
  }
});

test("a long device name wraps inside the text block, never off the card", async ({ page }) => {
  const longName = "Aadith's MacBook Pro in the living room";
  const longNameStatus = {
    router: { configured: true, reachable: true, lastPollAt: new Date().toISOString() },
    wan: { state: "up", interface: "ether1", rxBps: 1_250_000, txBps: 125_000 },
    health: { cpu: 7, memFree: 700_000_000, memTotal: 1_073_741_824, uptimeSeconds: 86_400, temperature: 38 },
    devices: { online: 5, total: 12 },
    alarms: { new: 1 },
    threats: { blockedLastDay: 12, devicesLastDay: 2 },
    usage: {
      topTalkers: [{ deviceId: 1, name: longName, upBps: 1200, downBps: 8_400_000 }],
      today: { up: 640_000_000, down: 3_100_000_000, routerUp: 700_000_000, routerDown: 3_600_000_000 },
    },
    amberwall: { problem: "" },
  };
  await mockAPI(page, { loggedIn: true });
  await syncedStatus(page, longNameStatus);
  await page.setViewportSize({ width: 320, height: 844 });
  await page.goto("/dashboard");
  const row = page.locator('a[href="/devices/1"]');
  await expect(row).toBeVisible();
  const titleBox = await row.locator(".aw-row-title").boundingBox();
  if (!titleBox) throw new Error("row not laid out");
  // One line of 16/600 is ~21 px; the long name wraps to a second line
  // inside .aw-row-text while the row itself stays on the card.
  console.log(`[layout] 320 px long name: title box ${titleBox.width.toFixed(1)} x ${titleBox.height.toFixed(1)} px`);
  expect(titleBox.height).toBeGreaterThan(24);
  const overflow = await row.evaluate((el) => el.scrollWidth - el.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
});

test("the hero and the stat tile hold the 320 px card", async ({ page }) => {
  await mockAPI(page, { loggedIn: true });
  await page.setViewportSize({ width: 320, height: 844 });
  await page.goto("/dashboard");
  await expect(page.getByText("5 of 12 online")).toBeVisible();

  // The hero keeps avatar, title and pill inside the card at 320.
  const hero = page.locator(".aw-row").filter({ hasText: "Internet" });
  const heroBox = await hero.boundingBox();
  if (!heroBox) throw new Error("hero not laid out");
  const heroOverflow = await hero.evaluate((el) => el.scrollWidth - el.clientWidth);
  expect(heroOverflow).toBeLessThanOrEqual(0);
  const pillBox = await hero.locator(".aw-pill").boundingBox();
  if (!pillBox) throw new Error("pill not laid out");
  expect(pillBox.x + pillBox.width).toBeLessThanOrEqual(heroBox.x + heroBox.width + 1);

  // The sparkline spans the card — wider than its old fixed 240 px at a
  // 320 px card's inner width — and the bar's fill is the online fraction.
  const spark = page.locator("svg[aria-label='throughput history']");
  const sparkBox = await spark.boundingBox();
  if (!sparkBox) throw new Error("sparkline not laid out");
  console.log(`[layout] 320 px sparkline width ${sparkBox.width.toFixed(1)} px`);
  expect(sparkBox.width).toBeGreaterThan(240);
  expect(sparkBox.width).toBeLessThanOrEqual(253);
  const fillBox = await page.locator(".aw-stat-bar-fill").boundingBox();
  const trackBox = await page.locator(".aw-stat-bar").boundingBox();
  if (!fillBox || !trackBox) throw new Error("bar not laid out");
  expect(fillBox.width / trackBox.width).toBeCloseTo(5 / 12, 2);
});

test("icon-action row: title room matches spec §6 at both phone sizes (Task 8's shipped row)", async ({ page }) => {
  // The composition Task 8 SHIPS, distinguished from the test above by the
  // action's size: an icon-only 44×44 IconButton (the owner's ruling — a
  // LABELLED pause is ~90 px and wraps at both 320 and 390, making every
  // row in the app's longest list two lines tall; the icon-only control
  // rides beside the strip at both). The DOM is exactly what Row's split
  // link form renders — root .aw-row, the anchor as the .aw-row-main strip
  // with the chevron inside it, the action OUTSIDE the anchor — and the
  // rows sit at the page's full width, not in a card: Devices' sections
  // label bare lists. The action's control is 44 px wide, and the strip's
  // 14rem basis plus the gap and those 44 px fit the 288 px line a 320 px
  // page offers (224 + 12 + 44 = 280), so the control rides at every phone
  // width and the title's room is the grown strip minus the chevron.
  await page.setContent(`<!doctype html><html><head><style>${builtCss()}</style></head><body>
    <main><ul class="aw-list"><li>
      <div class="aw-row">
        <a class="aw-row-main" href="/devices/1" aria-label="Ajay's laptop">
          <div class="aw-row-text"><div class="aw-row-title">Ajay's laptop</div></div>
          <svg class="aw-row-chev" width="20" height="20"></svg>
        </a>
        <div class="aw-row-action"><button class="aw-iconbtn" type="button" aria-label="Pause Ajay's laptop"><svg width="22" height="22"></svg></button></div>
      </div>
    </li></ul></main></body></html>`);
  for (const width of [320, 390] as const) {
    await page.setViewportSize({ width, height: 844 });
    const title = page.locator(".aw-row-title");
    const measured = await room(title);
    console.log(`[layout] icon-action row ${width} px: title room ${measured.toFixed(1)} px`);
    expect(Math.abs(measured - SPEC_ROOM.linkWithIconAction[width])).toBeLessThanOrEqual(2);
  }
});

test("the Devices rows ride one line at 320 px, with the control outside the link", async ({ page }) => {
  // The real page, not a fixture: the ruling's properties checked where
  // they ship. A long name wraps INSIDE the text block; the row never
  // overflows the card-less list; the pause control names its device and
  // sits outside the row's anchor; the page carries exactly one h1 — the
  // shell's, not the screen's (Task 4's ruling).
  const longName = "Aadith's MacBook Pro in the living room";
  await mockAPI(page, { loggedIn: true });
  await page.route("**/api/v1/devices", async (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify([
      { ...device, name: longName },
      { ...device, id: 2, mac: "D2:11:22:33:44:55", name: "", hostname: "new-phone", online: false, paused: true },
    ]) }));
  await page.setViewportSize({ width: 320, height: 844 });
  await page.goto("/devices");
  const link = page.getByRole("link", { name: longName });
  await expect(link).toBeVisible();
  const pause = page.getByRole("button", { name: `Pause ${longName}` });
  expect(await link.evaluate((a, b) => a.contains(b), await pause.elementHandle())).toBe(false);
  // The paused row says so in words, and its control reads as resume.
  await expect(page.getByRole("button", { name: "Resume new-phone" })).toBeVisible();
  const subtitle = page.getByRole("link", { name: "new-phone" }).locator(".aw-row-subtitle");
  await expect(subtitle).toContainText("Paused ·");
  // Exactly one h1, and it is the shell's app-bar title.
  const h1s = page.locator("h1");
  expect(await h1s.count()).toBe(1);
  await expect(h1s).toHaveText("Devices");
  // The long name wraps inside the text block and never off the list.
  const titleBox = await link.locator(".aw-row-title").boundingBox();
  if (!titleBox) throw new Error("row not laid out");
  console.log(`[layout] devices 320 px long name: title box ${titleBox.width.toFixed(1)} x ${titleBox.height.toFixed(1)} px`);
  expect(titleBox.height).toBeGreaterThan(24);
  const overflow = await link.evaluate((el) => el.scrollWidth - el.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
  await page.screenshot({ path: "/tmp/aw-devices-320.png", fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: "/tmp/aw-devices-390.png", fullPage: true });
});
