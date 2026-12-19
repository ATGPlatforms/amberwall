import { expect, test, type Locator, type Page } from "@playwright/test";
import { mockTakeoverReviewExpired, mockTakeoverSignInRefused, mockTakeoverUnchecked, mockTakeoverWifiConfirm, mockVpnPeerWrite } from "./mocks";
import { openRoute, routes, settle, type RouteDef } from "./routes";

// §7's deferred structural check, built (Wave B2 §3): activate every visible,
// available control on every route, by keyboard, and assert focus never
// settles on <body> and never lands on a detached node. Twelve escapes after
// per-instance guarding is the evidence that per-instance is not enough, so
// this sweep walks the CLASS, on the shared route module the overflow check
// uses, at 390 px, in real Chromium.
//
// Rules of the walk:
// - Controls are `button`, `[role="button"]`, checkbox and radio inputs, and
//   `summary`, inside the screen's own <main> — links are navigation, and so
//   are the shell's app bar, tab bar and drawer (where a route change puts
//   the focus is route-focus.spec.ts's, M5c W4). Every exclusion is named
//   below with its reason.
// - Each control runs on a FRESH arrival (the route's own path: ready
//   locator, act, settle — and, for a revealed control, the opener's
//   activation again). It is focused, then activated by keyboard — Enter, or
//   Space for checkbox/radio. Settle. Then the assertion happens ONCE (never
//   expect.poll: a poll can pass on a transient focus that drops a moment
//   later): document.activeElement is not <body> and is connected.
// - If the activation opened a dialog, focus must be inside it. Then the
//   control runs a second time, fresh, and goes THROUGH the dialog: the
//   confirming (non-safe) answer — the LAST button in the house dialog, the
//   DOM order that is the trap's own focus policy — is activated, settle,
//   assert again. This is how "Turn off and delete" and VPN's Remove are
//   covered.
// - If the activation REVEALED controls that were not there at the route's
//   arrival (a form opened), each revealed control runs too — one level
//   deep, opener pre-activated. This is how the add-form and edit-form
//   Cancels are covered.
// - A red run names the route, the control, the activation, and where focus
//   ended — exactly what to fix.
//
// Closures do not cross into page.evaluate, so the accessible-name helper
// the sweep reads is installed ON THE WINDOW at each arrival (installName,
// below) and every evaluate callback reaches it as a window property.

type Kind = "button" | "checkbox" | "summary";

type Ctrl = { kind: Kind; name: string; index: number };

type Entry = { ctrl: Ctrl; handle: Locator };

// The named exclusions. Nothing is excluded to make the sweep pass; each
// entry names a defect or a follow-up that is not this wave's rule.
//
// STRUCTURAL exclusions — shapes the sweep never enumerates at all, listed
// here so every way a control escapes the walk is in one place:
// - Natively disabled controls (`input.disabled === true`): not "available".
//   A household cannot focus them at all — `.focus()` on a disabled element
//   is a no-op, the very premise the focus guard enforces — so their
//   activation is not part of the class this sweep walks. aria-disabled
//   controls ARE available (Ruling N keeps them focusable by design) and
//   are walked.
// - Everything outside the screen's own `<main>`: the shell's app bar
//   (including the h1 and the desktop review button), the tab bar and the
//   drawer. That is NAVIGATION, whose focus handling route-focus.spec.ts
//   pins (M5c W4) — the sweep walks the outcomes of in-page actions.
// - Links (`a`, `LinkAnchor`), for the same reason: navigation, not
//   activation.
// - Text-entry inputs, selects and textareas: they have no activation of
//   their own to walk (focusing one is coverage the 16 px and keyboard
//   waves own); the controls AROUND them — the submits that send them, the
//   cancels that close them — are walked, including every revealed form.
const EXCLUSIONS: { route: string; name: string; reason: string }[] = [
  {
    route: "/login",
    name: "Sign in",
    reason:
      "activation signs in and swaps the sign-in screen for the shell, unmounting the control — the shell's first location is an arrival, which useRouteFocus deliberately leaves alone (M5c W4), so where sign-in lands is still open",
  },
];

const CONTROLS_SELECTOR =
  "main button, main [role='button'], main input[type='checkbox'], main input[type='radio'], main summary";

type NameKind = { kind: Kind; name: string };

// installName puts the sweep's one accessible-name approximation on the
// window, where evaluate callbacks can reach it: aria-label, the wrapping
// label, a for=id label, aria-labelledby, then text content.
async function installName(page: Page): Promise<void> {
  await page.evaluate(() => {
    const collapse = (s: string) => s.trim().replace(/\s+/g, " ");
    const w = window as unknown as { __awNameKind?: (e: Element) => NameKind };
    w.__awNameKind = (e: Element): NameKind => {
      const aria = e.getAttribute("aria-label");
      let name = aria ? collapse(aria) : "";
      if (name === "" && e instanceof HTMLInputElement) {
        const wrap = e.closest("label");
        if (wrap) name = collapse(wrap.textContent ?? "");
        if (name === "" && e.id !== "") {
          const forLabel = document.querySelector(`label[for='${CSS.escape(e.id)}']`);
          if (forLabel) name = collapse(forLabel.textContent ?? "");
        }
        if (name === "") name = e.name || e.type;
      }
      if (name === "") {
        const labelledby = e.getAttribute("aria-labelledby");
        if (labelledby) {
          const parts = labelledby
            .split(/\s+/)
            .map((id) => document.getElementById(id)?.textContent ?? "")
            .join(" ");
          name = collapse(parts);
        }
      }
      if (name === "") name = collapse(e.textContent ?? "");
      const kind: Kind = e.tagName === "SUMMARY" ? "summary" : e instanceof HTMLInputElement ? "checkbox" : "button";
      return { kind, name };
    };
  });
}

// enumerate lists the route's visible AVAILABLE controls in DOM order, each
// with its position among same-kind same-name controls — the stable locator
// is (role kind + accessible name + index), and the handle rides along so
// the caller can act on what it found. "Available" excludes natively
// disabled controls: a household cannot focus them at all (the focus guard's
// own premise), so their .focus() is a no-op and they are not part of the
// class this sweep walks. aria-disabled controls ARE available — Ruling N
// keeps them focusable by design.
// One browser call reads the whole list: the sweep lists a route's controls
// again for every control it walks, and per-control round trips made its time
// grow with their square — Protect, the largest, ran past CI's 90 s.
async function enumerate(page: Page): Promise<Entry[]> {
  const all = page.locator(CONTROLS_SELECTOR).locator("visible=true");
  const infos = await all.evaluateAll((els) =>
    els.map((e) => ({
      disabled: (e as HTMLButtonElement).disabled === true,
      ...(window as unknown as { __awNameKind: (e: Element) => NameKind }).__awNameKind(e),
    })),
  );
  const out: Entry[] = [];
  const seen: Record<string, number> = {};
  infos.forEach((info, i) => {
    if (info.disabled) return;
    const key = `${info.kind}\u0000${info.name}`;
    const index = seen[key] ?? 0;
    seen[key] = index + 1;
    out.push({ ctrl: { kind: info.kind, name: info.name, index }, handle: all.nth(i) });
  });
  return out;
}

async function findCtrl(page: Page, ctrl: Ctrl): Promise<Locator | null> {
  const list = await enumerate(page);
  return list.find((c) => c.ctrl.kind === ctrl.kind && c.ctrl.name === ctrl.name && c.ctrl.index === ctrl.index)?.handle ?? null;
}

function describeActive(page: Page): Promise<string> {
  return page.evaluate(() => {
    const a = document.activeElement as HTMLElement | null;
    if (!a || a === document.body) return "<body>";
    const name = (window as unknown as { __awNameKind: (e: Element) => NameKind }).__awNameKind(a).name;
    const cls = a.classList.length ? `.${Array.from(a.classList).join(".")}` : "";
    return `${a.tagName}${cls} "${name.slice(0, 60)}"`;
  });
}

async function focusAndActivate(page: Page, handle: Locator, kind: Kind): Promise<void> {
  await handle.focus();
  await page.keyboard.press(kind === "checkbox" ? " " : "Enter");
}

async function assertFocusLanded(
  page: Page,
  failures: string[],
  route: string,
  ctrl: Ctrl,
  activation: string,
): Promise<void> {
  const where = await describeActive(page);
  const connected = await page.evaluate(() => document.activeElement?.isConnected ?? false);
  if (where === "<body>" || !connected) {
    failures.push(
      `focus ended on ${where}${connected ? "" : " (DISCONNECTED NODE)"} after activating "${ctrl.name}" (${ctrl.kind}, #${ctrl.index}) on ${route} [${activation}]`,
    );
  }
}

async function hasOpenDialog(page: Page): Promise<boolean> {
  return page.locator("[role='alertdialog'], [role='dialog']").first().isVisible();
}

// Baselines: the controls present on each route's own arrival, keyed by
// (kind, name) — the reveal pass walks what is NOT here.
const baselines: Record<string, Set<string>> = {};

async function arrive(page: Page, def: RouteDef, opener: Ctrl | null): Promise<void> {
  await openRoute(page, def, {
    viewport: { width: 390, height: 844 },
    mocks: def.route === "/vpn" ? [mockVpnPeerWrite] : undefined,
  });
  await installName(page);
  if (opener) {
    const op = await findCtrl(page, opener);
    if (!op) throw new Error(`opener "${opener.name}" vanished on ${def.route}`);
    await focusAndActivate(page, op, opener.kind);
    await settle(page);
  }
}

async function runControl(page: Page, def: RouteDef, ctrl: Ctrl, failures: string[], opener: Ctrl | null): Promise<void> {
  await arrive(page, def, opener);
  const handle = await findCtrl(page, ctrl);
  if (!handle) {
    failures.push(`control "${ctrl.name}" (${ctrl.kind}, #${ctrl.index}) not found on ${def.route}${opener ? ` after re-activating "${opener.name}" #${opener.index + 1}` : " at arrival"}`);
    return;
  }
  await focusAndActivate(page, handle, ctrl.kind);
  await settle(page);
  // #N is the opener's position among controls sharing its name — three
  // rules each contribute an "Edit", and a red line that cannot tell them
  // apart is a red line that cannot be acted on.
  const via = opener ? `via "${opener.name}" #${opener.index + 1} → ` : "";

  if (await hasOpenDialog(page)) {
    const inside = await page.evaluate(() => {
      const dlg = document.querySelector("[role='alertdialog'], [role='dialog']");
      return !!dlg && dlg.contains(document.activeElement);
    });
    if (!inside) {
      const where = await describeActive(page);
      failures.push(`"${ctrl.name}" on ${def.route} opened a dialog but focus is on ${where}, not inside it`);
    }
    // Second run, fresh, THROUGH the dialog: the confirming (non-safe)
    // answer. The house dialog renders the safe answer first, so the
    // confirm is the dialog's last button.
    await arrive(page, def, opener);
    const again = await findCtrl(page, ctrl);
    if (!again) {
      failures.push(`"${ctrl.name}" (${ctrl.kind}, #${ctrl.index}) on ${def.route} vanished on the fresh dialog-confirm pass [${via}dialog confirm] — the control could not be found again`);
      return;
    }
    await focusAndActivate(page, again, ctrl.kind);
    await settle(page);
    if (!(await hasOpenDialog(page))) {
      failures.push(`"${ctrl.name}" (${ctrl.kind}, #${ctrl.index}) on ${def.route} did not reopen its dialog on the fresh pass [${via}dialog confirm] — the confirming answer was never reached`);
      return;
    }
    const confirm = page.locator("[role='alertdialog'], [role='dialog']").getByRole("button").last();
    await focusAndActivate(page, confirm, "button");
    await settle(page);
    await assertFocusLanded(page, failures, def.route, ctrl, `${via}dialog confirm`);
    return;
  }

  await assertFocusLanded(page, failures, def.route, ctrl, opener ? `via "${opener.name}" #${opener.index + 1}` : "direct");

  // One level of reveal, and only from a top-level run: controls that were
  // not on the route's arrival (the form that opened) each run on their own
  // fresh arrival with the opener pre-activated.
  if (opener === null) {
    const after = await enumerate(page);
    const base = baselines[def.route] ?? new Set<string>();
    const revealed = after.map((e) => e.ctrl).filter((c) => !base.has(`${c.kind}\u0000${c.name}`));
    for (const r of revealed) {
      await runControl(page, def, r, failures, ctrl);
    }
  }
}

// Wave D gate 3: per-route floors, measured on the settled arrival pages —
// a sweep that enumerates nothing must fail, not pass. A route added to the
// shared module must state its floor here.
const MIN_CONTROLS: Record<string, number> = {
  "/dashboard": 0, // tiles and links only — links are navigation, and the dashboard has no in-page control at arrival
  "/devices": 5,
  "/devices/1": 23,
  "/protect": 40,
  "/rules": 14,
  "/network": 31,
  "/alerts": 4,
  "/router": 1,
  "/vpn": 9,
  "/settings": 9,
  "/maintain": 16,
  "/takeover": 3,
  "/login": 1,
};

// The take-over's failure step for a router that ran every line of its new
// settings but was never checked (launch-safety spec T1), walked the way the
// loop below walks a route. routes.ts holds one entry per path, and
// /takeover's is the review step, so this state has a case of its own. The
// floor is exact: the four controls the step offers, in their order.
const takeoverUnchecked: RouteDef = {
  route: "/takeover",
  label: "Take-over, set up but not checked yet",
  ready: (p) => p.getByRole("button", { name: "Finish setting up" }).waitFor(),
  mock: mockTakeoverUnchecked,
};

test(`focus sweep: ${takeoverUnchecked.label}`, async ({ page }) => {
  const failures: string[] = [];
  await arrive(page, takeoverUnchecked, null);
  const base = await enumerate(page);
  baselines[takeoverUnchecked.route] = new Set(base.map((e) => `${e.ctrl.kind}\u0000${e.ctrl.name}`));
  expect(base.map((e) => e.ctrl.name)).toEqual(["Finish setting up", "Put back what you had", "Try again", "Close this set-up"]);
  for (const { ctrl } of base) await runControl(page, takeoverUnchecked, ctrl, failures, null);
  expect(
    failures,
    `focus sweep found ${failures.length} escape(s) on ${takeoverUnchecked.label}:\n${failures.map((f) => `  - ${f}`).join("\n")}`,
  ).toEqual([]);
});

// The confirm step for a computer on the router's Wi-Fi (launch-safety spec
// T7), walked the way takeoverUnchecked is: a state of /takeover, so a case of
// its own. The floor is exact: the tick box, Set up my router, which waits
// for the phrase and the tick and so is unavailable here, and Stop this set-up.
const takeoverWifiConfirm: RouteDef = {
  route: "/takeover",
  label: "Take-over, the Wi-Fi tick on the confirm step",
  ready: (p) => p.getByRole("checkbox", { name: /^I'll reconnect the computer running Amberwall/ }).waitFor(),
  mock: mockTakeoverWifiConfirm,
};

test(`focus sweep: ${takeoverWifiConfirm.label}`, async ({ page }) => {
  const failures: string[] = [];
  await arrive(page, takeoverWifiConfirm, null);
  const base = await enumerate(page);
  baselines[takeoverWifiConfirm.route] = new Set(base.map((e) => `${e.ctrl.kind}\u0000${e.ctrl.name}`));
  expect(base.map((e) => e.ctrl.name)).toEqual([
    "I'll reconnect the computer running Amberwall to the new Wi-Fi myself, then press Check again.",
    "Set up my router",
    "Stop this set-up",
  ]);
  for (const { ctrl } of base) await runControl(page, takeoverWifiConfirm, ctrl, failures, null);
  expect(
    failures,
    `focus sweep found ${failures.length} escape(s) on ${takeoverWifiConfirm.label}:\n${failures.map((f) => `  - ${f}`).join("\n")}`,
  ).toEqual([]);
});

// The confirm step for a review that expired (launch-safety spec T3), walked
// the way takeoverUnchecked is: a state of /takeover, reached by pressing Set
// up my router, so a case of its own. The floor is exact: Check it again,
// which stands where the phrase was, and Stop this set-up.
const takeoverReviewExpired: RouteDef = {
  route: "/takeover",
  label: "Take-over, a review that expired",
  ready: (p) => p.getByLabel('Type "take over" to confirm').waitFor(),
  mock: mockTakeoverReviewExpired,
  act: async (page) => {
    await page.getByLabel('Type "take over" to confirm').fill("take over");
    await page.getByRole("button", { name: "Set up my router" }).click();
    await page.getByRole("button", { name: "Check it again" }).waitFor();
  },
};

test(`focus sweep: ${takeoverReviewExpired.label}`, async ({ page }) => {
  const failures: string[] = [];
  await arrive(page, takeoverReviewExpired, null);
  const base = await enumerate(page);
  baselines[takeoverReviewExpired.route] = new Set(base.map((e) => `${e.ctrl.kind}\u0000${e.ctrl.name}`));
  expect(base.map((e) => e.ctrl.name)).toEqual(["Check it again", "Stop this set-up"]);
  for (const { ctrl } of base) await runControl(page, takeoverReviewExpired, ctrl, failures, null);
  expect(
    failures,
    `focus sweep found ${failures.length} escape(s) on ${takeoverReviewExpired.label}:\n${failures.map((f) => `  - ${f}`).join("\n")}`,
  ).toEqual([]);
});

// The first step after a sign-in the router refused (launch-safety spec T8),
// walked the way takeoverUnchecked is: a state of /takeover, reached by
// pressing Look at my router, so a case of its own. The loop's visits never
// show a failure, so this is the case that walks Technical details, a
// summary. The floor is exact: Look at my router, and Technical details.
const takeoverSignInRefused: RouteDef = {
  route: "/takeover",
  label: "Take-over, a sign-in the router refused",
  ready: (p) => p.getByRole("button", { name: "Look at my router" }).waitFor(),
  mock: mockTakeoverSignInRefused,
  act: async (page) => {
    await page.getByLabel("Router address").fill("192.168.88.1");
    await page.getByLabel("Router admin password").fill("a-mistyped-password");
    await page.getByRole("button", { name: "Look at my router" }).click();
    await page.getByText("Technical details").waitFor();
  },
};

test(`focus sweep: ${takeoverSignInRefused.label}`, async ({ page }) => {
  const failures: string[] = [];
  await arrive(page, takeoverSignInRefused, null);
  const base = await enumerate(page);
  baselines[takeoverSignInRefused.route] = new Set(base.map((e) => `${e.ctrl.kind}\u0000${e.ctrl.name}`));
  expect(base.map((e) => e.ctrl.name)).toEqual(["Look at my router", "Technical details"]);
  for (const { ctrl } of base) await runControl(page, takeoverSignInRefused, ctrl, failures, null);
  expect(
    failures,
    `focus sweep found ${failures.length} escape(s) on ${takeoverSignInRefused.label}:\n${failures.map((f) => `  - ${f}`).join("\n")}`,
  ).toEqual([]);
});

for (const def of routes) {
  // The sweep walks every control on fresh arrivals — a route with two dozen
  // controls takes minutes, and one slow arrival must not read as a defect.
  test.slow();
  test(`focus sweep: ${def.label}`, async ({ page }) => {
    const failures: string[] = [];
    await arrive(page, def, null);
    const base = await enumerate(page);
    baselines[def.route] = new Set(base.map((e) => `${e.ctrl.kind}\u0000${e.ctrl.name}`));

    // Wave D gate 3: a sweep that enumerates nothing must fail, not pass —
    // a rotted selector reads as zero everywhere. The floor is the route's
    // own measured baseline of available controls at arrival; a route added
    // to the shared module must state its floor here.
    const floor = MIN_CONTROLS[def.route];
    if (floor === undefined) throw new Error(`no focus-sweep control floor for ${def.route} — add it to MIN_CONTROLS`);
    console.log(`[sweep-floor] ${def.route}: found ${base.length}, floor ${floor}`);
    if (base.length < floor) {
      failures.push(`the sweep enumerated ${base.length} control(s) on ${def.route}, below its floor ${floor} — the walker may be blind`);
    }

    for (const { ctrl } of base) {
      const ex = EXCLUSIONS.find((e) => e.route === def.route && e.name === ctrl.name);
      if (ex) {
        console.log(`[focus-sweep] excluded ${def.route} "${ctrl.name}": ${ex.reason}`);
        continue;
      }
      await runControl(page, def, ctrl, failures, null);
    }
    expect(
      failures,
      `focus sweep found ${failures.length} escape(s) on ${def.route}:\n${failures.map((f) => `  - ${f}`).join("\n")}`,
    ).toEqual([]);
  });
}
