import { fireEvent, render, screen } from "@testing-library/react";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { Row } from "./Row";

const hearth = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "hearth.css"), "utf8");
const rule = (selector: string) => {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = hearth.match(new RegExp(`(?:^|\\n)${escaped}\\s*\\{([^}]*)\\}`));
  if (!m) throw new Error(`no rule for ${selector} in hearth.css`);
  return m[1];
};

test("title renders; subtitle renders when given and not when not", () => {
  const withSub = render(<Row title="Pixel 8" subtitle="Paused until 20:00" />);
  expect(screen.getByText("Pixel 8")).toBeInTheDocument();
  expect(screen.getByText("Paused until 20:00")).toBeInTheDocument();
  withSub.unmount();

  render(<Row title="HAP ax3" />);
  expect(screen.getByText("HAP ax3")).toBeInTheDocument();
  expect(screen.queryByText("Paused until 20:00")).toBeNull();
});

test("the avatar slot renders ahead of the text, not inside it", () => {
  render(<Row avatar={<span data-testid="av" />} title="Pixel 8" />);
  const main = screen.getByText("Pixel 8").closest(".aw-row-main")!;
  expect(main.querySelector("[data-testid=av]")).not.toBeNull();
});

test("the action is its own flex child, so wrapping moves the whole slot", () => {
  render(<Row title="Pixel 8" action={<button>Pause</button>} />);
  const action = screen.getByRole("button", { name: "Pause" }).closest(".aw-row-action")!;
  // If the action were nested inside .aw-row-main, flex-wrap on .aw-row
  // could never move it — the title would squeeze instead (polish F12).
  expect(action.parentElement).toHaveClass("aw-row");
  expect(action.closest(".aw-row-main")).toBeNull();
});

// jsdom lays nothing out, so the wrap itself is pinned where it lives, in
// the sheet. The arithmetic the rule encodes: a 320 px phone offers a card
// row 320 − 2×16 gutter − 2×18 padding = 252 px; a 14rem (224 px) basis on
// .aw-row-main — the avatar and the text together, not the title alone —
// leaves no line wide enough for the main, the 12 px gap and any real
// action, so the action wraps below. At 390 px the row has 322 px, and a
// single sm action (~80 px) fits beside the basis. The title's own room is
// measured per configuration and pinned by the e2e against spec §6: bare
// row 192 px at 320 px / 262 px at 390 px; link row 192 / 230 (the chevron
// wraps at 320, rides beside at 390); with a real row-action button beside
// the strip, 160 / 230 (the button wraps at both sizes) — the figures
// Task 8's rows design against. The 390-only pass is exactly how a missing
// flex-wrap hides (F12): it looks fine on the designer's phone and
// collides on the small one.
test("the sheet wraps the row on a 14rem main basis, not on content", () => {
  expect(rule(".aw-row")).toMatch(/flex-wrap:\s*wrap/);
  expect(rule(".aw-row")).toMatch(/min-height:\s*56px/);
  expect(rule(".aw-row-main")).toMatch(/flex:\s*1\s+1\s+14rem/);
  // flex never overlaps: with the action a separate child and a row gap,
  // a wrapped action lands on its own line — the old `.row` squeezed.
  expect(rule(".aw-row")).toMatch(/gap:\s*8px\s+12px/);
  expect(rule(".aw-row-action")).toMatch(/flex:\s*none/);
});

// The row's action buttons keep Button's own 44 px floor: the sheet's old
// 34 px row-action size assumed the row's 56 px supplied the missing touch
// target, but a plain Row is a div nothing listens to — the button's real
// hit box was 34 px. The exception is gone; hearth.css.test.ts pins that
// no rule may set an .aw-btn's min-height below the floor.

// The hero form (§3's card-hero title role): the Dashboard's Internet and
// Router cards are rows whose title is the card's headline — one step up
// the type scale from a row title, per the mockup's .hero .t1.
test("the hero row marks itself and carries the 19/700 hero title", () => {
  const { container } = render(<Row hero title="Internet" />);
  expect(container.querySelector(".aw-row")).toHaveAttribute("data-hero", "true");
  expect(rule(".aw-row[data-hero] .aw-row-title")).toMatch(/font-size:\s*19px/);
  expect(rule(".aw-row[data-hero] .aw-row-title")).toMatch(/font-weight:\s*700/);
  expect(rule(".aw-row[data-hero] .aw-row-title")).toMatch(/letter-spacing:\s*-0\.015em/);
  // A plain row stays at the row-title size.
  const plain = render(<Row title="Devices" />);
  expect(plain.container.querySelector(".aw-row")).not.toHaveAttribute("data-hero");
});

// §3's numerals mandate at the role where rates and byte totals live: a
// ticking subtitle must not reflow its row.
test("the subtitle's numerals are tabular", () => {
  expect(rule(".aw-row-subtitle")).toMatch(/font-variant-numeric:\s*tabular-nums/);
});

// Rows live inside <li>s on the screens that list them. The legacy ul.plain
// pads and rules every li; this reset leaves the rhythm to the rows (56 px
// min-height) and draws the hairline between them only.
test("the row list keeps the card's hairline rhythm without legacy padding", () => {
  expect(rule(".aw-list")).toMatch(/list-style:\s*none/);
  expect(rule(".aw-list")).toMatch(/padding:\s*0/);
  expect(rule(".aw-list > li:not(:last-child)")).toMatch(/border-bottom:\s*1px solid var\(--line\)/);
});

// The row-link form (spec §8, F14b): the whole row is the tap target for
// "go to this device", with the chevron as its affordance — the library's,
// not the caller's, so no screen can forget it. Like the linked Card, a
// row anchor must contain no other interactive element. The caller passes
// NO aria-label: the row takes its accessible name from its content, so
// the subtitle a sighted person reads is in the name too (WCAG 2.5.3 —
// a short aria-label that omits the subtitle is what axe's
// label-content-name-mismatch flags).
test("a row can be the link: as='a' renders an anchor with the href", () => {
  render(
    <MemoryRouter>
      <Row as="a" href="/devices/3" title="Kids iPad" subtitle="↓ 67.2 Mb/s · ↑ 10 kb/s" />
    </MemoryRouter>,
  );
  const a = screen.getByRole("link", { name: /^Kids iPad/ });
  expect(a).toHaveAccessibleName("Kids iPad ↓ 67.2 Mb/s · ↑ 10 kb/s");
  expect(a).toHaveClass("aw-row");
  expect(a).toHaveAttribute("href", "/devices/3");
});

test("the row link carries its chevron, and no interactive content rides inside", () => {
  render(
    <MemoryRouter>
      <Row as="a" href="/devices/3" title="Kids iPad" avatar={<span data-testid="av" />} />
    </MemoryRouter>,
  );
  const a = screen.getByRole("link", { name: "Kids iPad" });
  const chev = a.querySelector("svg.aw-row-chev");
  expect(chev).not.toBeNull();
  expect(chev).toHaveAttribute("aria-hidden", "true");
  expect(a.querySelectorAll("a, button, input, select, textarea, [tabindex]")).toHaveLength(0);
});

test("tapping the row navigates in-app, like the card", () => {
  render(
    <MemoryRouter initialEntries={["/"]}>
      <Routes>
        <Route path="/" element={<Row as="a" href="/devices/3" title="Kids iPad" />} />
        <Route path="/devices/3" element={<p>On the device</p>} />
      </Routes>
    </MemoryRouter>,
  );
  fireEvent.click(screen.getByRole("link", { name: "Kids iPad" }));
  expect(screen.getByText("On the device")).toBeInTheDocument();
});

test("the row link keeps the focus treatment and loses the underline", () => {
  // The ring is the global rule's alone (Wave B3 §1): the sheet carries no
  // copy, and the sheet's single-source pin fails if one comes back.
  expect(hearth).not.toMatch(/\.aw-row:focus-visible/);
  expect(rule(".aw-row")).toMatch(/text-decoration:\s*none/);
  expect(rule(".aw-row-chev")).toMatch(/color:\s*var\(--muted\)/);
});

// Task 8 (spec §8, F1): Devices' rows are the one place in the app a row
// link legitimately carries a control — the row pause. A control inside an
// anchor is invalid HTML that renders fine and breaks keyboard navigation,
// so the link+action form SPLITS: the anchor becomes the .aw-row-main strip
// (avatar, title, chevron inside it) and the action is the row's second
// flex child OUTSIDE the anchor — the exact composition Task 3 measured and
// pinned as spec §6's third configuration. The plain link form above is
// untouched: without an action there is no split, and the Dashboard's rows
// keep the DOM their e2e pins.
test("a link row can carry an action, and the action sits outside the anchor", () => {
  render(
    <MemoryRouter>
      <Row
        as="a"
        href="/devices/3"
        title="Kids iPad"
        action={<button type="button">Pause</button>}
      />
    </MemoryRouter>,
  );
  const a = screen.getByRole("link", { name: "Kids iPad" });
  expect(a).toHaveAttribute("href", "/devices/3");
  const btn = screen.getByRole("button", { name: "Pause" });
  // The whole point: the control is a sibling of the anchor, never its child.
  expect(a.contains(btn)).toBe(false);
  // Both live in the same row — the anchor as the main strip, the action in
  // its slot — and the strip keeps the chevron as its affordance.
  expect(a).toHaveClass("aw-row-main");
  expect(btn.closest(".aw-row-action")).not.toBeNull();
  expect(a.closest(".aw-row")).toBe(btn.closest(".aw-row-action")?.closest(".aw-row") ?? null);
  expect(a.querySelector("svg.aw-row-chev")).not.toBeNull();
  // The strip is the tap target, so it must still carry no other
  // interactive element — the split moves the action out, nothing else in.
  expect(a.querySelectorAll("a, button, input, select, textarea, [tabindex]")).toHaveLength(0);
});

// The split form's focusable element is the strip anchor, not the row root
// (a div can never be focused), so the focus ring moves with it — and the
// anchor strip must not inherit the UA's link blue or underline, exactly as
// the whole-row link must not.
test("the split form's anchor strip keeps the focus treatment and loses the link markers", () => {
  // The ring is the global rule's alone (Wave B3 §1): the sheet carries no
  // copy, and the sheet's single-source pin fails if one comes back.
  expect(hearth).not.toMatch(/\.aw-row-main:focus-visible/);
  expect(rule(".aw-row-main")).toMatch(/text-decoration:\s*none/);
  expect(rule(".aw-row-main")).toMatch(/color:\s*inherit/);
});
