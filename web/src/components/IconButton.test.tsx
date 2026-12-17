import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { IconButton } from "./IconButton";

const hearth = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "hearth.css"), "utf8");
const rule = (selector: string) => {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = hearth.match(new RegExp(`(?:^|\\n)${escaped}\\s*\\{([^}]*)\\}`));
  if (!m) throw new Error(`no rule for ${selector} in hearth.css`);
  return m[1];
};

// Spec §4.1: the bell is the only route to Alerts on a phone, so the button
// exists at every count and its accessible name carries the count in words.
test("the bell with three unread is named with the count in words", () => {
  render(<IconButton icon="bell" label="Alerts" badge={3} />);
  expect(screen.getByRole("button", { name: "Alerts, 3 new" })).toBeInTheDocument();
});

test("at zero the pill is gone but the button stays, named none new", () => {
  render(<IconButton icon="bell" label="Alerts" badge={0} />);
  expect(screen.getByRole("button", { name: "Alerts, none new" })).toBeInTheDocument();
  expect(document.querySelector(".aw-iconbtn-badge")).toBeNull();
});

// A count that is not an unread count must not be announced as "new":
// "Changes, 3 new" lies about pending changes. The word follows the badge.
test("the badge word follows the button: a pending count is waiting, not new", () => {
  render(<IconButton icon="globe" label="Changes" badge={2} badgeWord="waiting" />);
  expect(screen.getByRole("button", { name: "Changes, 2 waiting" })).toBeInTheDocument();
});

// The zero-guard that matters (§4.1: the bell is the only route to Alerts
// on a phone) keeps the custom word — the button stays and says so.
test("the zero guard keeps the custom word", () => {
  render(<IconButton icon="globe" label="Changes" badge={0} badgeWord="waiting" />);
  expect(screen.getByRole("button", { name: "Changes, none waiting" })).toBeInTheDocument();
});

test("without a badge the name is the label alone", () => {
  render(<IconButton icon="menu" label="Menu" />);
  expect(screen.getByRole("button", { name: "Menu" })).toBeInTheDocument();
  expect(document.querySelector(".aw-iconbtn-badge")).toBeNull();
});

test("the badge is decoration — the name carries the count, not the digits", () => {
  render(<IconButton icon="bell" label="Alerts" badge={12} />);
  expect(screen.getByText("12")).toHaveAttribute("aria-hidden", "true");
});

test("the icon points into the sprite", () => {
  render(<IconButton icon="menu" label="Menu" />);
  expect(screen.getByRole("button", { name: "Menu" }).querySelector("svg use")).toHaveAttribute("href", "#menu");
});

// jsdom cannot measure layout; the square floor is pinned in the sheet.
test("the button is square at the 44 px floor", () => {
  const body = rule(".aw-iconbtn");
  expect(body).toMatch(/width:\s*44px/);
  expect(body).toMatch(/height:\s*44px/);
});

// Ruling N, pinned for the icon button too (Wave B1 §1): unavailable never
// renders the disabled attribute, stays focusable, and swallows the click.
test("an unavailable icon button stays focusable and swallows activation", async () => {
  const clicks: number[] = [];
  render(
    <IconButton
      icon="pause"
      label="Pause laptop"
      disabled
      onClick={() => clicks.push(1)}
    />,
  );
  const b = screen.getByRole("button", { name: "Pause laptop" });
  expect(b).not.toHaveAttribute("disabled");
  expect(b).toHaveAttribute("aria-disabled", "true");
  b.focus();
  expect(b).toHaveFocus();
  await userEvent.click(b);
  expect(clicks).toHaveLength(0);
});
