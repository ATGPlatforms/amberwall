import { render, screen } from "@testing-library/react";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Stat } from "./Stat";

const hearth = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "hearth.css"), "utf8");
const rule = (selector: string) => {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = hearth.match(new RegExp(`(?:^|\\n)${escaped}\\s*\\{([^}]*)\\}`));
  if (!m) throw new Error(`no rule for ${selector} in hearth.css`);
  return m[1];
};

test("label, value and the optional secondary line render; absent means absent", () => {
  const full = render(<Stat label="Devices" value="5 of 12 online" secondary="5 not seen today" />);
  expect(screen.getByText("Devices")).toBeInTheDocument();
  expect(screen.getByText("5 of 12 online")).toBeInTheDocument();
  expect(screen.getByText("5 not seen today")).toBeInTheDocument();
  full.unmount();

  render(<Stat label="Devices" value="5 of 12 online" />);
  expect(screen.getByText("Devices")).toBeInTheDocument();
  expect(screen.getByText("5 of 12 online")).toBeInTheDocument();
  expect(screen.queryByText("5 not seen today")).toBeNull();
});

test("the value is typeset at the stat size, with tabular numerals", () => {
  // 28/700/−0.025em. The task brief cites spec §3 for these figures, but
  // §3's table has no stat row and the mockup carries no 28 px text — they
  // are the brief's own addition to the type scale, adopted here and
  // recorded in §3 by this task. tabular-nums IS §3's own mandate: a value
  // that ticks must not reflow its row.
  expect(rule(".aw-stat-value")).toMatch(/font-size:\s*28px/);
  expect(rule(".aw-stat-value")).toMatch(/font-weight:\s*700/);
  expect(rule(".aw-stat-value")).toMatch(/letter-spacing:\s*-0\.025em/);
  expect(rule(".aw-stat-value")).toMatch(/font-variant-numeric:\s*tabular-nums/);
});

test("the proportion bar renders the fraction in the tone's token", () => {
  // The bar is decoration beside the value that already states the counts,
  // so it is hidden from the accessibility tree; the fill width is the
  // caller's fraction, and the tone maps like Pill's — through a var, never
  // a literal.
  const { container } = render(<Stat label="Devices" value="9 of 14" bar={0.5} barTone="ok" />);
  expect(container.querySelector(".aw-stat-bar")).toHaveAttribute("aria-hidden", "true");
  expect(container.querySelector(".aw-stat-bar-fill")).toHaveStyle({ width: "50%" });
  expect(rule('.aw-stat-bar[data-tone="ok"]')).toMatch(/--bar-tone:\s*var\(--ok\)/);
  expect(rule(".aw-stat-bar-fill")).toMatch(/background:\s*var\(--bar-tone\)/);
});

test("no bar prop, no bar node", () => {
  const { container } = render(<Stat label="Devices" value="9 of 14" />);
  expect(container.querySelector(".aw-stat-bar")).toBeNull();
});
