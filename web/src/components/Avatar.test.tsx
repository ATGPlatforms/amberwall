import { render } from "@testing-library/react";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Avatar } from "./Avatar";

const hearth = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "hearth.css"), "utf8");
const rule = (selector: string) => {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = hearth.match(new RegExp(`(?:^|\\n)${escaped}\\s*\\{([^}]*)\\}`));
  if (!m) throw new Error(`no rule for ${selector} in hearth.css`);
  return m[1];
};

test("the well is 46 px of --card-2 at the well radius", () => {
  const body = rule(".aw-avatar");
  expect(body).toMatch(/width:\s*46px/);
  expect(body).toMatch(/height:\s*46px/);
  expect(body).toMatch(/background:\s*var\(--card-2\)/);
  expect(body).toMatch(/border-radius:\s*var\(--r-well\)/);
});

test("the icon rides the well's currentColor, centred", () => {
  render(<Avatar icon="devices" />);
  const well = document.querySelector(".aw-avatar")!;
  expect(well.querySelector("svg use")).toHaveAttribute("href", "#devices");
  // neutral is the default tone and it is --muted, set on the well so the
  // Icon's currentColor picks it up
  expect(well).toHaveAttribute("data-tone", "neutral");
  expect(rule(".aw-avatar")).toMatch(/color:\s*var\(--muted\)/);
});

test("tone tints the well — the icon, never the text beside it", () => {
  // --info is 3.22:1 and --bad 4.32:1 as TEXT on --card: the one place a
  // caller would reach for them as text is a row's label, and the Avatar
  // must not invite it. The tint lives on the well's colour only.
  render(<Avatar icon="wifi" tone="warn" />);
  expect(document.querySelector(".aw-avatar")!).toHaveAttribute("data-tone", "warn");
  for (const [tone, token] of [
    ["ok", "var(--ok)"],
    ["warn", "var(--warn)"],
    ["bad", "var(--bad)"],
    ["info", "var(--info)"],
  ] as const) {
    expect(rule(`.aw-avatar[data-tone="${tone}"]`)).toMatch(new RegExp(`color:\\s*${token.replace(/[()]/g, "\\$&")}`));
  }
  // neutral has no override rule: it is the well's own colour, asserted above.
});
