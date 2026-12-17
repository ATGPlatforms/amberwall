import { render, screen } from "@testing-library/react";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Pill } from "./Pill";

const hearth = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "hearth.css"), "utf8");
const rule = (selector: string) => {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = hearth.match(new RegExp(`(?:^|\\n)${escaped}\\s*\\{([^}]*)\\}`));
  if (!m) throw new Error(`no rule for ${selector} in hearth.css`);
  return m[1];
};

// StatusDot's contract, inherited: the dot never appears without the word.
// Use a Pill where a status stands alone (row trailing slot, card header);
// use StatusDot inline, inside a sentence.
test("the word renders — a dot alone is not a status", () => {
  render(<Pill tone="ok" label="Protected" />);
  expect(screen.getByText("Protected")).toBeInTheDocument();
  expect(document.querySelector(".aw-pill-dot")).not.toBeNull();
});

test("the dot is decoration; the word carries the meaning", () => {
  render(<Pill tone="warn" label="Attention" />);
  expect(document.querySelector(".aw-pill-dot")).toHaveAttribute("aria-hidden", "true");
});

// The word stays --text at every tone. Computed on these tokens: --ok as
// the word on its own 15% tint is 4.08:1, --bad 3.62:1, --info 2.84:1 —
// only --warn clears the bar (5.67:1). The mockup lightened the word
// instead, but that tint is not a token, and per-tone word colours would
// invite exactly the reach this component exists to prevent. The tint and
// the dot carry the tone; the word stays readable.
test("the word is --text at every tone, and each tone maps to a token", () => {
  expect(rule(".aw-pill")).toMatch(/color:\s*var\(--text\)/);
  for (const [tone, token] of [
    ["ok", "var(--ok)"],
    ["warn", "var(--warn)"],
    ["bad", "var(--bad)"],
    ["info", "var(--info)"],
    ["neutral", "var(--muted)"],
  ] as const) {
    expect(rule(`.aw-pill[data-tone="${tone}"]`)).toMatch(
      new RegExp(`--pill-tone:\\s*${token.replace(/[()]/g, "\\$&")}`),
    );
  }
});

test("the tint is a token mix, not an rgba literal", () => {
  expect(rule(".aw-pill")).toMatch(/background:\s*color-mix\(in srgb, var\(--pill-tone\) 15%, transparent\)/);
});
