import { render } from "@testing-library/react";
import { Icon, IconSprite, ICON_NAMES } from "./Icons";

// A sprite glyph with an empty path fails silently at every call site — no
// error, no warning, just nothing where an icon should be, the same
// silent-failure shape as the .warn class that shipped unstyled through four
// call sites in the previous milestone. So this pins every glyph the
// catalogue names: the symbol must exist and carry a real shape.
test("the sprite renders every catalogue glyph with a real shape", () => {
  render(<IconSprite />);
  for (const name of ICON_NAMES) {
    const symbol = document.querySelector(`symbol#${name}`);
    expect(symbol, `#${name} is missing from the sprite`).not.toBeNull();
    const shape = symbol!.querySelector("path, rect, circle, line, polyline, polygon");
    expect(shape, `#${name} has no shape at all`).not.toBeNull();
    const d = shape!.getAttribute("d");
    if (d !== null) expect(d.trim().length > 0, `#${name} has an empty d`).toBe(true);
  }
});

test("an icon renders a use pointing at its sprite symbol", () => {
  render(<Icon name="bell" />);
  const use = document.querySelector("svg use");
  expect(use).toHaveAttribute("href", "#bell");
});

// Inheriting currentColor is what makes theming free (spec §2): a hard-coded
// stroke or fill would ignore the colour the call site puts around it.
test("an icon strokes with the colour it inherits, not its own", () => {
  render(<Icon name="shield" />);
  const svg = document.querySelector("svg")!;
  expect(svg).toHaveAttribute("stroke", "currentColor");
  expect(svg).toHaveAttribute("fill", "none");
  expect(svg).toHaveAttribute("stroke-width", "1.7");
  expect(svg).toHaveAttribute("stroke-linecap", "round");
  expect(svg).toHaveAttribute("stroke-linejoin", "round");
});
