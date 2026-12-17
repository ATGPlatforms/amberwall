import { render } from "@testing-library/react";
import { Sparkline } from "./Sparkline";

// F14c: the sparkline spans its card (100% + viewBox, not a fixed 240 px)
// and takes its stroke from --info — it was the last non-tokenised colour
// in the tree.
test("the sparkline spans its card and takes its stroke from --info", () => {
  const { container } = render(<Sparkline points={[1, 2, 3]} />);
  const svg = container.querySelector("svg")!;
  expect(svg).toHaveAttribute("width", "100%");
  expect(svg).toHaveAttribute("viewBox", "0 0 240 40");
  expect(svg).toHaveAttribute("preserveAspectRatio", "none");
  expect(svg).toHaveAttribute("aria-label", "throughput history");
  expect(container.querySelector("polyline")).toHaveAttribute("stroke", "var(--info)");
});

test("too few points still renders the labelled placeholder, stretched the same way", () => {
  const { container } = render(<Sparkline points={[1]} />);
  const svg = container.querySelector("svg")!;
  expect(svg).toHaveAttribute("width", "100%");
  expect(svg).toHaveAttribute("viewBox", "0 0 240 40");
  expect(svg).toHaveAttribute("aria-label", "not enough data yet");
  expect(container.querySelector("polyline")).toBeNull();
});
