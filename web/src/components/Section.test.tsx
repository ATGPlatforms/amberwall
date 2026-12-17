import { render, screen } from "@testing-library/react";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Section } from "./Section";

const hearth = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "hearth.css"), "utf8");
const rule = (selector: string) => {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = hearth.match(new RegExp(`(?:^|\\n)${escaped}\\s*\\{([^}]*)\\}`));
  if (!m) throw new Error(`no rule for ${selector} in hearth.css`);
  return m[1];
};

test("the label is a real heading at level 2, above the group's cards", () => {
  render(
    <Section label="Devices">
      <div>cards go here</div>
    </Section>,
  );
  expect(screen.getByRole("heading", { level: 2, name: "Devices" })).toBeInTheDocument();
  expect(screen.getByText("cards go here")).toBeInTheDocument();
});

test("the label is styled as a section label, not a heading-sized title", () => {
  const body = rule(".aw-section-label");
  expect(body).toMatch(/font-size:\s*12\.5px/);
  expect(body).toMatch(/font-weight:\s*700/);
  expect(body).toMatch(/letter-spacing:\s*0\.07em/);
  expect(body).toMatch(/text-transform:\s*uppercase/);
  expect(body).toMatch(/color:\s*var\(--muted\)/);
});

test("the caller's class and props ride along", () => {
  const { container } = render(
    <Section label="Network" className="tight" data-testid="grp">
      <div>x</div>
    </Section>,
  );
  const el = container.firstChild as HTMLElement;
  expect(el).toHaveClass("aw-section", "tight");
  expect(el).toHaveAttribute("data-testid", "grp");
});
