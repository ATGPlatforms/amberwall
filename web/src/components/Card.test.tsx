import { fireEvent, render, screen } from "@testing-library/react";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { Card } from "./Card";

const hearth = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "hearth.css"), "utf8");
const rule = (selector: string) => {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = hearth.match(new RegExp(`(?:^|\\n)${escaped}\\s*\\{([^}]*)\\}`));
  if (!m) throw new Error(`no rule for ${selector} in hearth.css`);
  return m[1];
};

// A card is a surface and nothing else (spec §6): radius 18, 18px padding,
// 1px line border, --card. No shadow — Hearth carries depth in warmth, not
// shadows (the brief's "spec's shadow" does not exist in the spec).
test("a card is a div surface by default, and children land inside it", () => {
  const { container } = render(
    <Card>
      <p>Router status</p>
    </Card>,
  );
  expect(container.firstChild).toHaveClass("aw-card");
  expect(container.firstChild!.nodeName).toBe("DIV");
});

test("the element type is the caller's: a card can be a region or an article", () => {
  const section = render(<Card as="section">a</Card>);
  expect(section.container.firstChild!.nodeName).toBe("SECTION");
  const article = render(<Card as="article">b</Card>);
  expect(article.container.firstChild!.nodeName).toBe("ARTICLE");
});

test("the caller's class and props ride along", () => {
  const { container } = render(
    <Card className="wide" aria-labelledby="h-dns">
      <h2 id="h-dns">DNS</h2>
    </Card>,
  );
  const el = container.firstChild as HTMLElement;
  expect(el).toHaveClass("aw-card", "wide");
  expect(el).toHaveAttribute("aria-labelledby", "h-dns");
});

// A tile is tappable across its whole surface, not through a small link
// inside it. The constraint that comes with it lives in Card's comment: a
// linked card must contain no other interactive element — an anchor around
// a button is invalid HTML and breaks keyboard order.
test("a card can be the tap target: as='a' renders an anchor carrying the href", () => {
  render(
    <MemoryRouter>
      <Card as="a" href="/devices">
        <p>Devices</p>
      </Card>
    </MemoryRouter>,
  );
  const a = screen.getByRole("link", { name: "Devices" });
  expect(a).toHaveClass("aw-card");
  expect(a).toHaveAttribute("href", "/devices");
});

test("tapping the card navigates in-app, like a Link — no document reload", () => {
  render(
    <MemoryRouter initialEntries={["/"]}>
      <Routes>
        <Route
          path="/"
          element={
            <Card as="a" href="/devices">
              <p>Devices</p>
            </Card>
          }
        />
        <Route path="/devices" element={<p>On devices</p>} />
      </Routes>
    </MemoryRouter>,
  );
  fireEvent.click(screen.getByRole("link", { name: "Devices" }));
  expect(screen.getByText("On devices")).toBeInTheDocument();
});

test("the linked card keeps the visible focus treatment (spec §7)", () => {
  // The ring is the global rule's alone (Wave B3 §1): the sheet carries no
  // copy, and the sheet's single-source pin fails if one comes back.
  expect(hearth).not.toMatch(/\.aw-card:focus-visible/);
  // An anchor card must not inherit the UA's underline across its text.
  expect(rule(".aw-card")).toMatch(/text-decoration:\s*none/);
});

// Spacing is the layout's job — which is a contract too, or every screen
// reinvents it: the stack owns §3's 12 px gap between cards. Cards carry
// no margin of their own (a surface and nothing else), so without this the
// first migrated screen stacked its cards tight against each other.
test("the screen stack owns the 12 px gap between cards (§3)", () => {
  expect(rule(".aw-stack")).toMatch(/display:\s*flex/);
  expect(rule(".aw-stack")).toMatch(/flex-direction:\s*column/);
  expect(rule(".aw-stack")).toMatch(/gap:\s*12px/);
});
