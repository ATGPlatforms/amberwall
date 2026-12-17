import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { readFileSync } from "node:fs";
import { useState } from "react";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Drawer } from "./Drawer";

const hearth = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "hearth.css"), "utf8");
const rule = (selector: string) => {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = hearth.match(new RegExp(`(?:^|\\n)${escaped}\\s*\\{([^}]*)\\}`));
  if (!m) throw new Error(`no rule for ${selector} in hearth.css`);
  return m[1];
};

// The caller's harness: an opener outside the panel, two rows inside it —
// the exact shape the shell renders (hamburger → drawer of links).
function Harness() {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button onClick={() => setOpen(true)}>Open</button>
      <Drawer open={open} onClose={() => setOpen(false)} label="Menu">
        <a href="/one">One</a>
        <a href="/two">Two</a>
      </Drawer>
    </>
  );
}

const openDrawer = async () => {
  render(<Harness />);
  await userEvent.click(screen.getByRole("button", { name: "Open" }));
  return screen.getByRole("dialog", { name: "Menu" });
};

test("closed, there is no dialog; open, it is a modal labelled by its name", async () => {
  render(<Harness />);
  expect(screen.queryByRole("dialog")).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Open" }));
  const panel = screen.getByRole("dialog", { name: "Menu" });
  expect(panel).toHaveAttribute("aria-modal", "true");
});

test("opening moves focus into the panel, and Tab cycles inside it", async () => {
  const panel = await openDrawer();
  expect(panel).toHaveFocus();
  // From the panel itself, Tab reaches the first row.
  await userEvent.tab();
  expect(screen.getByRole("link", { name: "One" })).toHaveFocus();
  await userEvent.tab();
  expect(screen.getByRole("link", { name: "Two" })).toHaveFocus();
  // The trap: Tab on the last row wraps to the first, never out.
  await userEvent.tab();
  expect(screen.getByRole("link", { name: "One" })).toHaveFocus();
  // Shift+Tab on the first row wraps the other way.
  await userEvent.tab({ shift: true });
  expect(screen.getByRole("link", { name: "Two" })).toHaveFocus();
});

// The trap's other edge (Wave B1 §4): the drawer OPENS on its panel, which
// is not one of the trapped items — so the wrap rules keyed on "focus is on
// the first/last item" never fired, and Shift+Tab from the opening focus
// escaped behind the scrim (the review measured it landing on the Rules tab
// in Chromium). From anything that is not a trapped item, Shift+Tab goes to
// the last item and Tab to the first.
test("Shift+Tab straight after opening wraps to the last item, not behind the scrim", async () => {
  const panel = await openDrawer();
  expect(panel).toHaveFocus();
  await userEvent.tab({ shift: true });
  expect(screen.getByRole("link", { name: "Two" })).toHaveFocus();
  await userEvent.tab({ shift: true });
  expect(screen.getByRole("link", { name: "One" })).toHaveFocus();
});

// The failure the shell exists to prevent: Escape closes the panel and the
// keyboard user is dumped at the top of the document — or would be, if the
// focus did not go back to the element that opened it (spec §4.3).
test("Escape closes the drawer and returns focus to the opener", async () => {
  await openDrawer();
  await userEvent.keyboard("{Escape}");
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(screen.getByRole("button", { name: "Open" })).toHaveFocus();
});

test("a scrim click closes the drawer the same way", async () => {
  await openDrawer();
  await userEvent.click(document.querySelector(".aw-drawer-scrim") as HTMLElement);
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(screen.getByRole("button", { name: "Open" })).toHaveFocus();
});

// jsdom cannot measure layout; the panel's width and the rows' 44 px floor
// are pinned in the sheet, read from disk the way IconButton's square is.
test("the panel is the spec's 300 px and the rows clear the 44 px floor", () => {
  expect(rule(".aw-drawer")).toMatch(/width:\s*300px/);
  expect(rule(".aw-drawer-link")).toMatch(/min-height:\s*44px/);
});
