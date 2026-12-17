import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Button } from "./Button";

// jsdom lays nothing out, so the 44 px floor cannot be measured here — it is
// pinned where it lives, in the sheet the browser consumes. The rendered
// tests below assert what jsdom can see: structure, names, classes, props.
const hearth = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "hearth.css"), "utf8");
const rule = (selector: string) => {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = hearth.match(new RegExp(`(?:^|\\n)${escaped}\\s*\\{([^}]*)\\}`));
  if (!m) throw new Error(`no rule for ${selector} in hearth.css`);
  return m[1];
};

// The trap this test exists for (spec §2): Hearth's primary is amber, and
// white on --warn is 2.25:1. The sheet must demand the token ink; a bare
// `white` or a hex here fails this test, which is the only gate in the
// project that would notice before the task-14 axe sweep.
test("the primary button reads amber from the token and its ink from --warn-ink", () => {
  const body = rule(".aw-btn-primary");
  expect(body).toMatch(/background:\s*var\(--warn\)/);
  expect(body).toMatch(/color:\s*var\(--warn-ink\)/);
});

test("md clears the 44 px floor — the only size a caller can ask for", () => {
  expect(rule(".aw-btn")).toMatch(/min-height:\s*44px/);
  // There is no `size` prop to pass: §7's floor is the only size. The
  // sheet's old 34 px row-action exception died in fix round 1 — its
  // premise (the row's 56 px supplies the target) was false: a plain Row
  // is a div nothing listens to, so the button's real hit box was 34 px.
  // hearth.css.test.ts pins that no rule may set an .aw-btn's min-height
  // below the floor; tsc pins the API half.
});

// The tray's Review & apply is a LinkAnchor wearing the button (§5.1: a
// navigation, not an action — middle-click and "open in new tab" must keep
// working). The UA underlines anchors by default, and the legacy sheet's
// `a { color }` does not clear it — an underlined button is a lookalike, not
// a button. Card and Row already carry this reset for their anchor forms;
// the button needs it now that it has one.
test("an anchor wearing the button loses the link underline", () => {
  expect(rule(".aw-btn")).toMatch(/text-decoration:\s*none/);
});

test("the button's type scale is the spec's 14.5 px / 700", () => {
  const body = rule(".aw-btn");
  expect(body).toMatch(/font-size:\s*\.?0?\.?90625rem|font-size:\s*14\.5px/);
  expect(body).toMatch(/font-weight:\s*700/);
});

test("quiet is the default variant, and the caller's class rides along", () => {
  render(<Button className="extra">Save</Button>);
  expect(screen.getByRole("button", { name: "Save" })).toHaveClass("aw-btn", "aw-btn-quiet", "extra");
});

test("each named variant selects its own sheet rule", () => {
  render(
    <>
      <Button variant="primary">Primary</Button>
      <Button variant="outline">Outline</Button>
      <Button variant="danger">Danger</Button>
    </>,
  );
  expect(screen.getByRole("button", { name: "Primary" })).toHaveClass("aw-btn-primary");
  expect(screen.getByRole("button", { name: "Outline" })).toHaveClass("aw-btn-outline");
  expect(screen.getByRole("button", { name: "Danger" })).toHaveClass("aw-btn-danger");
});

test("the outline variant's ring is amber drawn through a token mix", () => {
  expect(rule(".aw-btn-outline")).toMatch(/box-shadow:\s*inset 0 0 0 [\d.]+px color-mix\(in srgb, var\(--warn\)/);
});

test("a leading icon comes from the sprite, sized for the label", () => {
  render(<Button icon="plus">Add device</Button>);
  const b = screen.getByRole("button", { name: "Add device" });
  expect(b.querySelector("svg use")).toHaveAttribute("href", "#plus");
  // The sprite strokes at 1.7 (Icon's attribute); beside 700-weight label text
  // the sheet thickens the stroke, which CSS wins over the attribute.
  expect(b.querySelector("svg")).toHaveAttribute("stroke-width", "1.7");
  expect(rule(".aw-btn-icon")).toMatch(/stroke-width:\s*2\.2/);
});

test("props land on the root: type, disabled, and the click", async () => {
  const clicks: string[] = [];
  const enabled = render(<Button onClick={() => clicks.push("x")}>Go</Button>);
  await userEvent.click(screen.getByRole("button", { name: "Go" }));
  expect(clicks).toHaveLength(1);
  enabled.unmount();

  render(<Button type="submit" disabled>Send</Button>);
  const b = screen.getByRole("button", { name: "Send" });
  expect(b).toHaveAttribute("type", "submit");
  // Ruling N: `disabled` stays the prop, but the attribute never renders —
  // the unavailability is aria-disabled="true" (the full contract is pinned
  // in the test below).
  expect(b).not.toHaveAttribute("disabled");
  expect(b).toHaveAttribute("aria-disabled", "true");
});

// Ruling N's contract, pinned as a whole (Wave B1 §1): an unavailable button
// keeps every property that makes it a control — focusable, its name in the
// tab order, announced unavailable — while nothing gets through: not a
// click, not a form submit, and not the implicit submission a browser fires
// as a synthetic click on the form's default button when Enter lands in a
// field.
test("an unavailable button stays focusable and swallows activation, including implicit submission", async () => {
  let submitted = 0;
  render(
    <form
      onSubmit={(e) => {
        e.preventDefault();
        submitted += 1;
      }}
    >
      <input type="text" aria-label="Name" />
      <Button type="submit" disabled>Save</Button>
    </form>,
  );
  const b = screen.getByRole("button", { name: "Save" });
  expect(b).toHaveAttribute("aria-disabled", "true");
  expect(b).not.toHaveAttribute("disabled");

  // It can take focus (this is the whole point: focus must be able to sit
  // on the control while its own action runs).
  b.focus();
  expect(b).toHaveFocus();

  // A click on it does not submit. (Preventing the click's default is what
  // stops the submit, so this also covers the synthetic click of implicit
  // submission below.)
  await userEvent.click(b);
  expect(submitted).toBe(0);

  // Enter in the field does not submit either — the browser fires a
  // synthetic click on the default (submit) button, whose handler prevents
  // the default action.
  screen.getByLabelText("Name").focus();
  await userEvent.keyboard("{Enter}");
  expect(submitted).toBe(0);
});
