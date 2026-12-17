import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { takeFocusViolations } from "./focusGuard";

// The guard's own proof (Wave B1 §3): each condition is triggered for real,
// the recorder reports exactly one violation with a description naming the
// element, and the recorder is drained so this file's own afterEach passes.
// The drain IS the contract the setup's afterEach relies on — if a test in
// this file failed to drain, afterEach would fail it for its own deliberate
// hits, which is the guard working.

// Triggers condition 1 for real: React disables the focused checkbox.
function SelfDisabling() {
  const [saving, setSaving] = useState(false);
  return (
    <label>
      <input
        type="checkbox"
        checked={false}
        disabled={saving}
        onChange={() => setSaving(true)}
      />{" "}
      Keep a log of lookups per device
    </label>
  );
}

test("a focused element gaining disabled is recorded", async () => {
  render(<SelfDisabling />);
  const box = screen.getByRole("checkbox", { name: "Keep a log of lookups per device" });
  box.focus();
  await userEvent.click(box);
  const hits = takeFocusViolations();
  expect(hits).toHaveLength(1);
  expect(hits[0].description).toMatch(/gained disabled while focused/);
  expect(hits[0].description).toContain("Keep a log of lookups per device");
  expect(hits[0].test).toContain("a focused element gaining disabled is recorded");
});

test("focus() on a disabled element is recorded", () => {
  render(<input aria-label="Days to keep the log" disabled />);
  screen.getByLabelText("Days to keep the log").focus();
  const hits = takeFocusViolations();
  expect(hits).toHaveLength(1);
  expect(hits[0].description).toMatch(/^\.focus\(\) called on disabled <input>/);
  expect(hits[0].description).toContain("Days to keep the log");
});

test("a direct property write of disabled on the focused element is recorded", () => {
  render(<button type="button">Check now</button>);
  const b = screen.getByRole("button", { name: "Check now" });
  b.focus();
  (b as HTMLButtonElement).disabled = true;
  const hits = takeFocusViolations();
  expect(hits).toHaveLength(1);
  expect(hits[0].description).toMatch(/gained disabled while focused/);
  expect(hits[0].description).toContain("Check now");
});

test("a fieldset gaining disabled around the focused element is recorded", () => {
  render(
    <fieldset id="bedtime">
      <input aria-label="Internet allowed from" />
    </fieldset>,
  );
  screen.getByLabelText("Internet allowed from").focus();
  document.querySelector("fieldset")!.setAttribute("disabled", "");
  const hits = takeFocusViolations();
  expect(hits).toHaveLength(1);
  expect(hits[0].description).toMatch(/fieldset.*gained disabled around focused/);
});

test("an unfocused element gaining disabled records nothing", () => {
  render(
    <div>
      <button type="button">One</button>
      <button type="button">Two</button>
    </div>,
  );
  screen.getByRole("button", { name: "One" }).focus();
  const two = screen.getByRole("button", { name: "Two" }) as HTMLButtonElement;
  two.disabled = true;
  expect(takeFocusViolations()).toHaveLength(0);
});

test("draining empties the recorder", () => {
  render(<button type="button">Check now</button>);
  const b = screen.getByRole("button", { name: "Check now" });
  b.focus();
  (b as HTMLButtonElement).disabled = true;
  expect(takeFocusViolations()).toHaveLength(1);
  expect(takeFocusViolations()).toHaveLength(0);
});

// The real shape the guard exists for, end to end: a control whose own
// action's effect lands after focus has already moved — here the checkbox
// disables itself from outside React's event (a resolved promise), which is
// the Protect lookups mechanism.
test("an async effect disabling a focused control is recorded", async () => {
  function Late() {
    const [saving, setSaving] = useState(false);
    return (
      <button
        type="button"
        disabled={saving}
        onClick={() => {
          setTimeout(() => setSaving(true), 0);
        }}
      >
        Turn off and delete
      </button>
    );
  }
  render(<Late />);
  const b = screen.getByRole("button", { name: "Turn off and delete" });
  b.focus();
  await userEvent.click(b);
  const settled = Promise.withResolvers<void>();
  setTimeout(() => settled.resolve(), 10);
  await settled.promise;
  expect(b).toHaveAttribute("disabled");
  const hits = takeFocusViolations();
  expect(hits).toHaveLength(1);
  expect(hits[0].description).toContain("Turn off and delete");
});
