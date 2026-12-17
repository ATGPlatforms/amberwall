import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { readFileSync } from "node:fs";
import { useState } from "react";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ConfirmDialog } from "./ConfirmDialog";

const hearth = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "hearth.css"), "utf8");
const rule = (selector: string) => {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = hearth.match(new RegExp(`(?:^|\\n)${escaped}\\s*\\{([^}]*)\\}`));
  if (!m) throw new Error(`no rule for ${selector} in hearth.css`);
  return m[1];
};

// The caller's harness: an opener outside the dialog and the dialog itself,
// mounted only while open — the shape Protect's log switch renders (Task 9's
// ruling), and the shape VPN Remove/Replace reuses in Task 10.
function Harness({ onConfirm }: { onConfirm?: () => void }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button onClick={() => setOpen(true)}>Open</button>
      {open && (
        <ConfirmDialog
          title="Turn off the lookup log?"
          confirmLabel="Turn off and delete"
          cancelLabel="Keep it on"
          onCancel={() => setOpen(false)}
          onConfirm={() => {
            onConfirm?.();
            setOpen(false);
          }}
        >
          Turning this off also deletes the 1,200 lookups Amberwall has kept so far. They
          can&apos;t be brought back.
        </ConfirmDialog>
      )}
    </>
  );
}

const openDialog = async (onConfirm?: () => void) => {
  render(<Harness onConfirm={onConfirm} />);
  await userEvent.click(screen.getByRole("button", { name: "Open" }));
  return screen.findByRole("alertdialog", { name: "Turn off the lookup log?" });
};

// The house's first confirm of an instant, irreversible action (the corrected
// F5's rule, ruled for the log switch in Task 9's fix round): a real dialog,
// not window.confirm, because the buttons must carry the household's own
// words and the destructive control must never be the one a stray Enter
// lands on.

test("open, it is a modal alertdialog: titled, its sentence described", async () => {
  const dialog = await openDialog();
  expect(dialog).toHaveAttribute("aria-modal", "true");
  expect(dialog).toHaveAttribute("aria-labelledby");
  expect(dialog).toHaveAttribute("aria-describedby");
  expect(dialog).toHaveTextContent("They can't be brought back.");
  // Fix round 1, moderate 4: the body is a SLOT (a div carrying the class),
  // not a paragraph — a caller may pass a <p> among its children (VPN's
  // Replace warning does), and a <p> inside the body must stay legal.
  const body = dialog.querySelector(".aw-dialog-body");
  expect(body).not.toBeNull();
  expect(body!.tagName).toBe("DIV");
  expect(rule(".aw-dialog-body")).toMatch(/margin:\s*10px 0 0/);
});

// The one the ruling names: the destructive action is NOT the button focus
// opens on. A stray Enter or Space on open must land on the safe answer.
test("focus opens on the safe action, never the destructive one", async () => {
  const dialog = await openDialog();
  expect(dialog.contains(document.activeElement)).toBe(true);
  expect(screen.getByRole("button", { name: "Keep it on" })).toHaveFocus();
  expect(screen.getByRole("button", { name: "Turn off and delete" })).not.toHaveFocus();
});

// Drawer's contract, carried over: Escape and a scrim click are both
// cancels, and focus goes home to the element that opened the dialog —
// never dumped at the top of the document.
test("Escape cancels, and focus returns to the opener", async () => {
  await openDialog();
  await userEvent.keyboard("{Escape}");
  expect(screen.queryByRole("alertdialog")).toBeNull();
  expect(screen.getByRole("button", { name: "Open" })).toHaveFocus();
});

test("a scrim click cancels the same way", async () => {
  await openDialog();
  await userEvent.click(document.querySelector(".aw-dialog-scrim") as HTMLElement);
  expect(screen.queryByRole("alertdialog")).toBeNull();
  expect(screen.getByRole("button", { name: "Open" })).toHaveFocus();
});

test("Tab cycles between the two answers and never leaves the dialog", async () => {
  const dialog = await openDialog();
  await userEvent.tab();
  expect(screen.getByRole("button", { name: "Turn off and delete" })).toHaveFocus();
  // The trap: Tab on the destructive button wraps back to the safe one.
  await userEvent.tab();
  expect(screen.getByRole("button", { name: "Keep it on" })).toHaveFocus();
  expect(dialog.contains(document.activeElement)).toBe(true);
  await userEvent.tab({ shift: true });
  expect(screen.getByRole("button", { name: "Turn off and delete" })).toHaveFocus();
});

test("confirm runs its action and closes, and focus still goes home", async () => {
  let confirmed = 0;
  await openDialog(() => { confirmed += 1; });
  await userEvent.click(screen.getByRole("button", { name: "Turn off and delete" }));
  expect(confirmed).toBe(1);
  expect(screen.queryByRole("alertdialog")).toBeNull();
  expect(screen.getByRole("button", { name: "Open" })).toHaveFocus();
});

// Task 10 puts Remove and Replace on every VPN peer; two instances can be
// open at once. Hardcoded ids would make both aria-labelledby points hit
// one title, silently — so the ids are the component's own, and this is
// the pin that keeps them that way.
// confirmVariant (Task 14 fix round 1): danger for actions that destroy or
// lower a guard; primary for reveals, which disclose but destroy nothing.
// The default must stay danger — every destructive and guard-lowering call
// site relies on it — and a reveal opts into primary explicitly.
test("the confirm is danger by default and primary when the action only reveals", async () => {
  const { rerender } = render(
    <ConfirmDialog title="Delete it?" confirmLabel="Delete" cancelLabel="Keep" onConfirm={() => {}} onCancel={() => {}}>
      This cannot be undone.
    </ConfirmDialog>,
  );
  expect(screen.getByRole("button", { name: "Delete" })).toHaveClass("aw-btn-danger");
  rerender(
    <ConfirmDialog title="Show it?" confirmLabel="Show it" cancelLabel="Keep it hidden" confirmVariant="primary"
      onConfirm={() => {}} onCancel={() => {}}>
      This shows a secret.
    </ConfirmDialog>,
  );
  expect(screen.getByRole("button", { name: "Show it" })).toHaveClass("aw-btn-primary");
  expect(screen.getByRole("button", { name: "Show it" })).not.toHaveClass("aw-btn-danger");
});

// Task 10 puts Remove and Replace on every VPN peer; two instances can be
// open at once. Hardcoded ids would make both aria-labelledby points hit
// one title, silently — so the ids are the component's own, and this is
// the pin that keeps them that way.
test("two dialogs open together label and describe themselves separately", () => {
  render(
    <>
      <ConfirmDialog title="First question?" confirmLabel="a" cancelLabel="b" onConfirm={() => {}} onCancel={() => {}}>
        first sentence
      </ConfirmDialog>
      <ConfirmDialog title="Second question?" confirmLabel="a" cancelLabel="b" onConfirm={() => {}} onCancel={() => {}}>
        second sentence
      </ConfirmDialog>
    </>,
  );
  const [first, second] = screen.getAllByRole("alertdialog");
  expect(first.getAttribute("aria-labelledby")).not.toBe(second.getAttribute("aria-labelledby"));
  expect(first.getAttribute("aria-describedby")).not.toBe(second.getAttribute("aria-describedby"));
  expect(document.getElementById(first.getAttribute("aria-labelledby")!)?.textContent).toBe("First question?");
  expect(document.getElementById(second.getAttribute("aria-labelledby")!)?.textContent).toBe("Second question?");
  expect(document.getElementById(first.getAttribute("aria-describedby")!)?.textContent).toBe("first sentence");
  expect(document.getElementById(second.getAttribute("aria-describedby")!)?.textContent).toBe("second sentence");
});

// jsdom cannot measure layout; the surface's numbers are pinned in the
// sheet, read from disk the way Drawer.test reads them.
test("the sheet centres the panel over its own scrim, and the actions wrap", () => {
  expect(rule(".aw-dialog")).toMatch(/position:\s*fixed/);
  expect(rule(".aw-dialog")).toMatch(/transform:\s*translate\(-50%,\s*-50%\)/);
  expect(rule(".aw-dialog-scrim")).toMatch(/position:\s*fixed/);
  expect(rule(".aw-dialog-scrim")).toMatch(/z-index:\s*2/);
  expect(rule(".aw-dialog-actions")).toMatch(/flex-wrap:\s*wrap/);
});
