import { useId, useRef, type ReactNode } from "react";
import { Button } from "./Button";
import { useDialogTrap } from "./useDialogTrap";
import "./hearth.css";

// The house's confirm for an action that takes effect at once and cannot be
// undone — spec §9's corrected F5 rule ("confirm what acts instantly and
// cannot be undone; never confirm what parks a draft") in component form.
// The app's first one is Protect's lookup-log switch (Task 9 fix round): a
// real dialog rather than window.confirm, because the browser's own buttons
// would say OK and Cancel where the household's choice needs its own words —
// and because the destructive control must never be the one a stray Enter
// lands on.
//
// The mechanics are the shared trap's (useDialogTrap — Drawer's contract,
// extracted when this became its second consumer), with one deliberate
// difference: focus opens on the SAFE answer, not the panel, so the first
// Enter or Space always declines. The sentence informs and never
// discourages — it states what happens, plainly; a confirm that nags at a
// choice the product deliberately offers is friction, not safety. Render it
// conditionally: mounted is open, unmounted is closed. Ids are useId()'s,
// so Task 10's per-peer dialogs can coexist without aria pointing two
// labels at one title.
//
// confirmVariant follows one rule (Task 14 fix round 1): DANGER for actions
// that destroy or lower a guard; PRIMARY for reveals, which disclose but
// destroy nothing. The default is danger, because the destructive and
// guard-lowering confirms — VPN Remove/Replace, the lookup-log deletion,
// apply-without-protection, Set up again, account removal — are why this
// component exists, and `button.danger` is the loudest element in the app;
// spending it on an audited read would weaken the one signal it carries.
export function ConfirmDialog({
  title,
  children,
  confirmLabel,
  cancelLabel,
  confirmVariant = "danger",
  onConfirm,
  onCancel,
}: {
  title: string;
  children: ReactNode;
  confirmLabel: string;
  cancelLabel: string;
  confirmVariant?: "danger" | "primary";
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const panel = useRef<HTMLDivElement>(null);
  const titleId = useId();
  const bodyId = useId();
  // First focusable in the panel = the safe answer, because the actions row
  // renders the cancel first — the DOM order IS the focus policy.
  useDialogTrap(panel, onCancel, true, (p) => p.querySelector<HTMLElement>("button"));
  return (
    <>
      <div className="aw-dialog-scrim" aria-hidden="true" onClick={onCancel} />
      <div
        ref={panel}
        className="aw-dialog"
        role="alertdialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={bodyId}
      >
        <h2 id={titleId} className="aw-dialog-title">{title}</h2>
        {/* Fix round 1, moderate 4: a SLOT, not a paragraph — VPN's Replace
            warning is a <p> among the children, and a <p> inside this <p>
            is invalid HTML (React's validateDOMNesting flags it). A div
            carries the same class and id; .aw-dialog-body's own margin is
            the spacing a bare-string caller sees, unchanged. */}
        <div id={bodyId} className="aw-dialog-body">{children}</div>
        {/* The safe answer leads in DOM order, so focus-on-open (the first
            button) and Tab order both start away from the destructive one. */}
        <div className="aw-dialog-actions">
          <Button variant="quiet" onClick={onCancel}>{cancelLabel}</Button>
          <Button variant={confirmVariant} onClick={onConfirm}>{confirmLabel}</Button>
        </div>
      </div>
    </>
  );
}
