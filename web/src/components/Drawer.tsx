import { useRef, type ReactNode } from "react";
import { useDialogTrap } from "./useDialogTrap";
import "./hearth.css";

// The phone's secondary navigation (spec §4.3): a 300 px panel that slides
// from the left over a scrim, opened by the shell's hamburger. This is a
// library component because the mechanics are the contract, and every one
// of them is invisible to a mouse: role="dialog" + aria-modal="true", focus
// moves into the panel on open, Tab and Shift+Tab are trapped inside it,
// Escape closes, a scrim click closes, and — the one a mouse never notices —
// focus returns to the element that opened it when it closes, instead of
// dumping a keyboard user at the top of the document. The mechanics live in
// useDialogTrap, shared with ConfirmDialog since that became the second
// consumer so the two could not drift. The content — header, groups, rows —
// is the caller's; the sheet styles .aw-drawer-head, .aw-drawer-title/-meta
// and .aw-drawer-link for it.

export function Drawer({
  open,
  onClose,
  label,
  children,
}: {
  open: boolean;
  onClose: () => void;
  label: string;
  children: ReactNode;
}) {
  const panel = useRef<HTMLDivElement>(null);
  // No initialFocus: the panel itself (tabIndex -1) is where an open lands,
  // exactly as this component's own tests pin.
  useDialogTrap(panel, onClose, open);
  if (!open) return null;
  return (
    <>
      <div className="aw-drawer-scrim" aria-hidden="true" onClick={onClose} />
      <div
        ref={panel}
        className="aw-drawer"
        role="dialog"
        aria-modal="true"
        aria-label={label}
        tabIndex={-1}
      >
        {children}
      </div>
    </>
  );
}
