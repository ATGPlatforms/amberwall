import { useEffect, type RefObject } from "react";

// The one focus trap every modal panel shares — Drawer's contract (spec
// §4.3), extracted when ConfirmDialog became its second consumer so the two
// could not drift: focus moves into the panel on open, Tab and Shift+Tab
// are trapped inside it, Escape is the caller's cancel, and — the part a
// mouse never notices — focus returns to the element that opened the panel
// when it closes, by ANY path: confirm, cancel, Escape or the scrim.
//
// `initialFocus` overrides where an open lands. Drawer omits it and focuses
// the panel itself (tabIndex -1); ConfirmDialog opens on its SAFE answer —
// the panel's first focusable — so the first Enter or Space can never be
// the destructive one.
const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export function useDialogTrap(
  panel: RefObject<HTMLElement | null>,
  onClose: () => void,
  active: boolean,
  initialFocus?: (panel: HTMLElement) => HTMLElement | null,
) {
  useEffect(() => {
    if (!active) return;
    // The opener is whoever had focus the moment the panel appeared — the
    // hamburger, the switch, the field being edited. Restoring to it (not
    // to body) is what keeps a keyboard user anchored when the panel
    // closes. Snapshot at open, exactly as the pre-extraction traps did:
    // a later render's onClose is a different closure of the same setState,
    // and re-running this effect for it would yank focus mid-interaction.
    const opener = document.activeElement as HTMLElement | null;
    const fallback = panel.current;
    const target = initialFocus && fallback ? initialFocus(fallback) : fallback;
    target?.focus();
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key !== "Tab" || !panel.current) return;
      const items = Array.from(panel.current.querySelectorAll<HTMLElement>(FOCUSABLE));
      if (items.length === 0) return;
      const first = items[0];
      const last = items[items.length - 1];
      // The opening focus is the panel itself (tabIndex -1), which is not a
      // trapped item — and neither is anything else that holds focus without
      // being in the list. From such an element the old first/last checks
      // matched nothing and Shift+Tab escaped behind the scrim (the review
      // measured it landing on the Rules tab): so "not a trapped item" wraps
      // too — Shift+Tab to the last, Tab to the first (Wave B1 §4).
      const current = document.activeElement;
      const trapped = items.includes(current as HTMLElement);
      if (e.shiftKey && (current === first || !trapped)) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && (current === last || !trapped)) {
        e.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      opener?.focus();
    };
    // The trap is bound once per open: onClose and initialFocus are read
    // from the render that opened the panel, which is the behaviour the
    // Drawer's tests pin.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active]);
}
