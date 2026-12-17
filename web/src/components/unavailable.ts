import type { MouseEvent } from "react";

// Ruling N's swallow, shared by Button and IconButton (M5c spec §5.6, W3).
// An unavailable control keeps focus and its place in the tab order
// (aria-disabled="true", never the disabled attribute), so the swallow is
// all that stands between a press and the action it must not start.

// The click is the activation. Its default is prevented — which is what
// stops a type="submit" button submitting, including implicit submission's
// synthetic click — and it stops at the control, so no ancestor's onClick
// hears a press on something unavailable.
export function swallowClick(e: MouseEvent<HTMLButtonElement>): void {
  e.preventDefault();
  e.stopPropagation();
}

// Every other handler the caller passed is dropped, not swallowed: none of
// the caller's code runs, and the event itself carries on. Only the click
// stops, because a key must still reach the document, where useDialogTrap
// hears Escape and Tab: React stops a native event at its root, so stopping
// a keydown here would strand a dialog whose own button is unavailable.
export function handlersOff<T extends object>(props: T): T {
  return Object.fromEntries(Object.entries(props).filter(([key]) => !/^on[A-Z]/.test(key))) as T;
}
