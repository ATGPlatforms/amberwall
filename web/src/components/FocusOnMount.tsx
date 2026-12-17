import { useEffect, useRef, type ReactNode } from "react";

// FocusOnMount is the outcome slot: a paragraph that takes the focus the
// moment it appears, because the outcome it announces often outlives the
// control that caused it. Built on VPN (Task 10) for the half-failed Replace
// and the successful Remove — the row unmounts with the refetch, and with it
// the button the dialog just restored focus to — and promoted to the library
// in Task 13's fix round, when Maintain's unprotected-apply confirm was found
// to drop focus to <body> the same way: the dialog's restore and the apply's
// synchronous prefix batch into one commit, so the trap's cleanup focuses an
// opener that is already disabled. The take-over wizard's phase transitions
// unmount the control holding focus too, which is why this is one shared
// component and not a private copy per screen. Inert by construction —
// tabIndex -1 and no handler — so the focus is a reading position, never an
// activation risk: the same contract as PeerQR's focusable heading.
//
// The claim is ONCE PER MOUNT, and that is the contract call sites must
// plan for (fix round 1 of Task 15): an outcome that can happen more than
// once per visit has to key the slot per occurrence — `{show &&
// <FocusOnMount key={n}>}`, n bumped on every success — because a slot at
// a stable position never remounts and the grab fires on the first event
// only. Key the EVENT, never the content: re-grabbing when the words
// inside change would steal focus back on every progress tick after the
// user had already moved on. Focus is claimed per event, and the call
// site is what knows what an event is. `claimFocus={false}` is the one
// opt-out (Wave B1 fix round 1): an outcome the household did not cause —
// Maintain's apply-progress line mounting for ANOTHER client's apply — must
// announce (role="status" does that by itself) without taking the focus a
// household control is legitimately holding. The default claim is untouched.
export function FocusOnMount({ role, className, children, claimFocus = true }: { role: "alert" | "status"; className?: string; children: ReactNode; claimFocus?: boolean }) {
  const ref = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    if (claimFocus) ref.current?.focus();
    // The claim is once per mount; a caller changing claimFocus mid-flight
    // is not a thing the contract plans for.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <p ref={ref} role={role} className={className} tabIndex={-1}>{children}</p>
  );
}
