import { useEffect, useRef, type ReactNode } from "react";

// OutcomeRegion is a card's outcome slot: ONE region per card, rendered
// empty before any outcome and keeping its identity through every one. A
// ternary that swaps <FocusOnMount> and a plain region at one JSX position
// remounts the subtree when the type flips — a claiming outcome followed by
// an announcing one was then a brand-new paragraph inserted already
// populated, the exact shape live regions do not reliably announce (Wave B2
// fix round 2, found in Rules' outcomeFor and Settings' noteFor).
//
// When `claim` carries the outcome's event id, the region focuses itself
// once for that event — the claim is an effect on the existing node, keyed
// to the event, never a swap of component types. Inert (tabIndex -1, no
// handler): a reading position, the same contract as FocusOnMount's. The
// mount IS the event stays FocusOnMount's — phase landings keep it.
export function OutcomeRegion({ claim, className, children }: {
  /** the outcome's event id when THIS outcome claims the focus */
  claim?: number;
  className?: string;
  children?: ReactNode;
}) {
  const ref = useRef<HTMLParagraphElement>(null);
  const claimed = useRef<number | undefined>(undefined);
  useEffect(() => {
    if (claim !== undefined && claimed.current !== claim) {
      claimed.current = claim;
      ref.current?.focus();
    }
  }, [claim]);
  return (
    <p ref={ref} role="status" tabIndex={-1} className={className}>
      {children}
    </p>
  );
}
