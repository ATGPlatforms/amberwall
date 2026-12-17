import { Button } from "./Button";

// The one thing a screen must do when its first load fails: say so, and offer
// a way out. Modelled on the take-over wizard (Takeover.tsx:978-995), which
// solved this first and is left alone deliberately — it is the flagship flow
// and its own version is woven into a phase machine. Unify in the redesign.
export function LoadFailed({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <main>
      <p className="err" role="alert">{message}</p>
      {/* The library Button (Wave B3 §2) — this screen arrives from
          m5a/defects, so the swap is a restyle of the one control, not a
          rebuild of the screen. */}
      <Button variant="primary" onClick={onRetry}>Try again</Button>
    </main>
  );
}
