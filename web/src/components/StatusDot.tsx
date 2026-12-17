// StatusDot always pairs the colour with a text label (colour-blind-safe).
export function StatusDot({ tone, label }: { tone: "ok" | "bad" | "warn" | "muted"; label: string }) {
  return (
    <span>
      <span className={`dot ${tone}`} aria-hidden="true" />
      {label}
    </span>
  );
}
