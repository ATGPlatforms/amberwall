import type { HTMLAttributes, ReactNode } from "react";
import type { Tone } from "./Avatar";
import "./hearth.css";

// The stat tile (spec §8's devices card): a label, a value, an optional
// secondary line, an optional proportion bar. The value is typeset at the
// stat size — 28/700/−0.025em — with tabular numerals (spec §3): a value
// that ticks must not reflow its row. (The task brief cites §3 for the 28px
// figures; §3's table has no stat row yet and the mockup carries no 28px
// text — they are the brief's own addition to the type scale, recorded in
// §3 by this task. The tabular-numerals rule IS §3's own.)
export function Stat({
  label,
  value,
  secondary,
  bar,
  barTone = "neutral",
  className,
  ...rest
}: {
  label: ReactNode;
  value: ReactNode;
  secondary?: ReactNode;
  /** filled fraction of the proportion bar, 0..1 — clamped here */
  bar?: number;
  barTone?: Tone;
} & HTMLAttributes<HTMLDivElement>) {
  const pct = bar === undefined ? undefined : Math.max(0, Math.min(1, bar)) * 100;
  return (
    <div className={["aw-stat", className].filter(Boolean).join(" ")} {...rest}>
      <div className="aw-stat-label">{label}</div>
      <div className="aw-stat-value">{value}</div>
      {secondary !== undefined && <div className="aw-stat-secondary">{secondary}</div>}
      {pct !== undefined && (
        // The value already states the counts; the bar is decoration.
        <div className="aw-stat-bar" data-tone={barTone} aria-hidden="true">
          <div className="aw-stat-bar-fill" style={{ width: `${pct}%` }} />
        </div>
      )}
    </div>
  );
}
