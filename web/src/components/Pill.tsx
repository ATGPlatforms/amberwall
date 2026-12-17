import type { HTMLAttributes } from "react";
import type { Tone } from "./Avatar";
import "./hearth.css";

// The status chip (spec §6): a dot and a word, on a tone-tinted ground.
// The dot NEVER appears without the word — the contract is inherited from
// StatusDot, not competing with it. Division of labour: a Pill is a status
// standing alone (a row's trailing slot, a card header); StatusDot is a
// status inline inside a sentence. The word stays --text at every tone:
// --ok on its own tint is 4.08:1, --bad 3.62:1, --info 2.84:1 — the tint
// and the dot carry the tone so the word never has to gamble.
export function Pill({
  tone,
  label,
  className,
  ...rest
}: {
  tone: Tone;
  label: string;
} & Omit<HTMLAttributes<HTMLSpanElement>, "children">) {
  return (
    <span className={["aw-pill", className].filter(Boolean).join(" ")} data-tone={tone} {...rest}>
      <span className="aw-pill-dot" aria-hidden="true" />
      {label}
    </span>
  );
}
