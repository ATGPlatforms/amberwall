import type { HTMLAttributes } from "react";
import { Icon, type IconName } from "./Icons";
import "./hearth.css";

export type Tone = "ok" | "warn" | "bad" | "info" | "neutral";

// The 46 px well a Row's avatar slot takes (spec §6): --card-2 at the well
// radius, an icon centred in it. The tone tints the well's colour — the
// icon inherits it via currentColor — never the text beside the well:
// --info is 3.22:1 and --bad 4.32:1 as text on --card, and the row label
// sitting next to an avatar is exactly where a caller would reach for them.
export function Avatar({
  icon,
  tone = "neutral",
  className,
  ...rest
}: {
  icon: IconName;
  tone?: Tone;
  className?: string;
} & Omit<HTMLAttributes<HTMLSpanElement>, "children">) {
  return (
    <span className={["aw-avatar", className].filter(Boolean).join(" ")} data-tone={tone} {...rest}>
      <Icon name={icon} size={23} />
    </span>
  );
}
