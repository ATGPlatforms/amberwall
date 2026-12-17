import type { ButtonHTMLAttributes, Ref } from "react";
import { Icon, type IconName } from "./Icons";
import { handlersOff, swallowClick } from "./unavailable";
import "./hearth.css";

// The Hearth button (spec §6). `quiet` is the default: the app's most common
// button is a secondary action beside content, not the amber primary. Every
// colour comes from a token via hearth.css — the primary's ink is
// --warn-ink, 8.25:1 on --warn, because white there is 2.25:1. There is
// deliberately no `size` prop: §7's 44 px floor is the only size a caller
// can ask for. The sheet's one former exception (a 34 px row-action size
// "behind the row's 56 px") was removed in fix round 1 — its premise was
// false, because a plain Row is a div nothing listens to and the smaller
// button was a 34 px target in fact — and hearth.css.test.ts now pins that
// no rule may set an .aw-btn's min-height below the floor.
export function Button({
  variant = "quiet",
  icon,
  className,
  type = "button",
  children,
  disabled,
  onClick,
  ref,
  ...rest
}: {
  variant?: "primary" | "quiet" | "outline" | "danger";
  icon?: IconName;
  /** React 19: ref is a regular prop. The openers whose forms close
      (Rules' "Add a rule" and "Edit", and every Cancel that hands focus
      back) need the browser to say where the household's place goes. */
  ref?: Ref<HTMLButtonElement>;
} & ButtonHTMLAttributes<HTMLButtonElement>) {
  // Ruling N (Wave B1): an unavailable button never renders the `disabled`
  // attribute — a control that disables itself while its own action runs
  // would drop focus to <body> in a real browser. It renders
  // aria-disabled="true" (focusable, announced unavailable) and swallows
  // activation: no onClick, and the click's default is prevented, which is
  // what stops a type="submit" button from submitting — including implicit
  // submission, where Enter in a field fires a synthetic click on the form's
  // default button. The look lives in hearth.css on [aria-disabled="true"].
  // M5c (W3): the click also stops at the button, and every other on*
  // handler in `rest` is dropped — see unavailable.ts for why keys travel on.
  const unavailable = disabled ?? false;
  return (
    <button
      type={type}
      ref={ref}
      className={["aw-btn", `aw-btn-${variant}`, className].filter(Boolean).join(" ")}
      {...(unavailable ? handlersOff(rest) : rest)}
      aria-disabled={unavailable ? "true" : undefined}
      onClick={unavailable ? swallowClick : onClick}
    >
      {icon && <Icon name={icon} size={16} className="aw-btn-icon" />}
      {children}
    </button>
  );
}
