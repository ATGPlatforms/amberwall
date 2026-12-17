import type { ButtonHTMLAttributes } from "react";
import { Icon, type IconName } from "./Icons";
import { handlersOff, swallowClick } from "./unavailable";
import "./hearth.css";

// An icon-only control: bell, hamburger, close. The accessible name is
// REQUIRED, not optional — an unnamed icon button is unusable with a screen
// reader. A badge is never allowed to speak for itself: the count travels in
// the name in words ("Alerts, 3 new"), because a bare digit in the middle of
// a swipe-through tab order reads as noise (spec §4.1). At zero the pill is
// absent but the button is not, and the name says "none new" — the bell is
// the only route to Alerts on a phone, so it may not vanish exactly when
// someone goes looking to check that nothing is wrong. badgeWord lets a
// non-unread count speak its own word ("Changes, 2 waiting"); "new" stays
// the default because the bell is the badge's primary user.
export function IconButton({
  icon,
  label,
  badge,
  badgeWord = "new",
  className,
  type = "button",
  disabled,
  onClick,
  ...rest
}: {
  icon: IconName;
  label: string;
  badge?: number;
  badgeWord?: string;
} & ButtonHTMLAttributes<HTMLButtonElement>) {
  const count = badge === undefined ? undefined : Math.max(0, badge);
  const name =
    count === undefined
      ? label
      : count === 0
        ? `${label}, none ${badgeWord}`
        : `${label}, ${count} ${badgeWord}`;
  // Ruling N, exactly as Button: unavailable renders aria-disabled="true"
  // and never the disabled attribute — focus survives the control's own
  // in-flight state, and activation (including a submit's implicit one) is
  // swallowed by preventing the click's default. M5c (W3): the click also
  // stops at the button, and every other on* handler in `rest` is dropped.
  const unavailable = disabled ?? false;
  return (
    <button
      type={type}
      aria-label={name}
      className={["aw-iconbtn", className].filter(Boolean).join(" ")}
      {...(unavailable ? handlersOff(rest) : rest)}
      aria-disabled={unavailable ? "true" : undefined}
      onClick={unavailable ? swallowClick : onClick}
    >
      <Icon name={icon} size={22} />
      {count !== undefined && count > 0 && (
        <span className="aw-iconbtn-badge" aria-hidden="true">
          {count}
        </span>
      )}
    </button>
  );
}
