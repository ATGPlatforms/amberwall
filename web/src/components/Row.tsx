import type { HTMLAttributes, ReactNode } from "react";
import { Icon } from "./Icons";
import { LinkAnchor } from "./LinkAnchor";
import "./hearth.css";

// The workhorse row (spec §6): 56 px minimum, optional leading Avatar, a
// title, optional subtitle, optional trailing action. The action is a
// separate flex child of the row — not a child of the main block — so when
// the line runs out (a 320 px phone: 252 px inside a card), the sheet's
// 14rem basis on .aw-row-main (the avatar and the text together) pushes
// the whole action slot onto its own line instead of squeezing the title.
// That is polish F12, fixed at the component so every screen inherits the
// fix. (`flex` never overlaps children; the old `.row` collided because it
// could neither wrap nor grow.) The hero form has its own, smaller basis —
// its action is a wide status pill that must ride the title's line; see
// the sheet and spec §6's fifth configuration.
//
// as="a" (with href) makes the whole row the tap target for "go there" —
// the Dashboard's talking-now rows link to the device's page this way. The
// form carries its own chevron affordance (F14b) — the library's, not the
// caller's, so no screen can forget it. Its accessible name comes from its
// CONTENT: the title and the subtitle, with the avatar and chevron already
// aria-hidden. That is WCAG 2.5.3 (Label in Name), and axe-core's
// label-content-name-mismatch is exactly what a short aria-label that
// omits the visible subtitle trips — so callers pass no aria-label here.
// The component still accepts one through its spread props (it belongs on
// the element a person taps), but no row link uses it. A row anchor must
// contain no other interactive element, exactly like the linked Card.
//
// EXCEPT for the one composition that legitimately needs both — Devices'
// rows link to the device AND carry the row pause (spec §8, F1). There the
// form SPLITS: the anchor becomes the .aw-row-main strip (avatar, title and
// chevron inside it), and the action is the row's second flex child
// OUTSIDE the anchor, because a control inside a link is invalid HTML that
// renders fine and breaks keyboard navigation. This is the exact DOM Task 3
// measured and pinned as spec §6's third row ("link + a row-action
// button"), so the pinned figures describe what ships. The plain link form
// above is unchanged: without an action there is no split.
export function Row({
  avatar,
  title,
  subtitle,
  action,
  hero,
  as = "div",
  href,
  className,
  ...rest
}: {
  avatar?: ReactNode;
  title: ReactNode;
  subtitle?: ReactNode;
  action?: ReactNode;
  /** the card-hero form: the title is the card's headline (§3's 19/700 role) */
  hero?: boolean;
  as?: "div" | "a";
  /** the row-link form's destination; pairs with as="a" */
  href?: string;
  // "title" is omitted from the spread-on attributes: the DOM's title
  // attribute (a hover tooltip) would otherwise intersect this Row's
  // `title: ReactNode` prop into `ReactNode & string` and reject every
  // element title. The row's title is content, not a tooltip — found by
  // the first screen that passed one (tsc, not vitest, sees intersections).
} & Omit<HTMLAttributes<HTMLDivElement>, "children" | "title">) {
  const full = ["aw-row", className].filter(Boolean).join(" ");
  const body = (
    <>
      <div className="aw-row-main">
        {avatar}
        <div className="aw-row-text">
          <div className="aw-row-title">{title}</div>
          {subtitle !== undefined && <div className="aw-row-subtitle">{subtitle}</div>}
        </div>
      </div>
      {as === "a" ? (
        <Icon name="chevron" size={20} className="aw-row-chev" />
      ) : (
        action !== undefined && <div className="aw-row-action">{action}</div>
      )}
    </>
  );
  if (as === "a") {
    // The split form: the anchor is the strip, the action rides outside it.
    // `rest` goes on the anchor — any handler the caller passes belongs to
    // the element a person taps or focuses, and the root div is layout, not
    // a landmark.
    if (action !== undefined) {
      return (
        <div className={full} data-hero={hero || undefined}>
          <LinkAnchor
            className="aw-row-main"
            href={href}
            {...(rest as HTMLAttributes<HTMLAnchorElement>)}
          >
            {avatar}
            <div className="aw-row-text">
              <div className="aw-row-title">{title}</div>
              {subtitle !== undefined && <div className="aw-row-subtitle">{subtitle}</div>}
            </div>
            <Icon name="chevron" size={20} className="aw-row-chev" />
          </LinkAnchor>
          <div className="aw-row-action">{action}</div>
        </div>
      );
    }
    return (
      <LinkAnchor
        className={full}
        href={href}
        data-hero={hero || undefined}
        {...(rest as HTMLAttributes<HTMLAnchorElement>)}
      >
        {body}
      </LinkAnchor>
    );
  }
  return (
    <div className={full} data-hero={hero || undefined} {...rest}>
      {body}
    </div>
  );
}
