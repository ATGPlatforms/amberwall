import type { HTMLAttributes } from "react";
import { LinkAnchor } from "./LinkAnchor";
import "./hearth.css";

// A surface and nothing else (spec §6): --card, radius 18, 18px padding, a
// 1px line border. No shadow — Hearth carries depth in warmth, not shadows.
// `as` exists because a card is sometimes a landmark (a <section> with its
// own heading) and sometimes a feed entry (<article>); spacing is the
// layout's job, not this component's.
//
// as="a" (with href) makes the whole card the tap target — a tile is
// tappable across its surface, not through a small link inside it. With
// that form comes a constraint the type system cannot hold:
//
//   A LINKED CARD MUST CONTAIN NO OTHER INTERACTIVE ELEMENT.
//
// An anchor around a button or a second link is invalid HTML and breaks
// keyboard navigation (focus reaches the inner control only by tabbing
// "into" the link). Screens whose card needs actions inside it use a plain
// Card; only summary tiles — where the whole surface answers one "go
// there" — take as="a". Navigation is LinkAnchor's: internal hrefs move
// in-app, and the PWA never reloads on a tap.
export function Card({
  as = "div",
  href,
  className,
  span = 1,
  children,
  ...rest
}: {
  as?: "div" | "section" | "article" | "a";
  /** the anchor form's destination; pairs with as="a" */
  href?: string;
  /** grid composition (spec §6): 1 column (default), 2 columns, or the
      full row. Honoured only when the grid has the columns — a span of 2
      below the two-up threshold collapses to the single full-width track
      rather than conjuring an implicit one. */
  span?: 1 | 2 | "all";
} & HTMLAttributes<HTMLElement>) {
  const full = ["aw-card", span === 2 && "aw-span-2", span === "all" && "aw-span-all", className]
    .filter(Boolean)
    .join(" ");
  if (as === "a") {
    return (
      <LinkAnchor className={full} href={href} {...(rest as HTMLAttributes<HTMLAnchorElement>)}>
        {children}
      </LinkAnchor>
    );
  }
  const Tag = as;
  return (
    <Tag className={full} {...rest}>
      {children}
    </Tag>
  );
}
