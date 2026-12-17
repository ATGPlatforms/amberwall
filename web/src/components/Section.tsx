import type { HTMLAttributes, ReactNode } from "react";
import "./hearth.css";

// A group heading, not a card (spec §6): the uppercase label sits OUTSIDE
// and above the cards it labels. The label is a real h2 — screen h1 is the
// screen title, so each group reads h1 → h2 and the task-14 heading-order
// sweep stays quiet; if a screen ever needs to nest a Section deeper, it
// wants the same headingLevel treatment Task 11 gives the shared forms.
export function Section({
  label,
  className,
  span = 1,
  children,
  ...rest
}: {
  label: string;
  children: ReactNode;
  /** grid composition (spec §6): the section — label AND the cards it
      labels — is one cell; 1 column (default), 2 columns, or the full
      row. Honoured only when the grid has the columns, like Card's. */
  span?: 1 | 2 | "all";
} & Omit<HTMLAttributes<HTMLDivElement>, "children">) {
  return (
    <div
      className={["aw-section", span === 2 && "aw-span-2", span === "all" && "aw-span-all", className]
        .filter(Boolean)
        .join(" ")}
      {...rest}
    >
      <h2 className="aw-section-label">{label}</h2>
      {children}
    </div>
  );
}
