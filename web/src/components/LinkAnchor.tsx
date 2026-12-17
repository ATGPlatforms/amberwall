import type { HTMLAttributes } from "react";
import { useNavigate } from "react-router-dom";

// The in-app anchor both Card and Row render for their link forms: a real
// <a href> that intercepts plain left-clicks on internal paths and
// navigates like a react-router Link — the PWA never reloads on a tap —
// while modifier-clicks, middle-clicks and prevented defaults keep the
// browser's own behaviour. External and protocol-relative hrefs are never
// intercepted. The component is deliberately one, shared by every linked
// surface, so the navigation rules cannot drift between them.
export function LinkAnchor({
  href,
  onClick,
  children,
  ...rest
}: { href?: string } & HTMLAttributes<HTMLAnchorElement>) {
  const navigate = useNavigate();
  return (
    <a
      href={href}
      {...rest}
      onClick={(e) => {
        onClick?.(e);
        if (e.defaultPrevented) return;
        if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
        if (!href?.startsWith("/") || href.startsWith("//")) return;
        e.preventDefault();
        navigate(href);
      }}
    >
      {children}
    </a>
  );
}
