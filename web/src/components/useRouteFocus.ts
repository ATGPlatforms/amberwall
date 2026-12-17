import { useEffect, useLayoutEffect, useRef, type RefObject } from "react";
import { useLocation, useNavigationType } from "react-router-dom";

// M5c (W4): a route change moves the focus to the page's name, the shell's
// h1, or to the heading of the section the URL's hash names. Before this
// nothing did. A Devices row dropped the focus to <body> with the row it had
// been on, and a drawer row handed it back to the hamburger on a page the
// household had just left. Takeover's StepHeading does the same between the
// wizard's own steps; this is the shell's version, for every route.
//
// The rules, each pinned in useRouteFocus.test.tsx and, in a real browser,
// in e2e/route-focus.spec.ts:
// - The arrival is not a route change. The shell's first location moves
//   nothing, and neither does a redirect before the household has gone
//   anywhere: / to /dashboard is how the installed app starts. StrictMode
//   runs the first effects twice (main.tsx); the second run is the same
//   location, so it is not a change either.
// - A hash that names a section lands on the section's first heading, made
//   focusable (tabindex -1, a reading position like the h1) unless it
//   already carries a tabindex of its own. A hash that names nothing, names
//   something with no heading, or cannot be decoded lands on the h1.
// - A screen that took the focus inside its own <main> while the route
//   changed keeps it: its claim is more specific than the page's name.
//   "While" is measured against what held the focus when the new location
//   committed, so a link inside the page that stays put (a hash link) still
//   hands the focus on.
// - It runs in a passive effect, never a layout effect. A drawer row closes
//   the drawer and navigates in one tap, and the drawer's restore-to-opener
//   (useDialogTrap) is a passive cleanup. React runs every cleanup before
//   any mount effect, so whether the two land in one commit or two, the
//   restore has run by the time this does, and is overruled: the opener is
//   outside <main>. A layout effect would run before a same-commit restore
//   and lose to it.
// - It never waits. A deferred focus would land on top of a screen that
//   claimed its own in the meantime (the wizard's StepHeading, once its
//   first read lands).
//
// The page it is on, tapped again, is a route change like any other:
// location.key is new even when the location is not (react-router makes it
// a replace), so the People row tapped again on /settings#people lands on
// People again, and scrolls back to it.
//
// A hash's section must be in the page when the location commits. One
// behind a screen's loading gate is not yet, so it gets neither the scroll
// nor the focus: the h1 takes the focus instead. The People section renders
// with its page.
export function useRouteFocus(title: RefObject<HTMLElement | null>): void {
  const location = useLocation();
  const navigation = useNavigationType();
  // The key this last ran for: null until the shell's first location.
  const last = useRef<string | null>(null);
  // Whether the household has gone anywhere since the shell mounted.
  const moved = useRef(false);
  // What held the focus when this location committed, before any passive
  // effect (a screen's claim, the drawer's restore) could move it.
  const before = useRef<Element | null>(null);
  useLayoutEffect(() => {
    before.current = document.activeElement;
  }, [location.key]);
  useEffect(() => {
    const target = hashTarget(location.hash);
    target?.scrollIntoView();
    const prev = last.current;
    last.current = location.key;
    // StrictMode runs a mount effect twice; the second run is the same key.
    if (prev === null || prev === location.key) return;
    if (!moved.current && navigation === "REPLACE") return;
    moved.current = true;
    const now = document.activeElement;
    if (now !== before.current && document.querySelector("main")?.contains(now)) return;
    const heading = target?.querySelector<HTMLElement>("h1, h2, h3, h4, h5, h6") ?? null;
    if (heading && !heading.hasAttribute("tabindex")) heading.setAttribute("tabindex", "-1");
    // The focus never moves the page: the scroll is the hash's alone (above).
    (heading ?? title.current)?.focus({ preventScroll: true });
    // Keyed on the location alone: its hash and the navigation's type change
    // only with it, and `title` is a ref.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.key]);
}

// hashTarget is the element a hash names, or null. A hash destination (the
// drawer's and sidebar's People row, /settings#people, ruling E) must
// actually SCROLL: react-router's <Link> performs client-side navigation only
// and never performs the browser's anchor scroll, so without this the tap
// changed the URL and nothing else. scroll-margin-top on the target
// (hearth.css) keeps the heading below the sticky 56 px app bar. No hash
// ("" or "#") names nothing: no element's id is empty. A hash that cannot be
// decoded names nothing either: decodeURIComponent throws on a malformed
// escape, and until M5c that throw, in the shell's effect, blanked the whole
// app (/settings#%E0%A4%A).
function hashTarget(hash: string): HTMLElement | null {
  try {
    return document.getElementById(decodeURIComponent(hash.slice(1)));
  } catch {
    return null;
  }
}
